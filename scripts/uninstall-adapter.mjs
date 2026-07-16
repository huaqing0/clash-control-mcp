#!/usr/bin/env node
// uninstall-adapter.mjs — v0.5-D 整改 P0-2
//
// 卸载 Adapter（移除受管理区块 + 清理凭据）
//
// P0-2 关键整改：
//   - 卸载只移除安装器自己的受管理字段或区块，恢复原配置备份
//   - 不删除其他 MCP Server
//   - 先验证并恢复安装时保留的官方 App，再移除受管配置
//   - 最后一份可恢复的官方 App 备份不得在卸载成功前删除
//
// Usage: node scripts/uninstall-adapter.mjs [--dry-run] [--clients codex,zcode,trae] [--keep-credentials]

import {
  CREDENTIALS_PATH, LEASES_DIR, BACKUPS_DIR, MCP_SERVER_KEY,
  log,
  uninstallCodex, uninstallZcode, uninstallTrae,
  removeCredentialsAndLeases,
  findLatestOfficialBackupManifest, restoreOfficialApp, STAGING_DIR,
  acquireAdapterOperationLock, detectClashVergeApp, recoverInterruptedAppTransactions,
  validateAdapterBuild, createVerifiedAppBackup,
  readActiveProfileSnapshot, readCredentialsStrict, resolveController,
  generateInstallationId,
  assertClashVergeStopped,
  launchClashVergeAndWait,
  quitClashVergeGracefully,
  verifyControllerNetworkReadOnly,
  verifyControllerReadOnly,
} from './adapter-install-lib.mjs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { hashAppBundle, writePrivateJsonAtomic } from './adapter-app-transaction.mjs';
import {
  addAcceptanceClientSnapshot,
  createAcceptanceFileBackup,
  createAcceptanceJournal,
  markAcceptancePendingRestart,
  markAcceptanceVerified,
  readAcceptanceJournal,
} from './adapter-acceptance.mjs';
import {
  ACCEPTANCE_ASSETS_ROOT,
  ACCEPTANCE_ROOT,
  FIXED_CLASH_VERGE_APP,
  acceptanceConstraints,
  allowedAcceptanceClientPaths,
  commitVerifiedAcceptanceLineage,
  loadActiveAcceptance,
  loadVerifiedInstalledAcceptance,
  recoverAcceptanceEnvironment,
} from './adapter-acceptance-runtime.mjs';

function parseArgs(argv) {
  const args = { dryRun: false, clients: null, clientsExplicit: false, keepCredentials: false, allowUnsignedQa: false, help: false };
  const list = argv.slice(2);
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--keep-credentials') args.keepCredentials = true;
    else if (a === '--allow-unsigned-qa') args.allowUnsignedQa = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--clients') {
      const value = list[++i];
      if (!value || value.startsWith('--')) throw new Error('--clients requires a comma-separated list');
      args.clients = value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      args.clientsExplicit = true;
    } else if (a.startsWith('--clients=')) {
      args.clients = a.slice('--clients='.length).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (args.clients.length === 0) throw new Error('--clients requires a comma-separated list');
      args.clientsExplicit = true;
    } else throw new Error(`unknown option: ${a}`);
  }
  if (!args.clients || args.clients.length === 0) args.clients = ['codex', 'zcode', 'trae'];
  const invalid = args.clients.filter((client) => !['codex', 'zcode', 'trae'].includes(client));
  if (invalid.length > 0) throw new Error(`unknown clients: ${invalid.join(', ')}`);
  return args;
}

export async function verifyRestoredOfficialEnvironment({
  targetApp,
  expectedAppHash,
  expectedProfileUid,
  controller,
  timeoutMs = 30_000,
  checks = {},
}) {
  const inspectApp = checks.inspectApp ?? detectClashVergeApp;
  const readProfile = checks.readProfile ?? readActiveProfileSnapshot;
  const verifyController = checks.verifyController ?? verifyControllerReadOnly;
  const verifyNetwork = checks.verifyNetwork ?? verifyControllerNetworkReadOnly;
  const deadline = Date.now() + timeoutMs;
  let lastFailure = 'official App verification did not run';

  while (Date.now() < deadline) {
    const app = await inspectApp();
    if (!app?.detected || app.appPath !== targetApp || app.isAdapterBuild || !app.supported
      || app.running !== true) {
      lastFailure = 'restored App is not a supported official Clash Verge build';
    } else if (app.bundleHash !== expectedAppHash) {
      lastFailure = 'restored official App hash changed';
    } else {
      const profile = await readProfile();
      if (!profile?.verified || profile.uid !== expectedProfileUid) {
        lastFailure = 'active Profile UID changed after restoring the official App';
      } else if (!await verifyController(controller)) {
        lastFailure = 'official App Controller did not become healthy';
      } else if (!await verifyNetwork(controller)) {
        lastFailure = 'official App read-only network probe failed';
      } else {
        const finalApp = await inspectApp();
        if (finalApp?.detected
          && finalApp.appPath === targetApp
          && finalApp.isAdapterBuild === false
          && finalApp.supported === true
          && finalApp.running === true
          && finalApp.bundleHash === expectedAppHash) {
          return true;
        }
        lastFailure = 'restored official App stopped or changed during verification';
      }
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 500));
  }
  throw new Error(lastFailure);
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: node scripts/uninstall-adapter.mjs [options]

Options:
  --dry-run                 预演，零写盘
  --clients <list>          目标客户端（codex,zcode,trae），默认全部
  --keep-credentials        保留凭据文件与 leases（默认删除）
  --allow-unsigned-qa       仅本机 QA：允许卸载未签名/未公证 Adapter
  --help, -h                显示帮助`);
    return;
  }

  log('INFO', `mode: ${args.dryRun ? 'dry-run' : 'live'}`);
  log('INFO', `clients: ${args.clientsExplicit ? args.clients.join(', ') : '(from install manifest)'}`);
  log('INFO', `keep-credentials: ${args.keepCredentials}`);
  const releaseLock = args.dryRun ? () => {} : acquireAdapterOperationLock();
  process.once('exit', releaseLock);
  for (const root of [`${BACKUPS_DIR}/apps`, `${BACKUPS_DIR}/upgrades`, `${BACKUPS_DIR}/restores`]) {
    await recoverInterruptedAppTransactions(root, {
      dryRun: args.dryRun,
      expectedTargetApp: FIXED_CLASH_VERGE_APP,
    });
  }

  // A retry after SIGKILL first restores the prior Adapter/config state from
  // the durable outer journal. Only then may a fresh uninstall begin.
  const active = await loadActiveAcceptance();
  if (active) {
    if (args.dryRun) {
      throw new Error(`active acceptance ${active.journal.operationId} requires live recovery before uninstall`);
    }
    if (active.journal.operationType !== 'uninstall') {
      throw new Error(
        `acceptance operation ${active.journal.operationId} is ${active.journal.state}; `
        + 'run verify-adapter-install.mjs --recover-on-failure first',
      );
    }
    const recoveryClientPaths = Object.fromEntries(
      active.journal.clients.map((client) => [client.name, client.path]),
    );
    const resolveAfterRestore = () => resolveController(recoveryClientPaths);
    await recoverAcceptanceEnvironment({
      record: active,
      resolveControllerAfterRestore: resolveAfterRestore,
      allowUnsignedQa: args.allowUnsignedQa,
    });
    log('OK', 'previous interrupted uninstall was rolled back and verified');
    // Recovery intentionally restarts the pre-uninstall Adapter so its runtime
    // can be verified. A fresh uninstall requires the App to be stopped again.
    await quitClashVergeGracefully();
    await assertClashVergeStopped();
    log('OK', 'recovered Adapter stopped; beginning a fresh uninstall transaction');
  }

  const recovery = await findLatestOfficialBackupManifest(BACKUPS_DIR, { includeRestored: true });
  if (!recovery) {
    throw new Error('no verified official Clash Verge backup manifest found; refusing destructive uninstall');
  }

  const targetApp = recovery.manifest.originalApp?.appPath ?? FIXED_CLASH_VERGE_APP;
  if (targetApp !== FIXED_CLASH_VERGE_APP) {
    throw new Error('install manifest target does not match the fixed Clash Verge App path');
  }

  // Idempotent completion/cleanup path after a crash following the VERIFIED
  // uninstall commit. Never remove client entries again on this path.
  if (recovery.manifest.restoration === 'completed'
    && recovery.manifest.uninstallAcceptanceState === 'VERIFIED') {
    const currentApp = await detectClashVergeApp();
    if (!currentApp.detected || currentApp.isAdapterBuild || !currentApp.supported) {
      throw new Error('completed uninstall lineage exists, but the current official Clash Verge App is invalid');
    }
    if (args.keepCredentials) {
      log('INFO', `--keep-credentials: preserving ${CREDENTIALS_PATH} and ${LEASES_DIR}`);
    } else {
      const cleanup = await removeCredentialsAndLeases(args.dryRun);
      if (!cleanup.ok) {
        throw new Error(`uninstall is committed, but private credential cleanup is incomplete: ${cleanup.errors.join('; ')}`);
      }
    }
    log('OK', args.dryRun
      ? 'dry-run complete — uninstall was already committed'
      : 'uninstall already committed; private cleanup completed');
    return;
  }

  const installedAcceptance = await loadVerifiedInstalledAcceptance(recovery.manifest);
  const recordedClientPaths = Object.fromEntries(
    installedAcceptance.journal.clients.map((client) => [client.name, client.path]),
  );
  const recordedClients = Object.keys(recordedClientPaths);
  if (args.clientsExplicit) {
    const requested = [...args.clients].sort();
    const recorded = [...recordedClients].sort();
    if (requested.length !== recorded.length
      || requested.some((name, index) => name !== recorded[index])) {
      throw new Error('--clients must exactly match the clients recorded by the install manifest');
    }
  } else {
    if (recordedClients.length === 0) {
      throw new Error('install manifest does not record the managed client set; refusing ambiguous uninstall');
    }
    args.clients = [...recordedClients];
  }
  log('INFO', `managed clients selected from verified lineage: ${args.clients.join(', ')}`);
  const currentApp = await detectClashVergeApp();
  const currentAdapter = currentApp.detected ? await validateAdapterBuild(currentApp.appPath, STAGING_DIR, true, {
    expectedVersion: currentApp.version,
    allowUnsignedQa: args.allowUnsignedQa,
    allowUnnotarizedQa: args.allowUnsignedQa,
    allowKnownUpstreamRuntimeArtifacts: true,
  }) : null;
  if (!currentAdapter?.valid || !currentApp.isAdapterBuild) {
    throw new Error('current Clash Verge App is not the recorded Adapter Build; refusing to overwrite it during uninstall');
  }
  const expectedAdapterHash = recovery.manifest.currentAdapterHash ?? recovery.manifest.adapterBuild?.hash;
  if (typeof expectedAdapterHash !== 'string' || currentApp.bundleHash !== expectedAdapterHash) {
    throw new Error('current Adapter hash does not match the recorded install lineage; refusing uninstall');
  }
  if (currentApp.running && !args.dryRun) {
    throw new Error('Clash Verge is currently running; quit Clash Verge before uninstall');
  }

  const officialHash = await hashAppBundle(recovery.manifest.appBackupPath);
  if (typeof recovery.manifest.originalApp?.bundleHash === 'string'
    && recovery.manifest.originalApp.bundleHash !== officialHash) {
    throw new Error('official App backup hash no longer matches the install manifest');
  }

  if (args.dryRun) {
    log('DRY-RUN', `would verify and restore official App ${recovery.manifest.appBackupPath} -> ${targetApp}`);
    log('INFO', `removing managed MCP config (key="${MCP_SERVER_KEY}") from: ${args.clients.join(', ')}`);
    for (const c of args.clients) {
      const options = { configPath: recordedClientPaths[c] };
      if (c === 'codex') await uninstallCodex(true, options);
      else if (c === 'zcode') await uninstallZcode(true, options);
      else if (c === 'trae') await uninstallTrae(true, options);
      else log('WARN', `unknown client: ${c}`);
    }
    if (args.keepCredentials) {
      log('DRY-RUN', `would preserve ${CREDENTIALS_PATH} and ${LEASES_DIR}`);
    } else {
      await removeCredentialsAndLeases(true);
    }
    log('OK', 'dry-run complete — no files modified');
    return;
  }

  const activeProfile = await readActiveProfileSnapshot();
  if (!activeProfile.verified) {
    throw new Error('cannot begin a recoverable uninstall because the active Profile UID is unverified');
  }
  const credentials = await readCredentialsStrict(CREDENTIALS_PATH);
  const controller = await resolveController(recordedClientPaths);
  if (!controller) {
    throw new Error('cannot begin a recoverable uninstall because Controller configuration is unavailable');
  }

  const operationId = `accept-${generateInstallationId()}`;
  const backupRoot = join(ACCEPTANCE_ASSETS_ROOT, operationId);
  const appBefore = await createVerifiedAppBackup({
    sourceApp: targetApp,
    backupApp: join(backupRoot, 'app-before', 'Clash Verge.app'),
    backupRoot,
    expectedHash: currentApp.bundleHash,
  });
  const credentialsBefore = await createAcceptanceFileBackup({
    sourcePath: CREDENTIALS_PATH,
    backupPath: join(backupRoot, 'credentials.before.json'),
    backupRoot,
  });
  const created = await createAcceptanceJournal({
    root: ACCEPTANCE_ROOT,
    operationId,
    operationType: 'uninstall',
    targetApp,
    backupRoot,
    app: {
      before: appBefore,
      after: { exists: true, hash: officialHash },
    },
    credentials: {
      path: CREDENTIALS_PATH,
      before: credentialsBefore,
      // Credentials/leases are cleanup residue removed only after commit.
      after: { exists: credentialsBefore.exists, hash: credentialsBefore.hash },
    },
    clients: [],
    expectedRuntime: {
      protocolVersion: currentAdapter.manifest.adapterProtocolVersion,
      vergeVersion: currentAdapter.version,
      adapterBuildId: currentAdapter.manifest.adapterBuildId,
      installationId: credentials.installationId,
      activeProfileUid: activeProfile.uid,
      activeProfileUidVerified: true,
      requiredCapabilities: currentAdapter.manifest.capabilities,
    },
    expectedTargetApp: FIXED_CLASH_VERGE_APP,
    credentialsPath: CREDENTIALS_PATH,
    allowedClientPaths: allowedAcceptanceClientPaths(installedAcceptance.journal.clients),
  });
  const acceptance = {
    ...created,
    constraints: acceptanceConstraints(created.journal, installedAcceptance.journal.clients),
  };

  try {
    await restoreOfficialApp({
      backupApp: recovery.manifest.appBackupPath,
      targetApp,
      stagingRoot: STAGING_DIR,
      journalRoot: `${BACKUPS_DIR}/restores`,
      expectedTargetHash: currentApp.bundleHash,
      beforeSwap: assertClashVergeStopped,
    });

    log('INFO', `removing managed MCP config (key="${MCP_SERVER_KEY}") from: ${args.clients.join(', ')}`);
    for (const clientName of args.clients) {
      const beforeWrite = async ({ configPath, installedExists, installedHash }) => {
        const before = await createAcceptanceFileBackup({
          sourcePath: configPath,
          backupPath: join(acceptance.journal.backupRoot, 'clients', `${clientName}.before`),
          backupRoot: acceptance.journal.backupRoot,
        });
        acceptance.journal = await addAcceptanceClientSnapshot({
          journalPath: acceptance.journalPath,
          ...acceptance.constraints,
          client: {
            name: clientName,
            path: configPath,
            before,
            after: { exists: installedExists, hash: installedHash },
          },
        });
      };
      const uninstallOptions = { beforeWrite, configPath: recordedClientPaths[clientName] };
      if (clientName === 'codex') await uninstallCodex(false, uninstallOptions);
      else if (clientName === 'zcode') await uninstallZcode(false, uninstallOptions);
      else if (clientName === 'trae') await uninstallTrae(false, uninstallOptions);
    }

    // Link only after every client snapshot exists, so a mid-loop failure can
    // recover without a false selected-client-set mismatch.
    recovery.manifest.uninstallAcceptanceJournalPath = acceptance.journalPath;
    recovery.manifest.uninstallAcceptanceOperationId = acceptance.journal.operationId;
    recovery.manifest.uninstallAcceptanceState = 'PENDING_RESTART';
    await writePrivateJsonAtomic(recovery.path, recovery.manifest);

    acceptance.journal = await markAcceptancePendingRestart({
      journalPath: acceptance.journalPath,
      ...acceptance.constraints,
    });

    // A restored bundle on disk is not yet an accepted uninstall. Start the
    // official App and prove that its identity, Profile, Controller and a
    // read-only network probe all remain consistent before committing lineage.
    await launchClashVergeAndWait(targetApp);
    await verifyRestoredOfficialEnvironment({
      targetApp,
      expectedAppHash: officialHash,
      expectedProfileUid: activeProfile.uid,
      controller,
    });
    await commitVerifiedAcceptanceLineage(acceptance);
    try {
      acceptance.journal = await markAcceptanceVerified({
        journalPath: acceptance.journalPath,
        ...acceptance.constraints,
      });
    } catch (error) {
      const durable = await readAcceptanceJournal({
        journalPath: acceptance.journalPath,
        ...acceptance.constraints,
      });
      if (durable.state !== 'VERIFIED') throw error;
      acceptance.journal = durable;
    }
  } catch (error) {
    const durable = await loadActiveAcceptance();
    if (!durable || durable.journal.operationId !== acceptance.journal.operationId) {
      throw new Error(`RECOVERY_REQUIRED: uninstall failed and its durable journal is unavailable: ${error.message}`);
    }
    const resolveAfterRestore = () => resolveController(recordedClientPaths);
    try {
      await recoverAcceptanceEnvironment({
        record: durable,
        resolveControllerAfterRestore: resolveAfterRestore,
        allowUnsignedQa: args.allowUnsignedQa,
      });
    } catch (recoveryError) {
      throw new Error(`RECOVERY_REQUIRED: ${error.message}; rollback failed: ${recoveryError.message}`);
    }
    throw error;
  }

  // Private credentials and leases are post-commit cleanup residue. Their
  // deletion cannot invalidate the verified App/client transaction.
  if (args.keepCredentials) {
    log('INFO', `--keep-credentials: preserving ${CREDENTIALS_PATH} and ${LEASES_DIR}`);
  } else {
    const cleanup = await removeCredentialsAndLeases(false);
    if (!cleanup.ok) {
      throw new Error(`uninstall committed, but private credential cleanup is incomplete: ${cleanup.errors.join('; ')}`);
    }
  }

  // 4. 打印恢复说明
  log('INFO', 'uninstall summary:');
  log('INFO', '  client managed blocks removed (backups retained)');
  log('INFO', `  credentials: ${args.keepCredentials ? 'preserved' : 'deleted'}`);
  log('INFO', 'recovery notes:');
  log('INFO', '  - Official Clash Verge App restored from the verified install backup');
  log('INFO', '  - No Profile switch or network change was performed');
  log('INFO', `  - Backup manifests retained under: ${BACKUPS_DIR}`);
  log('INFO', '  - Last recoverable official App backup is NOT deleted by this uninstaller');

  log('OK', 'uninstall complete');
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : null;
if (invokedPath === import.meta.url) {
  main().catch((e) => {
    log('ERROR', e instanceof Error ? e.message : String(e));
    process.exit(1);
  });
}
