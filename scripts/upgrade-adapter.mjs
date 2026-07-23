#!/usr/bin/env node
// upgrade-adapter.mjs — v0.5-D 整改 P0-2
//
// 升级 Adapter（可选轮换 Token + 刷新客户端配置）
//
// P0-2 关键整改：
//   - 升级应更新同一个受管理 MCP 配置（clash-control），不得重复添加新的 server key
//   - 默认保留 installationId 和 Token；只有显式 --rotate-token 才轮换
//   - Token 轮换必须同时验证 Adapter 和 MCP 使用新凭据
//   - 升级后启动 MCP 子进程完成 initialize/tools-list 握手
//
// Usage: node scripts/upgrade-adapter.mjs --adapter-build <path> [--clients codex,zcode,trae] [--rotate-token] [--no-spawn-mcp]

import {
  CREDENTIALS_PATH, MCP_SERVER_KEY, BACKUPS_DIR, STAGING_DIR,
  generateToken, generateInstallationId, log, sha256Text,
  readCredentialsStrict, writeCredentialsAtomic,
  getClientConfigPaths, resolveController,
  configureCodex, configureZcode, configureTrae,
  spawnMcpAndHandshake,
  detectClashVergeApp, validateAdapterBuild, installStagedApp, restoreOfficialApp, recoverInterruptedAppTransactions,
  acquireAdapterOperationLock, createVerifiedAppBackup, readActiveProfileSnapshot,
  findLatestOfficialBackupManifest, writePrivateJsonAtomic,
  resolveManagedClientSelection, restoreClientConfigBackup,
  assertClashVergeStopped,
} from './adapter-install-lib.mjs';
import {
  addAcceptanceClientSnapshot,
  createAcceptanceFileBackup,
  createAcceptanceJournal,
  markAcceptancePendingRestart,
} from './adapter-acceptance.mjs';
import {
  ACCEPTANCE_ASSETS_ROOT,
  ACCEPTANCE_ROOT,
  FIXED_CLASH_VERGE_APP,
  acceptanceConstraints,
  allowedAcceptanceClientPaths,
  assertNoActiveAcceptance,
  loadVerifiedInstalledAcceptance,
  loadActiveAcceptance,
  recoverAcceptanceEnvironment,
} from './adapter-acceptance-runtime.mjs';
import { join, resolve } from 'node:path';

function parseArgs(argv) {
  const args = { dryRun: false, clients: null, clientsExplicit: false, rotateToken: false, adapterBuild: null, configureOnly: false, allowUnsignedQa: false, noSpawnMcp: false, help: false };
  const list = argv.slice(2);
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--rotate-token') args.rotateToken = true;
    else if (a === '--configure-only') args.configureOnly = true;
    else if (a === '--allow-unsigned-qa') args.allowUnsignedQa = true;
    else if (a === '--adapter-build') {
      const value = list[++i];
      if (!value || value.startsWith('--')) throw new Error('--adapter-build requires a path');
      args.adapterBuild = value;
    }
    else if (a.startsWith('--adapter-build=')) {
      args.adapterBuild = a.slice('--adapter-build='.length);
      if (!args.adapterBuild) throw new Error('--adapter-build requires a path');
    }
    else if (a === '--no-spawn-mcp') args.noSpawnMcp = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--clients') {
      const value = list[++i];
      if (!value || value.startsWith('--')) throw new Error('--clients requires a comma-separated list');
      args.clientsExplicit = true;
      args.clients = value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    } else if (a.startsWith('--clients=')) {
      args.clientsExplicit = true;
      args.clients = a.slice('--clients='.length).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      if (args.clients.length === 0) throw new Error('--clients requires a comma-separated list');
    } else throw new Error(`unknown option: ${a}`);
  }
  if (!args.clients || args.clients.length === 0) args.clients = ['codex', 'zcode', 'trae'];
  const invalid = args.clients.filter((client) => !['codex', 'zcode', 'trae'].includes(client));
  if (invalid.length > 0) throw new Error(`unknown clients: ${invalid.join(', ')}`);
  if (new Set(args.clients).size !== args.clients.length) {
    throw new Error('--clients must not contain duplicates');
  }
  if (args.adapterBuild && args.configureOnly) throw new Error('--adapter-build and --configure-only are mutually exclusive');
  if (args.rotateToken && args.configureOnly) throw new Error('--rotate-token requires a full Adapter Build upgrade and post-restart verification');
  if (args.rotateToken && args.noSpawnMcp) throw new Error('--rotate-token cannot be combined with --no-spawn-mcp');
  return args;
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: node scripts/upgrade-adapter.mjs [options]

Options:
  --dry-run                 预演，零写盘
  --clients <list>          目标客户端；已安装 Adapter 必须匹配已验证记录
  --rotate-token            轮换 Token（默认保留）
  --adapter-build <path>    新 Adapter .app Build
  --configure-only          仅刷新 MCP 配置
  --allow-unsigned-qa       仅本机 QA：允许未签名/自签名构建
  --no-spawn-mcp            跳过升级后 MCP 子进程握手
  --help, -h                显示帮助`);
    return;
  }

  log('INFO', `mode: ${args.dryRun ? 'dry-run' : 'live'}`);
  log('INFO', `requested clients: ${args.clients.join(', ')}${args.clientsExplicit ? ' (explicit)' : ' (default)'}`);
  log('INFO', `rotate-token: ${args.rotateToken}`);
  if (!args.adapterBuild && !args.configureOnly) {
    throw new Error('--adapter-build is required for upgrade; use --configure-only to refresh MCP configuration only');
  }
  const releaseLock = args.dryRun ? () => {} : acquireAdapterOperationLock();
  process.once('exit', releaseLock);
  for (const root of [`${BACKUPS_DIR}/apps`, `${BACKUPS_DIR}/upgrades`, `${BACKUPS_DIR}/restores`]) {
    await recoverInterruptedAppTransactions(root, {
      dryRun: args.dryRun,
      expectedTargetApp: '/Applications/Clash Verge.app',
    });
  }
  await assertNoActiveAcceptance('starting another upgrade');

  // 1. 读取现有凭据
  log('INFO', `reading existing credentials: ${CREDENTIALS_PATH}`);
  const existing = await readCredentialsStrict(CREDENTIALS_PATH);
  log('OK', `existing credentials: protocolVersion=${existing.protocolVersion} endpoint=${existing.endpoint} installationId=${existing.installationId} token=<redacted>`);

  const appInfo = await detectClashVergeApp();
  let existingQaAdapterValid = false;
  if (appInfo.detected && !appInfo.supported && args.allowUnsignedQa) {
    const currentInspection = await validateAdapterBuild(appInfo.appPath, STAGING_DIR, true, {
      expectedVersion: '2.5.1',
      allowUnsignedQa: true,
      allowUnnotarizedQa: true,
    });
    existingQaAdapterValid = currentInspection.valid;
  }
  if (!appInfo.detected || (!appInfo.supported && !existingQaAdapterValid) || appInfo.multipleInstallations) {
    throw new Error(`cannot safely upgrade Clash Verge: ${appInfo.supportReason ?? 'ambiguous installation'}`);
  }
  let officialRecovery = null;
  let installedAcceptance = null;
  let recordedClientPaths = null;
  if (args.adapterBuild && !appInfo.isAdapterBuild) {
    throw new Error('upgrade requires an installed Adapter Build; use install-adapter.mjs for an official Clash Verge App');
  }
  if (appInfo.isAdapterBuild) {
    officialRecovery = await findLatestOfficialBackupManifest();
    if (!officialRecovery) {
      throw new Error('installed Adapter has no verified official restore lineage; refusing upgrade');
    }
    const expectedCurrentHash = officialRecovery.manifest.currentAdapterHash
      ?? officialRecovery.manifest.adapterBuild?.hash;
    if (typeof expectedCurrentHash !== 'string' || expectedCurrentHash !== appInfo.bundleHash) {
      throw new Error('installed Adapter hash does not match its recorded install lineage');
    }
    installedAcceptance = await loadVerifiedInstalledAcceptance(officialRecovery.manifest);
    args.clients = resolveManagedClientSelection(
      args.clients,
      args.clientsExplicit,
      installedAcceptance.journal.clients.map((client) => client.name),
    );
    recordedClientPaths = Object.fromEntries(
      installedAcceptance.journal.clients.map((client) => [client.name, client.path]),
    );
    log('INFO', `managed clients selected from verified lineage: ${args.clients.join(', ')}`);
  }

  // 2. 解析 Controller 配置（从受安装记录约束的客户端配置提取，保持一致）
  const clientPaths = recordedClientPaths ?? getClientConfigPaths(args.clients);
  const controller = await resolveController(clientPaths);
  if (!controller) {
    log('ERROR', 'Controller configuration not found. Cannot upgrade without Controller config.');
    log('ERROR', 'Run install-adapter.mjs first, or set CLASH_CONTROLLER_URL and CLASH_CONTROLLER_SECRET.');
    process.exit(1);
  }
  log('OK', `Controller resolved from: ${controller.source}`);
  if (existingQaAdapterValid) log('WARN', 'existing unsigned Adapter accepted only because --allow-unsigned-qa was explicit');
  if (appInfo.running && !args.configureOnly && !args.dryRun) {
    throw new Error('Clash Verge is running; quit it before upgrading the Adapter Build');
  }
  let buildValidation = null;
  if (args.adapterBuild) {
    buildValidation = await validateAdapterBuild(args.adapterBuild, STAGING_DIR, args.dryRun, {
      expectedVersion: appInfo.version,
      allowUnsignedQa: args.allowUnsignedQa,
    });
    if (!buildValidation.valid) throw new Error(`Adapter Build validation failed: ${buildValidation.errors.join('; ')}`);
  }

  const activeProfileSnapshot = await readActiveProfileSnapshot();
  log('INFO', `activeProfileUid=${activeProfileSnapshot.uid ?? 'UNVERIFIED'}`);
  if (buildValidation && !args.configureOnly && !args.dryRun && !activeProfileSnapshot.verified) {
    throw new Error('cannot begin a recoverable upgrade because the active Profile UID is unverified');
  }

  let creds = existing;
  if (args.rotateToken) {
    creds = {
      protocolVersion: existing.protocolVersion,
      endpoint: existing.endpoint,
      token: generateToken(),
      createdAt: Date.now(),
      installationId: existing.installationId,
    };
  }

  const transaction = {
    appInstall: null,
    clientBackups: [],
    credentialsChanged: false,
    lineageUpdated: false,
    previousLineage: officialRecovery ? structuredClone(officialRecovery.manifest) : null,
  };
  let acceptanceRecord = null;
  if (buildValidation && !args.configureOnly && !args.dryRun) {
    const operationId = `accept-${generateInstallationId()}`;
    const backupRoot = join(ACCEPTANCE_ASSETS_ROOT, operationId);
    const appBefore = await createVerifiedAppBackup({
      sourceApp: FIXED_CLASH_VERGE_APP,
      backupApp: join(backupRoot, 'app-before', 'Clash Verge.app'),
      backupRoot,
      expectedHash: appInfo.bundleHash,
    });
    const credentialsBefore = await createAcceptanceFileBackup({
      sourcePath: CREDENTIALS_PATH,
      backupPath: join(backupRoot, 'credentials.before.json'),
      backupRoot,
    });
    const created = await createAcceptanceJournal({
      root: ACCEPTANCE_ROOT,
      operationId,
      operationType: 'upgrade',
      targetApp: FIXED_CLASH_VERGE_APP,
      backupRoot,
      app: {
        before: appBefore,
        after: { exists: true, hash: buildValidation.hash },
      },
      credentials: {
        path: CREDENTIALS_PATH,
        before: credentialsBefore,
        after: {
          exists: true,
          hash: sha256Text(`${JSON.stringify(creds, null, 2)}\n`),
        },
      },
      clients: [],
      expectedRuntime: {
        protocolVersion: buildValidation.manifest.adapterProtocolVersion,
        vergeVersion: buildValidation.version,
        adapterBuildId: buildValidation.manifest.adapterBuildId,
        installationId: creds.installationId,
        activeProfileUid: activeProfileSnapshot.uid,
        activeProfileUidVerified: activeProfileSnapshot.verified,
        requiredCapabilities: buildValidation.manifest.capabilities,
      },
      expectedTargetApp: FIXED_CLASH_VERGE_APP,
      credentialsPath: CREDENTIALS_PATH,
      allowedClientPaths: allowedAcceptanceClientPaths(installedAcceptance?.journal.clients),
    });
    acceptanceRecord = {
      ...created,
      constraints: acceptanceConstraints(
        created.journal,
        installedAcceptance?.journal.clients,
      ),
    };
    log('OK', `durable acceptance journal prepared: ${created.journalPath}`);
  }
  const rollback = async () => {
    const clientRestoreErrors = [];
    for (const item of transaction.clientBackups) {
      try {
        await restoreClientConfigBackup(item);
      } catch (error) {
        clientRestoreErrors.push(error instanceof Error ? error.message : String(error));
      }
    }
    if (transaction.credentialsChanged) await writeCredentialsAtomic(existing, false);
    if (transaction.lineageUpdated && officialRecovery && transaction.previousLineage) {
      await writePrivateJsonAtomic(officialRecovery.path, transaction.previousLineage);
    }
    if (transaction.appInstall) {
      await restoreOfficialApp({
        backupApp: transaction.appInstall.backupApp,
        targetApp: appInfo.appPath,
        stagingRoot: STAGING_DIR,
        journalRoot: `${BACKUPS_DIR}/restores`,
        allowUnsignedQa: args.allowUnsignedQa,
        expectedTargetHash: transaction.appInstall.installedHash,
        beforeSwap: assertClashVergeStopped,
      });
    }
    if (clientRestoreErrors.length > 0) {
      throw new Error(`client config rollback incomplete: ${clientRestoreErrors.join('; ')}`);
    }
  };

  try {
  // 3. 可选轮换 Token
  if (args.rotateToken) {
    log('INFO', 'rotating token (generating new 64-char token)...');
    transaction.credentialsChanged = !args.dryRun;
    await writeCredentialsAtomic(creds, args.dryRun);
  } else {
    log('INFO', 'keeping existing token (no --rotate-token)');
  }

  // 4. 更新同一受管理 MCP 配置（不新增 server key）(P0-2.7)
  log('INFO', `updating managed MCP config (key="${MCP_SERVER_KEY}") for: ${args.clients.join(', ')}`);
  for (const c of args.clients) {
    const beforeWrite = acceptanceRecord
      ? async (change) => {
        const before = await createAcceptanceFileBackup({
          sourcePath: change.configPath,
          backupPath: join(acceptanceRecord.journal.backupRoot, 'clients', `${c}.before`),
          backupRoot: acceptanceRecord.journal.backupRoot,
        });
        acceptanceRecord.journal = await addAcceptanceClientSnapshot({
          journalPath: acceptanceRecord.journalPath,
          ...acceptanceRecord.constraints,
          client: {
            name: c,
            path: resolve(change.configPath),
            before,
            after: { exists: true, hash: change.installedHash },
          },
        });
      }
      : undefined;
    const options = {
      beforeWrite,
      configPath: recordedClientPaths?.[c],
    };
    let result;
    if (c === 'codex') result = await configureCodex(controller, CREDENTIALS_PATH, args.dryRun, options);
    else if (c === 'zcode') result = await configureZcode(controller, CREDENTIALS_PATH, args.dryRun, options);
    else if (c === 'trae') result = await configureTrae(controller, CREDENTIALS_PATH, args.dryRun, options);
    else log('WARN', `unknown client: ${c}`);
    if (!args.dryRun && result?.configPath) transaction.clientBackups.push(result);
  }

  // 5. 升级后 MCP 子进程握手 (P0-2.5)
  if (!args.noSpawnMcp) {
    if (!args.dryRun) {
      log('INFO', 'spawning MCP subprocess for initialize/tools-list handshake...');
      const env = {
        CLASH_CONTROLLER_URL: controller.controllerUrl,
        CLASH_CONTROLLER_SECRET: controller.controllerSecret,
        CLASH_VERGE_ADAPTER_TOKEN_FILE: CREDENTIALS_PATH,
      };
      const handshake = await spawnMcpAndHandshake(env, 15000);
      if (!handshake.ok) {
        throw new Error(`MCP handshake failed: ${handshake.error}`);
      }
      log('OK', `MCP handshake success: ${handshake.tools.length} tools available`);
    } else {
      log('DRY-RUN', 'would spawn MCP subprocess and send initialize + tools/list');
    }
  }

  if (buildValidation && !args.dryRun && !args.configureOnly) {
    const finalAppInfo = await detectClashVergeApp();
    if (finalAppInfo.running) throw new Error('Clash Verge started during upgrade; quit it and retry');
    if (finalAppInfo.bundleHash !== appInfo.bundleHash || !finalAppInfo.isAdapterBuild) {
      throw new Error('target Adapter App changed after preflight');
    }
    transaction.appInstall = await installStagedApp({
      stagedApp: buildValidation.stagedApp,
      targetApp: appInfo.appPath,
      backupRoot: `${BACKUPS_DIR}/upgrades`,
      expectedStagedHash: buildValidation.hash,
      expectedTargetHash: appInfo.bundleHash,
      beforeSwap: assertClashVergeStopped,
    });
    if (transaction.appInstall.cleanupPending) {
      log('WARN', `App upgrade committed; post-commit cleanup will resume from ${transaction.appInstall.journalPath}`);
    }
  } else if (buildValidation && args.dryRun) {
    log('DRY-RUN', `would atomically upgrade ${appInfo.appPath}`);
  }

  if (buildValidation && officialRecovery) {
    if (args.dryRun) {
      log('DRY-RUN', `would link pending upgrade acceptance to ${officialRecovery.path}`);
    } else {
      officialRecovery.manifest.acceptanceJournalPath = acceptanceRecord?.journalPath ?? null;
      officialRecovery.manifest.acceptanceOperationId = acceptanceRecord?.journal.operationId ?? null;
      officialRecovery.manifest.acceptanceState = acceptanceRecord ? 'PENDING_RESTART' : null;
      officialRecovery.manifest.pendingAdapterHash = acceptanceRecord ? buildValidation.hash : null;
      officialRecovery.manifest.pendingAcceptanceOperationId = acceptanceRecord?.journal.operationId ?? null;
      officialRecovery.manifest.selectedClients = [...args.clients];
      await writePrivateJsonAtomic(officialRecovery.path, officialRecovery.manifest);
      transaction.lineageUpdated = true;
    }
  }

  if (acceptanceRecord) {
    acceptanceRecord.journal = await markAcceptancePendingRestart({
      journalPath: acceptanceRecord.journalPath,
      ...acceptanceRecord.constraints,
    });
  }

  log('INFO', 'upgrade summary:');
  log('INFO', `  credentials file: ${CREDENTIALS_PATH}`);
  log('INFO', `  installationId: ${creds.installationId} (preserved)`);
  log('INFO', `  token: ${args.rotateToken ? '<rotated, redacted>' : '<unchanged, redacted>'}`);
  log('INFO', `  MCP server key: "${MCP_SERVER_KEY}" (updated, not duplicated)`);

  log('OK', args.dryRun
    ? 'dry-run complete — no files modified'
    : args.configureOnly
      ? 'configuration refresh complete'
      : 'Adapter files upgraded; PENDING_RESTART until Clash Verge and MCP clients restart and verification passes');
  } catch (error) {
    if (!args.dryRun) {
      try {
        if (acceptanceRecord) {
          const durableRecord = await loadActiveAcceptance();
          if (!durableRecord
            || durableRecord.journal.operationId !== acceptanceRecord.journal.operationId) {
            throw new Error('RECOVERY_REQUIRED: durable acceptance journal is missing or changed');
          }
          await recoverAcceptanceEnvironment({
            record: durableRecord,
            allowUnsignedQa: args.allowUnsignedQa,
          });
        } else {
          await rollback();
        }
      } catch (rollbackError) {
        throw new Error(`RECOVERY_REQUIRED: ${error.message}; rollback failed: ${rollbackError.message}`);
      }
    }
    throw error;
  }
}

main().catch((e) => {
  log('ERROR', e instanceof Error ? e.message : String(e));
  process.exit(1);
});
