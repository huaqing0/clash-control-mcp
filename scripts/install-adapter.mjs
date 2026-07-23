#!/usr/bin/env node
// install-adapter.mjs — v0.5-D 整改 P0-1/P0-2
//
// 安装事务流程：
//   1. 只读探测 Clash Verge App（路径/Bundle ID/版本/架构/签名/运行状态/多安装/支持矩阵）
//   2. 不支持/多安装歧义时停止
//   3. 接收本地 Adapter Build（完整安装必须 --adapter-build <path>），在 staging 验证
//   4. 生成完整备份 manifest
//   5. 生成 Token + installationId，原子写入凭据文件（0700/0600）
//   6. 解析 Controller 配置（现有客户端配置或 Clash Verge 配置）
//      — 缺少 Controller Secret 时停止并返回人工步骤
//   7. 更新客户端配置（单 clash-control key，保留 Controller env vars + TOKEN_FILE）
//   8. 安装后启动 MCP 子进程完成 initialize/tools-list 握手
//   9. 任何中途失败 → 恢复已修改的客户端配置和凭据
//
// 安全约束：
//   - 只用通过签名/公证/协议验证的 staged .app 替换目标，失败自动回滚
//   - 不切换 Profile、不修改订阅、不修改网络
//   - Token 仅写入凭据文件（0600），不出现在命令行/进程列表/stdout/日志
//   - dry-run 零写盘（包括不 mkdir）
//   - 不覆盖用户手写配置或其他 MCP Server
//
// Usage: node scripts/install-adapter.mjs --adapter-build <path> [--clients codex,zcode,trae] [--no-spawn-mcp]

import {
  ADAPTER_DIR, CREDENTIALS_PATH, DEFAULT_ENDPOINT, MCP_SERVER_KEY, BACKUPS_DIR, STAGING_DIR,
  generateToken, generateInstallationId, ts, log, projectRoot, serverEntry,
  detectClashVergeApp, validateAdapterBuild, writeBackupManifest,
  readActiveProfileSnapshot,
  writeCredentialsAtomic, readCredentialsStrict,
  getClientConfigPaths, resolveController,
  configureCodex, configureZcode, configureTrae,
  spawnMcpAndHandshake, installStagedApp, restoreOfficialApp, recoverInterruptedAppTransactions,
  acquireAdapterOperationLock, createVerifiedAppBackup, sha256Text,
  restoreClientConfigBackup,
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
  loadActiveAcceptance,
  recoverAcceptanceEnvironment,
} from './adapter-acceptance-runtime.mjs';
import { existsSync } from 'node:fs';
import { unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';

function parseArgs(argv) {
  const args = { dryRun: false, clients: null, adapterBuild: null, configureOnly: false, allowUnsignedQa: false, noSpawnMcp: false, help: false };
  const list = argv.slice(2);
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--no-spawn-mcp') args.noSpawnMcp = true;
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
    else if (a === '--clients') {
      const value = list[++i];
      if (!value || value.startsWith('--')) throw new Error('--clients requires a comma-separated list');
      args.clients = value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    } else if (a.startsWith('--clients=')) {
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
  return args;
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: node scripts/install-adapter.mjs [options]

Options:
  --dry-run                 预演，零写盘
  --clients <list>          目标客户端（codex,zcode,trae），默认全部
  --adapter-build <path>    本地 Adapter Build 路径（.app），用于 staging 验证
  --configure-only          只配置 MCP；不声称完成 Adapter 安装
  --allow-unsigned-qa       仅本机 QA：允许未签名/自签名构建
  --no-spawn-mcp            跳过安装后 MCP 子进程握手
  --help, -h                显示帮助`);
    return;
  }

  log('INFO', `mode: ${args.dryRun ? 'dry-run' : 'live'}`);
  log('INFO', `clients: ${args.clients.join(', ')}`);
  log('INFO', `adapter-build: ${args.adapterBuild ?? '(none — staging validation skipped)'}`);

  if (!args.adapterBuild && !args.configureOnly) {
    throw new Error('--adapter-build is required for install; use --configure-only for MCP configuration only');
  }
  const releaseLock = args.dryRun ? () => {} : acquireAdapterOperationLock();
  process.once('exit', releaseLock);
  for (const root of [`${BACKUPS_DIR}/apps`, `${BACKUPS_DIR}/upgrades`, `${BACKUPS_DIR}/restores`]) {
    await recoverInterruptedAppTransactions(root, {
      dryRun: args.dryRun,
      expectedTargetApp: '/Applications/Clash Verge.app',
    });
  }
  await assertNoActiveAcceptance('starting another install');

  // ================================================================
  // 步骤 1：只读探测 Clash Verge App (P0-1.1)
  // ================================================================
  log('INFO', 'step 1: detecting Clash Verge App (read-only)...');
  const appInfo = await detectClashVergeApp();

  if (!appInfo.detected) {
    throw new Error(`Clash Verge not found at ${appInfo.appPath}`);
  } else {
    log('OK', `Clash Verge detected: ${appInfo.appPath}`);
    log('INFO', `  version=${appInfo.version ?? 'unknown'}, arch=${appInfo.arch ?? 'unknown'}, signed=${appInfo.signed}, gatekeeperAccepted=${appInfo.notarized}, running=${appInfo.running}`);
    log('INFO', `  bundleId=${appInfo.bundleId ?? 'unknown'}, signingIdentity=${appInfo.signingIdentity ?? 'unknown'}`);

    if (appInfo.multipleInstallations) {
      log('ERROR', `multiple Clash Verge installations detected — ambiguous, refusing to proceed`);
      log('ERROR', 'please remove extra installations and retry, or contact Codex for manual installation');
      process.exit(1);
    }

    if (!appInfo.supported) {
      log('ERROR', `Clash Verge installation is not eligible: ${appInfo.supportReason}`);
      process.exit(1);
    }
    if (args.adapterBuild && appInfo.isAdapterBuild) {
      throw new Error('an Adapter Build is already installed; use upgrade-adapter.mjs instead of install');
    }
    log('OK', `support matrix: ${appInfo.supportReason}`);
    if (appInfo.running && !args.configureOnly && !args.dryRun) {
      throw new Error('Clash Verge is running; quit it before installing the Adapter Build');
    }
  }

  // ================================================================
  // 步骤 2：Adapter Build staging 验证 (P0-1.4)
  // ================================================================
  let buildValidation = null;
  if (args.adapterBuild) {
    log('INFO', `step 2: validating Adapter Build in staging: ${args.adapterBuild}`);
    buildValidation = await validateAdapterBuild(args.adapterBuild, STAGING_DIR, args.dryRun, {
      expectedVersion: appInfo.version,
      allowUnsignedQa: args.allowUnsignedQa,
    });
    if (!buildValidation.valid) {
      log('ERROR', 'Adapter Build validation failed:');
      for (const err of buildValidation.errors) log('ERROR', `  ${err}`);
      process.exit(1);
    }
    log('OK', `Adapter Build valid: hash=${buildValidation.hash?.slice(0, 16)}... version=${buildValidation.version} arch=${buildValidation.architecture} signed=${buildValidation.signed}`);
  } else {
    log('INFO', 'step 2: skipping Adapter Build staging (no --adapter-build specified)');
  }

  // ================================================================
  // 步骤 3：解析 Controller 配置 (P0-2.3/P0-2.4)
  // 缺少 Controller Secret 时停止并返回人工步骤
  // ================================================================
  log('INFO', 'step 3: resolving Controller configuration...');
  const clientPaths = getClientConfigPaths(args.clients);
  const controller = await resolveController(clientPaths);

  if (!controller) {
    log('ERROR', 'Controller configuration not found.');
    log('ERROR', 'Cannot write a config that would fail to start. Manual steps:');
    log('ERROR', '  1. Start Clash Verge Rev');
    log('ERROR', '  2. Ensure external-controller and secret are set in clash-verge.yaml');
    log('ERROR', '  3. Or set CLASH_CONTROLLER_URL and CLASH_CONTROLLER_SECRET environment variables');
    log('ERROR', '  4. Re-run this installer');
    process.exit(1);
  }

  log('OK', `Controller resolved from: ${controller.source}`);
  log('INFO', `  controllerUrl=${controller.controllerUrl}`);
  log('INFO', '  controllerSecret=<redacted>');
  const activeProfileSnapshot = await readActiveProfileSnapshot();
  log('INFO', `  activeProfileUid=${activeProfileSnapshot.uid ?? 'UNVERIFIED'}`);
  if (buildValidation && !args.configureOnly && !args.dryRun && !activeProfileSnapshot.verified) {
    throw new Error('cannot begin a recoverable install because the active Profile UID is unverified');
  }

  // ================================================================
  // 步骤 4：生成 Token + installationId
  // ================================================================
  const credentialsExisted = existsSync(CREDENTIALS_PATH);
  const previousCredentials = credentialsExisted ? await readCredentialsStrict(CREDENTIALS_PATH) : null;
  if (args.configureOnly && appInfo.isAdapterBuild && appInfo.running && !previousCredentials) {
    throw new Error('running Adapter has no readable shared credentials; quit Clash Verge and perform a full repair install');
  }
  log('INFO', previousCredentials ? 'step 4: reusing existing credentials...' : 'step 4: generating credentials...');
  const creds = previousCredentials ?? {
    protocolVersion: 'v1',
    endpoint: DEFAULT_ENDPOINT,
    token: generateToken(),
    createdAt: Date.now(),
    installationId: generateInstallationId(),
  };
  const installationId = creds.installationId;

  // ================================================================
  // 事务状态机 (P0-1.6)：任何中途失败都恢复已修改的配置
  // ================================================================
  const transaction = {
    state: 'INIT',
    credentialsWritten: false,
    clientBackups: [],
    clientUpdated: [],
    appInstall: null,
    credentialsExisted,
    previousCredentials,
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
      operationType: 'install',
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
        installationId,
        activeProfileUid: activeProfileSnapshot.uid,
        activeProfileUidVerified: activeProfileSnapshot.verified,
        requiredCapabilities: buildValidation.manifest.capabilities,
      },
      expectedTargetApp: FIXED_CLASH_VERGE_APP,
      credentialsPath: CREDENTIALS_PATH,
      allowedClientPaths: allowedAcceptanceClientPaths(),
    });
    acceptanceRecord = {
      ...created,
      constraints: acceptanceConstraints(created.journal),
    };
    log('OK', `durable acceptance journal prepared: ${created.journalPath}`);
  }

  function setState(s) { transaction.state = s; log('INFO', `transaction state: ${s}`); }

  async function rollback() {
    log('WARN', `rolling back transaction (state=${transaction.state})...`);
    const clientRestoreErrors = [];
    // 回滚客户端配置
    for (const clientBackup of transaction.clientBackups) {
      try {
        const restored = await restoreClientConfigBackup(clientBackup);
        log('OK', `client rollback ${restored.status.toLowerCase()}: ${restored.configPath}`);
      } catch (e) {
        const detail = e instanceof Error ? e.message : String(e);
        clientRestoreErrors.push(detail);
        log('ERROR', `failed to restore client config: ${detail}`);
      }
    }
    // 删除凭据文件
    if (transaction.credentialsWritten) {
      if (transaction.credentialsExisted && transaction.previousCredentials) {
        await writeCredentialsAtomic(transaction.previousCredentials, false);
      } else if (existsSync(CREDENTIALS_PATH)) {
        await unlink(CREDENTIALS_PATH);
      }
    }
    if (transaction.appInstall) {
      try {
        await restoreOfficialApp({
          backupApp: transaction.appInstall.backupApp,
          targetApp: appInfo.appPath,
          stagingRoot: STAGING_DIR,
          journalRoot: `${BACKUPS_DIR}/restores`,
          allowUnsignedQa: args.allowUnsignedQa,
          expectedTargetHash: transaction.appInstall.installedHash,
          beforeSwap: assertClashVergeStopped,
        });
      } catch (error) {
        throw new Error(`RECOVERY_REQUIRED: App restore failed: ${error.message}`);
      }
    }
    if (clientRestoreErrors.length > 0) {
      throw new Error(`client config rollback incomplete: ${clientRestoreErrors.join('; ')}`);
    }
    log('WARN', 'rollback complete');
  }

  try {
    // ================================================================
    // 步骤 5：写入凭据文件 (P0-1.6 事务步骤)
    // ================================================================
    setState('WRITING_CREDENTIALS');
    if (!previousCredentials) {
      // Register rollback intent before the atomic write so any ambiguous
      // post-rename error cannot leave an untracked credentials file.
      transaction.credentialsWritten = !args.dryRun;
      await writeCredentialsAtomic(creds, args.dryRun);
    } else {
      log('INFO', 'existing credentials left unchanged');
    }

    // ================================================================
    // 步骤 6：更新客户端配置 (P0-2: 单 clash-control key)
    // ================================================================
    setState('UPDATING_CLIENTS');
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
      let result;
      if (c === 'codex') result = await configureCodex(controller, CREDENTIALS_PATH, args.dryRun, { beforeWrite });
      else if (c === 'zcode') result = await configureZcode(controller, CREDENTIALS_PATH, args.dryRun, { beforeWrite });
      else if (c === 'trae') result = await configureTrae(controller, CREDENTIALS_PATH, args.dryRun, { beforeWrite });
      else { log('WARN', `unknown client: ${c}`); continue; }

      if (!args.dryRun && result?.configPath) transaction.clientBackups.push(result);
      if (!args.dryRun && result?.configPath) transaction.clientUpdated.push(result.configPath);
    }

    // ================================================================
    // 步骤 8：安装后 MCP 子进程握手 (P0-2.5)
    // ================================================================
    if (!args.noSpawnMcp) {
      setState('SPAWNING_MCP');
      if (!args.dryRun) {
        log('INFO', 'step 8: spawning MCP subprocess for initialize/tools-list handshake...');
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
        const toolNames = handshake.tools.map((t) => t.name).sort();
        log('INFO', `  tools: ${toolNames.join(', ')}`);
      } else {
        log('DRY-RUN', 'would spawn MCP subprocess and send initialize + tools/list');
      }
    } else {
      log('INFO', 'step 8: skipping MCP subprocess handshake (--no-spawn-mcp)');
    }

    // App replacement is deliberately last: credentials, client config and MCP
    // startup are proven before the official App is displaced.
    if (buildValidation && !args.dryRun && !args.configureOnly) {
      setState('INSTALLING_APP');
      const finalAppInfo = await detectClashVergeApp();
      if (finalAppInfo.running) throw new Error('Clash Verge started during installation; quit it and retry');
      if (finalAppInfo.bundleHash !== appInfo.bundleHash || finalAppInfo.isAdapterBuild) {
        throw new Error('target Clash Verge App changed after preflight');
      }
      transaction.appInstall = await installStagedApp({
        stagedApp: buildValidation.stagedApp,
        targetApp: appInfo.appPath,
        backupRoot: `${BACKUPS_DIR}/apps`,
        expectedStagedHash: buildValidation.hash,
        expectedTargetHash: appInfo.bundleHash,
        beforeSwap: assertClashVergeStopped,
      });
      if (transaction.appInstall.cleanupPending) {
        log('WARN', `App install committed; post-commit cleanup will resume from ${transaction.appInstall.journalPath}`);
      }
    } else if (buildValidation && args.dryRun) {
      log('DRY-RUN', `would back up and replace ${appInfo.appPath} with validated build`);
    }

    // The discoverable uninstall manifest is written only after all required
    // installation steps have succeeded.
    if (buildValidation) {
      setState('WRITING_MANIFEST');
      await writeBackupManifest({
        operation: 'install',
        originalApp: appInfo,
        adapterBuild: {
          hash: buildValidation.hash,
          bundleId: buildValidation.bundleId,
          version: buildValidation.version,
          architecture: buildValidation.architecture,
          signed: buildValidation.signed,
          manifest: buildValidation.manifest,
        },
        appBackupPath: acceptanceRecord?.journal.app.before.backupPath
          ?? transaction.appInstall?.backupApp
          ?? null,
        clientConfigBackups: Object.fromEntries(
          transaction.clientBackups
            .filter((b) => b.configPath && b.backupPath)
            .map((b) => [b.configPath, b.backupPath]),
        ),
        activeProfileUid: activeProfileSnapshot.uid,
        activeProfileUidVerified: activeProfileSnapshot.verified,
        currentAdapterHash: buildValidation.hash,
        appTransactionJournalPath: transaction.appInstall?.journalPath ?? null,
        acceptanceJournalPath: acceptanceRecord?.journalPath ?? null,
        acceptanceOperationId: acceptanceRecord?.journal.operationId ?? null,
        acceptanceState: acceptanceRecord ? 'PENDING_RESTART' : null,
        pendingAdapterHash: acceptanceRecord ? buildValidation.hash : null,
        pendingAcceptanceOperationId: acceptanceRecord?.journal.operationId ?? null,
        selectedClients: args.clients,
      }, args.dryRun);
    }

    if (acceptanceRecord) {
      acceptanceRecord.journal = await markAcceptancePendingRestart({
        journalPath: acceptanceRecord.journalPath,
        ...acceptanceRecord.constraints,
      });
    }

    setState('DONE');
    log('INFO', 'installation summary:');
    log('INFO', `  credentials file: ${CREDENTIALS_PATH}`);
    log('INFO', `  endpoint: ${DEFAULT_ENDPOINT}`);
    log('INFO', `  installationId: ${installationId}`);
    log('INFO', `  MCP server key: "${MCP_SERVER_KEY}" (single server, not dual)`);
    log('INFO', '  token: <redacted, stored only in credentials file>');
    log('INFO', 'next steps: restart Clash Verge and MCP clients, then run verify-adapter-install.mjs');

    const action = args.configureOnly ? 'configuration' : 'install';
    log('OK', args.dryRun
      ? `dry-run complete — ${action} not applied`
      : args.configureOnly
        ? 'configuration complete'
        : 'Adapter files installed; PENDING_RESTART until Clash Verge and MCP clients restart and verification passes');
  } catch (e) {
    log('ERROR', `installation failed at state ${transaction.state}: ${e instanceof Error ? e.message : String(e)}`);
    if (!args.dryRun) {
      try {
        if (acceptanceRecord) {
          log('WARN', 'recovering through the durable acceptance journal...');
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
        throw new Error(`RECOVERY_REQUIRED: ${e instanceof Error ? e.message : String(e)}; rollback failed: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`);
      }
    }
    throw e;
  }
}

main().catch((e) => {
  log('ERROR', e instanceof Error ? e.message : String(e));
  process.exit(1);
});
