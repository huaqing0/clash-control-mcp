#!/usr/bin/env node
// verify-adapter-install.mjs — v0.5-D 整改 P0-2
//
// 验证安装与跨重启验收收口
//
// 验证内容：
//   1. 凭据文件存在且权限正确（0600、owner、regular file、nlink=1、schema 合法）
//   2. 客户端配置包含 CLASH_VERGE_ADAPTER_TOKEN_FILE 指向凭据文件
//   3. 客户端配置包含 CLASH_CONTROLLER_URL + CLASH_CONTROLLER_SECRET（不会启动失败）
//   4. --check-health 时用 Token 验证健康端点，并确认错误 Token 被拒绝
//   5. --spawn-mcp 时启动 MCP 子进程完成 initialize/tools-list
//
// 无 active acceptance journal 时只读诊断；有 active journal 时会提交验收状态，
// 并且仅在显式传入 --recover-on-failure 后才允许恢复 App、凭据和客户端配置。
// 不刷新订阅、不切换 Profile/节点，也不修改 Clash 网络设置。
//
// Usage: node scripts/verify-adapter-install.mjs [--clients codex,zcode,trae] [--check-health] [--spawn-mcp]

import {
  CREDENTIALS_PATH, MCP_SERVER_KEY, TOML_MARKER_START, TOML_MARKER_END,
  log, getClientConfigPaths, readCredentialsStrict, spawnMcpAndHandshake,
  resolveController, nodePath, serverEntry, acquireAdapterOperationLock,
  readClientConfigStrict, fetchTextBounded,
} from './adapter-install-lib.mjs';
import { inspectAdapterApp } from './adapter-app-transaction.mjs';
import { execFile } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import {
  markAcceptanceVerified,
  readAcceptanceJournal,
} from './adapter-acceptance.mjs';
import {
  commitVerifiedAcceptanceLineage,
  loadActiveAcceptance,
  recoverAcceptanceEnvironment,
} from './adapter-acceptance-runtime.mjs';

const execFileAsync = promisify(execFile);
const EXPECTED_ADAPTER_EXECUTABLE = '/Applications/Clash Verge.app/Contents/MacOS/clash-verge';

function parseArgs(argv) {
  const args = {
    dryRun: false,
    clients: null,
    clientsExplicit: false,
    checkHealth: false,
    spawnMcp: false,
    recoverOnFailure: false,
    allowUnsignedQa: false,
    help: false,
  };
  const list = argv.slice(2);
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    if (a === '--dry-run') args.dryRun = true;
    else if (a === '--clients') {
      const value = list[++i];
      if (!value || value.startsWith('--')) throw new Error('--clients requires a comma-separated list');
      args.clients = value.split(',').map((client) => client.trim().toLowerCase()).filter(Boolean);
      args.clientsExplicit = true;
    }
    else if (a.startsWith('--clients=')) {
      args.clients = a.slice('--clients='.length).split(',').map((value) => value.trim().toLowerCase()).filter(Boolean);
      if (args.clients.length === 0) throw new Error('--clients requires a comma-separated list');
      args.clientsExplicit = true;
    }
    else if (a === '--check-health') args.checkHealth = true;
    else if (a === '--spawn-mcp') args.spawnMcp = true;
    else if (a === '--recover-on-failure') args.recoverOnFailure = true;
    else if (a === '--allow-unsigned-qa') args.allowUnsignedQa = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else throw new Error(`unknown option: ${a}`);
  }
  if (!args.clients || args.clients.length === 0) args.clients = ['codex', 'zcode', 'trae'];
  const invalid = args.clients.filter((client) => !['codex', 'zcode', 'trae'].includes(client));
  if (invalid.length > 0) throw new Error(`unknown clients: ${invalid.join(', ')}`);
  if (args.dryRun && args.recoverOnFailure) {
    throw new Error('--dry-run cannot be combined with --recover-on-failure');
  }
  return args;
}

// 验证凭据文件：regular file、nlink=1、mode 0600、owner=current uid、schema
async function verifyCredentials() {
  log('INFO', `verifying credentials file: ${CREDENTIALS_PATH}`);
  try {
    const creds = await readCredentialsStrict(CREDENTIALS_PATH);
    log('OK', `credentials valid: protocolVersion=${creds.protocolVersion} endpoint=${creds.endpoint} installationId=${creds.installationId} token=<redacted>`);
    return creds;
  } catch (e) {
    log('ERROR', `credentials verification failed: ${e.message}`);
    return null;
  }
}

async function readVerifiedClientConfig(path, label) {
  try {
    const snapshot = await readClientConfigStrict(path);
    return snapshot.content;
  } catch (error) {
    log('WARN', `${label} config could not be read safely: ${error.message}`);
    return null;
  }
}

function decodeTomlString(value) {
  const trimmed = value.trim();
  if (trimmed.startsWith('"')) {
    try {
      const decoded = JSON.parse(trimmed);
      return typeof decoded === 'string' ? decoded : null;
    } catch { return null; }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  return null;
}

function decodeTomlStringArray(value) {
  const trimmed = value.trim();
  try {
    const decoded = JSON.parse(trimmed);
    return Array.isArray(decoded) && decoded.every((entry) => typeof entry === 'string') ? decoded : null;
  } catch {
    const match = trimmed.match(/^\[\s*'([^']*)'\s*\]$/);
    return match ? [match[1]] : null;
  }
}

function parseTomlAssignments(lines) {
  const values = {};
  for (const line of lines) {
    const match = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*(.*?)\s*(?:#.*)?$/);
    if (match) values[match[1]] = match[2];
  }
  return values;
}

/** Parse the single canonical Codex clash-control table, with or without legacy markers. */
export function parseCodexMcpServer(text) {
  if (typeof text !== 'string') return null;
  const lines = text.split(/\r?\n/);
  const tablePattern = /^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.\s*(?:clash-control|"clash-control"|'clash-control')(?:\s*\.\s*(env|"env"|'env'))?\s*\]\s*(?:#.*)?$/;
  const sections = [];
  for (let index = 0; index < lines.length; index++) {
    const match = lines[index].match(tablePattern);
    if (!match) continue;
    let end = index + 1;
    while (end < lines.length && !/^\s*\[.*\]\s*(?:#.*)?$/.test(lines[end])) end++;
    sections.push({ kind: match[1] ? 'env' : 'server', lines: lines.slice(index + 1, end) });
  }
  const servers = sections.filter((section) => section.kind === 'server');
  const envs = sections.filter((section) => section.kind === 'env');
  if (servers.length !== 1 || envs.length !== 1) return null;

  const server = parseTomlAssignments(servers[0].lines);
  const env = parseTomlAssignments(envs[0].lines);
  const command = decodeTomlString(server.command ?? '');
  const args = decodeTomlStringArray(server.args ?? '');
  const controllerUrl = decodeTomlString(env.CLASH_CONTROLLER_URL ?? '');
  const controllerSecret = decodeTomlString(env.CLASH_CONTROLLER_SECRET ?? '');
  const tokenFile = decodeTomlString(env.CLASH_VERGE_ADAPTER_TOKEN_FILE ?? '');
  if (!command || !args || !controllerUrl || !controllerSecret || !tokenFile) return null;
  return { command, args, controllerUrl, controllerSecret, tokenFile };
}

// 验证 Codex TOML 配置
export async function verifyCodex(recordedPath = null) {
  const codex = recordedPath ?? getClientConfigPaths(['codex']).codex;
  log('INFO', `verifying Codex config: ${codex}`);
  const text = await readVerifiedClientConfig(codex, 'Codex');
  if (text === null) return false;
  const markerStartCount = text.split(TOML_MARKER_START).length - 1;
  const markerEndCount = text.split(TOML_MARKER_END).length - 1;
  if (markerStartCount !== markerEndCount || markerStartCount > 1) {
    log('WARN', 'Codex managed markers are malformed or duplicated');
    return false;
  }
  const server = parseCodexMcpServer(text);
  if (!server) {
    log('WARN', 'Codex clash-control table is missing, duplicated, or not safely parseable');
    return false;
  }
  if (server.command !== nodePath() || server.args.length !== 1 || server.args[0] !== serverEntry()) {
    log('WARN', 'Codex command/args do not point to this packaged MCP');
    return false;
  }
  if (server.tokenFile !== CREDENTIALS_PATH) {
    log('WARN', `Codex TOKEN_FILE path does not match the installed credentials path`);
    return false;
  }

  log('OK', `Codex config OK: TOKEN_FILE + Controller env vars present`);
  return true;
}

export async function verifyZcode(recordedPath = null) {
  const zcode = recordedPath ?? getClientConfigPaths(['zcode']).zcode;
  log('INFO', `verifying ZCode config: ${zcode}`);
  const text = await readVerifiedClientConfig(zcode, 'ZCode');
  if (text === null) return false;
  const data = JSON.parse(text);
  const server = data?.mcp?.servers?.[MCP_SERVER_KEY];
  if (!server) { log('WARN', `ZCode config missing server "${MCP_SERVER_KEY}"`); return false; }

  const env = server.env || {};
  if (server.command !== nodePath()
    || !Array.isArray(server.args)
    || server.args.length !== 1
    || server.args[0] !== serverEntry()) {
    log('WARN', 'ZCode command/args do not point to this packaged MCP');
    return false;
  }
  if (!env.CLASH_VERGE_ADAPTER_TOKEN_FILE) { log('WARN', `ZCode missing TOKEN_FILE`); return false; }
  if (!env.CLASH_CONTROLLER_URL) { log('WARN', `ZCode missing CLASH_CONTROLLER_URL`); return false; }
  if (!env.CLASH_CONTROLLER_SECRET) { log('WARN', `ZCode missing CLASH_CONTROLLER_SECRET`); return false; }
  if (env.CLASH_VERGE_ADAPTER_TOKEN_FILE !== CREDENTIALS_PATH) {
    log('WARN', `ZCode TOKEN_FILE -> ${env.CLASH_VERGE_ADAPTER_TOKEN_FILE} (expected ${CREDENTIALS_PATH})`);
    return false;
  }

  log('OK', `ZCode config OK: TOKEN_FILE + Controller env vars present`);
  return true;
}

export async function verifyTrae(recordedPath = null) {
  const trae = recordedPath ?? getClientConfigPaths(['trae']).trae;
  log('INFO', `verifying TRAE config: ${trae ?? 'null'}`);
  if (!trae) { log('WARN', 'TRAE config path could not be determined'); return false; }
  const text = await readVerifiedClientConfig(trae, 'TRAE');
  if (text === null) return false;
  const data = JSON.parse(text);
  const server = data?.mcpServers?.[MCP_SERVER_KEY];
  if (!server) { log('WARN', `TRAE config missing server "${MCP_SERVER_KEY}"`); return false; }

  const env = server.env || {};
  if (server.command !== nodePath()
    || !Array.isArray(server.args)
    || server.args.length !== 1
    || server.args[0] !== serverEntry()) {
    log('WARN', 'TRAE command/args do not point to this packaged MCP');
    return false;
  }
  if (!env.CLASH_VERGE_ADAPTER_TOKEN_FILE) { log('WARN', `TRAE missing TOKEN_FILE`); return false; }
  if (!env.CLASH_CONTROLLER_URL) { log('WARN', `TRAE missing CLASH_CONTROLLER_URL`); return false; }
  if (!env.CLASH_CONTROLLER_SECRET) { log('WARN', `TRAE missing CLASH_CONTROLLER_SECRET`); return false; }
  if (env.CLASH_VERGE_ADAPTER_TOKEN_FILE !== CREDENTIALS_PATH) {
    log('WARN', `TRAE TOKEN_FILE -> ${env.CLASH_VERGE_ADAPTER_TOKEN_FILE} (expected ${CREDENTIALS_PATH})`);
    return false;
  }

  log('OK', `TRAE config OK: TOKEN_FILE + Controller env vars present`);
  return true;
}

const REQUIRED_ADAPTER_CAPABILITIES = [
  'profiles.list',
  'profiles.activate',
  'profiles.refresh',
  'operations.status',
  'operations.commit',
  'operations.rollback',
];

function parseAdapterJson(response, label) {
  try {
    return response.text ? JSON.parse(response.text) : {};
  } catch {
    throw new Error(`${label} returned invalid JSON`);
  }
}

export function parseListenerPids(stdout) {
  return [...new Set(
    stdout.split(/\r?\n/)
      .filter((line) => /^p\d+$/.test(line))
      .map((line) => Number(line.slice(1))),
  )];
}

export function parseProcessIdentity(stdout) {
  const match = stdout.trim().match(/^(\d+)\s+(.+)$/);
  if (!match) throw new Error('cannot parse Adapter listener process identity');
  return { uid: Number(match[1]), executable: match[2] };
}

async function assertAdapterListenerIdentity(credentials, expectedPid = null) {
  const endpoint = new URL(credentials.endpoint);
  const port = endpoint.port || '80';
  const { stdout: listenerStdout } = await execFileAsync('/usr/sbin/lsof', [
    '-nP',
    `-iTCP@127.0.0.1:${port}`,
    '-sTCP:LISTEN',
    '-Fp',
  ]);
  const pids = parseListenerPids(listenerStdout);
  if (pids.length !== 1) {
    throw new Error(`expected exactly one Adapter listener, found ${pids.length}`);
  }
  const pid = pids[0];
  if (expectedPid !== null && pid !== expectedPid) {
    throw new Error('Adapter listener process changed during verification');
  }

  const { stdout: processStdout } = await execFileAsync('/bin/ps', [
    '-p',
    String(pid),
    '-o',
    'uid=,comm=',
  ]);
  const identity = parseProcessIdentity(processStdout);
  if (typeof process.getuid === 'function' && identity.uid !== process.getuid()) {
    throw new Error('Adapter listener is not owned by the current user');
  }
  if (identity.executable !== EXPECTED_ADAPTER_EXECUTABLE) {
    throw new Error('Adapter listener executable does not match the installed Clash Verge App');
  }

  const { stdout: textMappings } = await execFileAsync('/usr/sbin/lsof', [
    '-a',
    '-p',
    String(pid),
    '-d',
    'txt',
    '-Fn',
  ]);
  const executableMappings = textMappings.split(/\r?\n/)
    .filter((line) => line.startsWith('n'))
    .map((line) => line.slice(1));
  if (!executableMappings.includes(EXPECTED_ADAPTER_EXECUTABLE)) {
    throw new Error('Adapter listener executable mapping does not match the installed App');
  }
  return pid;
}

// Secret-safe order: wrong-token challenge -> listener identity -> authenticated
// health -> real Profile read. The listener identity is rechecked afterward.
async function checkHealth(credentials, appInspection, expectedRuntime = null) {
  const url = `${credentials.endpoint}/adapter/v1/health`;
  log('INFO', `authenticated health check: GET ${url}`);
  try {
    if (expectedRuntime && credentials.installationId !== expectedRuntime.installationId) {
      throw new Error('credentials installationId does not match the acceptance journal');
    }
    log('INFO', 'negative authentication check...');
    const bad = await fetchTextBounded(
      url,
      { headers: { Authorization: 'Bearer definitely-wrong-token-0000000000' } },
      5_000,
      64 * 1024,
      'Adapter authentication response',
    );
    if (bad.status !== 401) throw new Error(`wrong bearer token returned HTTP ${bad.status}, expected 401`);

    log('INFO', 'Adapter listener identity check...');
    const listenerPid = await assertAdapterListenerIdentity(credentials);

    const res = await fetchTextBounded(
      url,
      { headers: { Authorization: `Bearer ${credentials.token}` } },
      5_000,
      2 * 1024 * 1024,
      'Adapter health response',
    );
    if (!res.ok) throw new Error(`health returned HTTP ${res.status}`);
    const body = parseAdapterJson(res, 'Adapter health');
    const expectedProtocol = expectedRuntime?.protocolVersion ?? credentials.protocolVersion;
    const expectedVersion = expectedRuntime?.vergeVersion ?? appInspection.version;
    const expectedBuildId = expectedRuntime?.adapterBuildId ?? appInspection.manifest?.adapterBuildId;
    const expectedCapabilities = expectedRuntime?.requiredCapabilities ?? REQUIRED_ADAPTER_CAPABILITIES;
    if (body?.ok !== true) throw new Error('health response did not report ok=true');
    if (body.protocolVersion !== expectedProtocol) throw new Error('health protocolVersion mismatch');
    if (body.vergeVersion !== expectedVersion) throw new Error('health vergeVersion mismatch');
    if (body.adapterBuildId !== expectedBuildId) throw new Error('health adapterBuildId mismatch');
    if (!Array.isArray(body.capabilities)
      || expectedCapabilities.some((capability) => !body.capabilities.includes(capability))) {
      throw new Error('health capability set is incomplete');
    }

    log('INFO', 'read-only Profile check...');
    const profilesResponse = await fetchTextBounded(
      `${credentials.endpoint}/adapter/v1/profiles`,
      { headers: { Authorization: `Bearer ${credentials.token}` } },
      5_000,
      2 * 1024 * 1024,
      'Adapter profiles response',
    );
    if (!profilesResponse.ok) throw new Error(`Profile read returned HTTP ${profilesResponse.status}`);
    const profilesBody = parseAdapterJson(profilesResponse, 'Adapter profiles');
    if (profilesBody?.ok !== true || !profilesBody.profiles || typeof profilesBody.profiles !== 'object') {
      throw new Error('Profile response schema is invalid');
    }
    const currentProfileUid = typeof profilesBody.profiles.current === 'string'
      ? profilesBody.profiles.current
      : null;
    if (expectedRuntime) {
      if (!expectedRuntime.activeProfileUidVerified) {
        throw new Error('acceptance journal did not verify the pre-install active Profile UID');
      }
      if (currentProfileUid !== expectedRuntime.activeProfileUid) {
        throw new Error('active Profile UID changed during installation');
      }
    }
    await assertAdapterListenerIdentity(credentials, listenerPid);
    log('OK', `listener identity and health/version/capabilities OK; bad authentication rejected; Profile read succeeded`);
    return { ok: true, health: body, currentProfileUid };
  } catch (e) {
    log('WARN', `Adapter runtime verification failed: ${e.message}`);
    return { ok: false, error: e.message, currentProfileUid: null };
  }
}

function parseCapabilitiesToolResult(result) {
  const text = result?.content?.find((item) => item?.type === 'text')?.text;
  if (typeof text !== 'string') throw new Error('clash.capabilities returned no text payload');
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object') throw new Error('clash.capabilities payload is invalid');
  return parsed;
}

function verifyMcpCapabilities(handshake, expectedRuntime = null) {
  if (!handshake.ok || handshake.tools.length === 0) {
    throw new Error(handshake.error ?? 'MCP initialize/tools-list failed');
  }
  const capabilities = parseCapabilitiesToolResult(handshake.capabilitiesResult);
  if (capabilities.mihomo?.controller !== true) throw new Error('MCP reports Mihomo Controller unavailable');
  const adapter = capabilities.verge?.adapter;
  if (adapter?.configured !== true || adapter?.reachable !== true || adapter?.authenticated !== true) {
    throw new Error('MCP reports Adapter unavailable or unauthenticated');
  }
  if (expectedRuntime) {
    if (adapter.protocolVersion !== expectedRuntime.protocolVersion
      || adapter.vergeVersion !== expectedRuntime.vergeVersion
      || adapter.adapterBuildId !== expectedRuntime.adapterBuildId) {
      throw new Error('MCP Adapter handshake does not match the acceptance journal');
    }
    if (!Array.isArray(adapter.capabilities)
      || expectedRuntime.requiredCapabilities.some((name) => !adapter.capabilities.includes(name))) {
      throw new Error('MCP Adapter capability set is incomplete');
    }
  }
  return capabilities;
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: node scripts/verify-adapter-install.mjs [options]

Options:
  --dry-run         只读诊断；不能与 --recover-on-failure 同时使用
  --clients <list>  只验收已安装的客户端（codex,zcode,trae），默认全部
  --check-health    探测 Adapter health 端点可达性
  --spawn-mcp       启动 MCP 子进程完成 initialize/tools-list
  --recover-on-failure  完整跨重启验收失败时恢复 App、凭据和客户端配置
  --allow-unsigned-qa  仅本机 QA：允许未签名/未公证 Adapter App
  --help, -h        显示帮助`);
    return;
  }

  let active = await loadActiveAcceptance();
  if (active) {
    if (args.dryRun) {
      throw new Error('an active acceptance operation cannot be completed in --dry-run mode');
    }
    const releaseLock = acquireAdapterOperationLock();
    process.once('exit', releaseLock);
    const operationId = active.journal.operationId;
    active = await loadActiveAcceptance();
    if (!active || active.journal.operationId !== operationId) {
      throw new Error('active acceptance operation changed while acquiring the operation lock');
    }

    const journalClients = active.journal.clients.map((client) => client.name);
    if (args.clientsExplicit) {
      const requested = [...args.clients].sort();
      const recorded = [...journalClients].sort();
      if (requested.length !== recorded.length
        || requested.some((name, index) => name !== recorded[index])) {
        throw new Error('--clients must exactly match the clients recorded by the acceptance journal');
      }
    }
    args.clients = journalClients;
    args.checkHealth = true;
    args.spawnMcp = true;
    const recordedClientPaths = Object.fromEntries(
      active.journal.clients.map((client) => [client.name, client.path]),
    );

    log('INFO', `acceptance operation: ${active.journal.operationId}`);
    log('INFO', `acceptance state: ${active.journal.state}`);
    log('INFO', `clients: ${args.clients.join(', ')}`);

    const resolveRecordedController = () => resolveController(recordedClientPaths);
    const controller = await resolveRecordedController();

    if (active.journal.state !== 'PENDING_RESTART') {
      if (!args.recoverOnFailure) {
        throw new Error(
          `acceptance state ${active.journal.state} requires --recover-on-failure; no changes were made`,
        );
      }
      await recoverAcceptanceEnvironment({
        record: active,
        resolveControllerAfterRestore: resolveRecordedController,
        allowUnsignedQa: args.allowUnsignedQa,
      });
      log('OK', 'incomplete acceptance operation recovered to its verified pre-operation state');
      return;
    }

    try {
      if (!controller) throw new Error('Controller configuration is unavailable for acceptance');
      // File preflight is read-only. Runtime checks below retain the mandatory
      // Secret-safe order: bad auth -> listener identity -> health -> Profile
      // -> listener identity recheck -> MCP -> capabilities.
      const credentials = await verifyCredentials();
      if (!credentials) throw new Error('credentials verification failed');
      const app = await inspectAdapterApp('/Applications/Clash Verge.app', {
        allowUnsignedQa: args.allowUnsignedQa,
        allowUnnotarizedQa: args.allowUnsignedQa,
        allowKnownUpstreamRuntimeArtifacts: true,
      });
      if (!app.valid || app.hash !== active.journal.app.after.hash) {
        throw new Error(`Adapter App verification failed: ${app.errors.join('; ') || 'hash mismatch'}`);
      }
      for (const client of active.journal.clients) {
        const ok = client.name === 'codex'
          ? await verifyCodex(client.path)
          : client.name === 'zcode'
            ? await verifyZcode(client.path)
            : await verifyTrae(client.path);
        if (!ok) throw new Error(`${client.name} client configuration verification failed`);
      }

      const runtime = await checkHealth(credentials, app, active.journal.expectedRuntime);
      if (!runtime.ok) throw new Error(runtime.error ?? 'Adapter runtime verification failed');

      log('INFO', 'MCP initialize and tools/list check...');
      const env = {
        CLASH_CONTROLLER_URL: controller.controllerUrl,
        CLASH_CONTROLLER_SECRET: controller.controllerSecret,
        CLASH_VERGE_ADAPTER_TOKEN_FILE: CREDENTIALS_PATH,
      };
      const handshake = await spawnMcpAndHandshake(env, 15000, { callCapabilities: true });
      verifyMcpCapabilities(handshake, active.journal.expectedRuntime);
      log('OK', `MCP initialize/tools-list/capabilities succeeded (${handshake.tools.length} tools)`);

      await commitVerifiedAcceptanceLineage(active);
      try {
        active.journal = await markAcceptanceVerified({
          journalPath: active.journalPath,
          ...active.constraints,
        });
      } catch (error) {
        // A write whose rename committed must not be mistaken for failure. Read
        // the durable state before deciding whether recovery is still legal.
        const durable = await readAcceptanceJournal({
          journalPath: active.journalPath,
          ...active.constraints,
        });
        if (durable.state !== 'VERIFIED') throw error;
        active.journal = durable;
      }
      log('OK', 'full Adapter acceptance VERIFIED; no Profile, subscription, node, or network setting was changed');
      return;
    } catch (error) {
      log('ERROR', `acceptance failed: ${error instanceof Error ? error.message : String(error)}`);
      if (!args.recoverOnFailure) {
        throw new Error('acceptance remains PENDING_RESTART; rerun with --recover-on-failure to authorize restoration');
      }
      const durable = await readAcceptanceJournal({
        journalPath: active.journalPath,
        ...active.constraints,
      });
      if (durable.state === 'VERIFIED') {
        log('OK', 'acceptance was durably VERIFIED despite a post-commit warning');
        return;
      }
      const recoverable = await loadActiveAcceptance();
      if (!recoverable || recoverable.journal.operationId !== active.journal.operationId) {
        throw new Error('RECOVERY_REQUIRED: active acceptance journal disappeared or changed');
      }
      await recoverAcceptanceEnvironment({
        record: recoverable,
        resolveControllerAfterRestore: resolveRecordedController,
        allowUnsignedQa: args.allowUnsignedQa,
      });
      log('OK', 'acceptance failed, and the original App/config/Profile/runtime state was restored and verified');
      return;
    }
  }

  log('INFO', `check-health: ${args.checkHealth}`);
  log('INFO', `spawn-mcp: ${args.spawnMcp}`);
  log('INFO', `clients: ${args.clients.join(', ')}`);

  const results = {};

  // 验证顺序 (P0-2.5): credentials → client configs → (optional) health → (optional) MCP
  const credentials = await verifyCredentials();
  results.credentials = Boolean(credentials);
  const app = await inspectAdapterApp('/Applications/Clash Verge.app', {
    allowUnsignedQa: args.allowUnsignedQa,
    allowUnnotarizedQa: args.allowUnsignedQa,
    allowKnownUpstreamRuntimeArtifacts: true,
  });
  results.app = app.valid;
  if (!app.valid) log('ERROR', `Adapter App verification failed: ${app.errors.join('; ')}`);
  if (args.clients.includes('codex')) results.codex = await verifyCodex();
  if (args.clients.includes('zcode')) results.zcode = await verifyZcode();
  if (args.clients.includes('trae')) results.trae = await verifyTrae();

  if (args.checkHealth) {
    const runtime = credentials && app.valid
      ? await checkHealth(credentials, app)
      : { ok: false };
    results.health = runtime.ok;
  }

  if (args.spawnMcp) {
    log('INFO', 'spawning MCP subprocess for initialize/tools-list...');
    const controller = await resolveController(getClientConfigPaths(args.clients));
    if (!controller) {
      log('ERROR', 'Cannot resolve Controller config for MCP subprocess test');
      results.mcp = false;
    } else {
      const env = {
        CLASH_CONTROLLER_URL: controller.controllerUrl,
        CLASH_CONTROLLER_SECRET: controller.controllerSecret,
        CLASH_VERGE_ADAPTER_TOKEN_FILE: CREDENTIALS_PATH,
      };
      const handshake = await spawnMcpAndHandshake(env, 15000, { callCapabilities: true });
      try {
        verifyMcpCapabilities(handshake);
        results.mcp = true;
        log('OK', `MCP handshake success: ${handshake.tools.length} tools; clash.capabilities call succeeded`);
      } catch (error) {
        results.mcp = false;
        log('ERROR', `MCP handshake failed: ${error.message}`);
      }
    }
  }

  // 汇总
  log('INFO', 'verification summary:');
  log('INFO', `  credentials: ${results.credentials ? 'OK' : 'FAIL'}`);
  log('INFO', `  adapter app: ${results.app ? 'OK' : 'FAIL'}`);
  for (const client of args.clients) {
    log('INFO', `  ${client.padEnd(12)} ${results[client] ? 'OK' : 'MISSING/FAIL'}`);
  }
  if (args.checkHealth) log('INFO', `  health:      ${results.health ? 'OK' : 'UNREACHABLE'}`);
  if (args.spawnMcp) log('INFO', `  mcp:         ${results.mcp ? 'OK' : 'FAIL'}`);
  log('INFO', 'no files were modified (verify-only)');

  if (Object.values(results).some((value) => value !== true)) {
    log('ERROR', 'one or more required installation checks failed');
    process.exit(1);
  }
  log('OK', 'verification complete');
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : null;
if (invokedPath === import.meta.url) {
  main().catch((e) => {
    log('ERROR', e instanceof Error ? e.message : String(e));
    process.exit(1);
  });
}
