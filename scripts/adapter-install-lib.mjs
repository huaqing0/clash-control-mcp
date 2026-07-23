// adapter-install-lib.mjs — v0.5-D 整改 P0-1/P0-2 共享库
//
// 安装/升级/卸载/验证脚本的共享逻辑：
//   - Clash Verge App 只读探测
//   - Adapter Build staging 验证
//   - 凭据文件原子写入/安全读取
//   - 客户端配置管理（单 clash-control key，保留 Controller env vars）
//   - MCP 子进程 initialize/tools-list 握手
//   - 备份 manifest 生成
//
// 安全约束：
//   - 仅通过事务模块替换已验证的 /Applications/Clash Verge.app
//   - Token 不出现在 stdout/stderr/日志/命令行参数
//   - dry-run 零写盘（包括不 mkdir）
//   - 不覆盖用户手写配置或其他 MCP Server

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile, chmod, mkdir, rename, unlink, readdir, open, realpath, rm, lstat } from 'node:fs/promises';
import {
  existsSync, constants as fsConstants, mkdirSync, openSync, writeFileSync,
  closeSync, readFileSync, unlinkSync, readdirSync, lstatSync, chmodSync,
  fstatSync, fsyncSync, realpathSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, parse, resolve, basename, sep } from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  inspectAdapterApp,
  stageAdapterApp,
  createVerifiedAppBackup,
  installStagedApp,
  restoreOfficialApp,
  recoverInterruptedAppTransactions,
  writePrivateJsonAtomic,
  readPrivateJsonFile,
} from './adapter-app-transaction.mjs';

export {
  installStagedApp,
  createVerifiedAppBackup,
  restoreOfficialApp,
  recoverInterruptedAppTransactions,
  writePrivateJsonAtomic,
  readPrivateJsonFile,
};

// ============================================================================
// 常量
// ============================================================================

export const ADAPTER_DIR = join(homedir(), 'Library', 'Application Support', 'clash-control-mcp', 'adapter');
export const CREDENTIALS_PATH = join(ADAPTER_DIR, 'credentials.json');
export const BACKUPS_DIR = join(ADAPTER_DIR, 'backups');
export const LEASES_DIR = join(ADAPTER_DIR, 'leases');
export const STAGING_DIR = join(ADAPTER_DIR, 'staging');
export const DEFAULT_ENDPOINT = 'http://127.0.0.1:33331';

/** 单一 MCP server key（不新增第二个 adapter 专用 key） */
export const MCP_SERVER_KEY = 'clash-control';

/** TOML 标记块（与 configure-clients.mjs 一致） */
export const TOML_MARKER_START = '# BEGIN clash-control-mcp (managed)';
export const TOML_MARKER_END = '# END clash-control-mcp';

/** Token 最小长度 */
export const MIN_TOKEN_LENGTH = 32;

/** 凭据时间戳边界（与 MCP 与 Adapter 两端严格校验保持一致） */
export const MIN_CREDENTIALS_CREATED_AT_MS = 1_704_067_200_000;
export const MAX_CREDENTIALS_FUTURE_SKEW_MS = 60_000;

/** UUID 正则 */
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** 支持的 Clash Verge 版本矩阵 */
const SUPPORTED_VERGE_VERSIONS = ['2.5.1'];
const MAX_CLIENT_CONFIG_BYTES = 8 * 1024 * 1024;
const MAX_ADAPTER_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_CONTROLLER_RESPONSE_BYTES = 16 * 1024 * 1024;
const OPTIONAL_MCP_TIMEOUT_ENV_KEYS = ['START_MCP_TIMEOUT_MS', 'RUN_MCP_TIMEOUT_MS'];

// ============================================================================
// 工具函数
// ============================================================================

export const generateToken = () => randomBytes(32).toString('hex'); // 64 hex chars
export const generateInstallationId = () => randomUUID();
export const ts = () => new Date().toISOString().replace(/[:.]/g, '-');
export const log = (level, msg) => console.log(`[${level}] ${msg}`);
export const sha256Text = (value) => createHash('sha256').update(value).digest('hex');

async function ensureOwnedRealDirectory(path, mode = null) {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  for (const segment of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, segment);
    let metadata = await lstat(current).catch((error) => {
      if (error?.code === 'ENOENT') return null;
      throw error;
    });
    if (!metadata) {
      await mkdir(current, { mode: mode ?? 0o700 });
      metadata = await lstat(current);
    }
    if (metadata.isSymbolicLink()
      && process.platform === 'darwin'
      && (current === '/var' || current === '/tmp')) {
      current = await realpath(current);
      continue;
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`directory path contains a non-directory or symlink: ${current}`);
    }
  }
  const metadata = await lstat(absolute);
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`directory owner mismatch: ${absolute}`);
  }
  if (mode !== null) await chmod(absolute, mode);
}

function ensureOwnedRealDirectorySync(path, mode = null) {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  for (const segment of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, segment);
    let metadata;
    try {
      metadata = lstatSync(current);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
      try { mkdirSync(current, { mode: mode ?? 0o700 }); } catch (mkdirError) {
        if (mkdirError?.code !== 'EEXIST') throw mkdirError;
      }
      metadata = lstatSync(current);
    }
    if (metadata.isSymbolicLink()
      && process.platform === 'darwin'
      && (current === '/var' || current === '/tmp')) {
      current = realpathSync(current);
      continue;
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`directory path contains a non-directory or symlink: ${current}`);
    }
  }
  const metadata = lstatSync(absolute);
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`directory owner mismatch: ${absolute}`);
  }
  if (mode !== null) chmodSync(absolute, mode);
}

/**
 * Validate an existing parent path without creating anything. O_NOFOLLOW only
 * protects the final component, so client config reads also reject symlinked
 * parent components (apart from macOS' system /var and /tmp aliases).
 */
async function assertClientConfigParentSafe(path) {
  const absolute = resolve(dirname(path));
  const root = parse(absolute).root;
  let current = root;
  for (const segment of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, segment);
    const metadata = await lstat(current).catch((error) => {
      if (error?.code === 'ENOENT') return null;
      throw error;
    });
    if (!metadata) return false;
    if (metadata.isSymbolicLink()
      && process.platform === 'darwin'
      && (current === '/var' || current === '/tmp')) {
      current = await realpath(current);
      continue;
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`client config parent path contains a non-directory or symlink: ${current}`);
    }
  }
  const metadata = await lstat(current);
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`client config parent directory owner mismatch: ${absolute}`);
  }
  if ((metadata.mode & 0o022) !== 0) {
    throw new Error(`client config parent directory must not be group/world writable: ${absolute}`);
  }
  return true;
}

/**
 * Process-wide install/upgrade/uninstall mutex.
 *
 * Every contender owns a unique O_EXCL file and live contenders elect one
 * deterministic winner. Stale files can be removed without ever deleting a
 * newly-created lock owned by another process, and release only unlinks the
 * caller's token-matching file.
 */
export function acquireAdapterOperationLock(lockDir = ADAPTER_DIR) {
  ensureOwnedRealDirectorySync(lockDir, 0o700);
  const lockRoot = join(lockDir, 'operation-locks');
  ensureOwnedRealDirectorySync(lockRoot, 0o700);
  for (const path of [lockDir, lockRoot]) {
    const metadata = lstatSync(path);
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`Adapter lock path must be a real directory: ${path}`);
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error(`Adapter lock directory owner mismatch: ${path}`);
    }
    chmodSync(path, 0o700);
  }

  const token = randomUUID();
  const createdAt = Date.now();
  const lockName = `${String(createdAt).padStart(16, '0')}-${process.pid}-${token}.lock`;
  const lockPath = join(lockRoot, lockName);
  const fd = openSync(lockPath, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
  try {
    writeFileSync(fd, `${JSON.stringify({ pid: process.pid, createdAt, token })}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }

  const live = [];
  try {
    for (const name of readdirSync(lockRoot).filter((entry) => entry.endsWith('.lock')).sort()) {
      const candidatePath = join(lockRoot, name);
      let candidateFd;
      let owner;
      try {
        candidateFd = openSync(candidatePath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
        const metadata = fstatSync(candidateFd);
        if (!metadata.isFile() || metadata.nlink !== 1 || (metadata.mode & 0o077) !== 0) {
          throw new Error('invalid lock file metadata');
        }
        if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
          throw new Error('lock file owner mismatch');
        }
        owner = JSON.parse(readFileSync(candidateFd, 'utf8'));
        if (!Number.isSafeInteger(owner.pid) || owner.pid <= 0
          || !Number.isSafeInteger(owner.createdAt)
          || typeof owner.token !== 'string' || owner.token.length < 32) {
          throw new Error('invalid lock owner record');
        }
      } finally {
        if (candidateFd !== undefined) closeSync(candidateFd);
      }

      let stale = false;
      try { process.kill(owner.pid, 0); } catch (error) {
        stale = error?.code === 'ESRCH';
        if (!stale) throw error;
      }
      if (stale) {
        try { unlinkSync(candidatePath); } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
      } else {
        live.push({ name, createdAt: owner.createdAt });
      }
    }
  } catch (error) {
    try { unlinkSync(lockPath); } catch { /* best effort */ }
    throw new Error(`cannot safely inspect Adapter operation locks: ${error.message}`);
  }

  live.sort((a, b) => a.createdAt - b.createdAt || a.name.localeCompare(b.name));
  if (live[0]?.name !== lockName) {
    unlinkSync(lockPath);
    throw new Error(`another Adapter operation is active: ${join(lockRoot, live[0]?.name ?? 'unknown')}`);
  }

  let released = false;
  return () => {
    if (released) return;
    released = true;
    let currentFd;
    try {
      currentFd = openSync(lockPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
      const owner = JSON.parse(readFileSync(currentFd, 'utf8'));
      if (owner.pid === process.pid && owner.token === token) unlinkSync(lockPath);
    } catch { /* already removed or ownership changed: never unlink blindly */ }
    finally { if (currentFd !== undefined) closeSync(currentFd); }
  };
}

export async function writeTextAtomic(path, content, mode = 0o600) {
  const parent = dirname(path);
  await ensureOwnedRealDirectory(parent);
  const tmp = join(parent, `.${basename(path)}.${process.pid}.${randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, mode);
    await handle.writeFile(content, 'utf8');
    await chmod(tmp, mode);
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(tmp, path);
    try {
      const dirHandle = await open(parent, 'r');
      try { await dirHandle.sync(); } finally { await dirHandle.close(); }
    } catch (error) {
      // rename is the commit boundary. Report the durability warning without
      // pretending the already-visible new file was not written.
      log('WARN', `atomic write committed but directory fsync failed for ${parent}: ${error.message}`);
    }
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tmp, { force: true }).catch(() => {});
    throw error;
  }
}

/** 项目根目录 */
export function projectRoot() {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..');
}

/** MCP server 入口 */
export function serverEntry() {
  return join(projectRoot(), 'dist', 'index.js');
}

/** Node 可执行文件路径 */
export function nodePath() {
  return process.execPath;
}

// ============================================================================
// Clash Verge App 只读探测 (P0-1.1)
// ============================================================================

/**
 * 只读探测 Clash Verge App
 * 不修改任何内容，不停止/重启 Clash Verge
 *
 * @returns {Object} 探测结果
 */
export async function detectClashVergeApp() {
  const appPath = '/Applications/Clash Verge.app';
  const info = {
    appPath,
    detected: false,
    bundleId: null,
    version: null,
    arch: null,
    signed: null,
    notarized: null,
    bundleHash: null,
    validationErrors: [],
    knownRuntimeArtifacts: [],
    isAdapterBuild: false,
    adapterManifest: null,
    signingIdentity: null,
    running: false,
    multipleInstallations: false,
    supported: false,
    supportReason: null,
  };

  if (!existsSync(appPath)) {
    info.supportReason = 'Clash Verge.app not found at /Applications';
    return info;
  }

  info.detected = true;

  // Use the same bundle inspector as staging/restoration. For an installed
  // official baseline the Adapter manifest is optional, but a valid code
  // signature and Gatekeeper acceptance are both mandatory. A merely ad-hoc
  // signed bundle must never become the only "official" recovery backup.
  const inspection = await inspectAdapterApp(appPath, {
    requireAdapterManifest: false,
    allowKnownUpstreamRuntimeArtifacts: true,
  });
  info.bundleId = inspection.bundleId ?? null;
  info.version = inspection.version ?? null;
  info.arch = inspection.architecture ?? null;
  info.signed = inspection.signed ?? false;
  info.notarized = inspection.notarized ?? false;
  info.bundleHash = inspection.hash ?? null;
  info.validationErrors = inspection.errors ?? [];
  info.knownRuntimeArtifacts = inspection.knownRuntimeArtifacts ?? [];
  info.isAdapterBuild = Boolean(inspection.manifest);
  info.adapterManifest = inspection.manifest ?? null;

  // Signing identity is useful diagnostic metadata, but support is decided by
  // the cryptographic/Gatekeeper checks above rather than this display string.
  try {
    const output = await execFileAsync('/usr/bin/codesign', ['-dv', appPath], true);
    const idMatch = output.match(/Authority=([^\n]+)/);
    if (idMatch) info.signingIdentity = idMatch[1].trim();
  } catch { /* unsigned or diagnostic metadata unavailable */ }

  // Running state
  try {
    await execFileAsync('pgrep', ['-x', 'clash-verge']);
    info.running = true;
  } catch {
    info.running = false;
  }

  // Multiple installations
  const otherPaths = [
    join(homedir(), 'Applications', 'Clash Verge.app'),
    '/Applications/ClashVerge.app',
  ];
  info.multipleInstallations = otherPaths.some((p) => existsSync(p));

  // Support matrix
  if (info.bundleId !== 'io.github.clash-verge-rev.clash-verge-rev') {
    info.supportReason = `unexpected Bundle ID: ${info.bundleId ?? 'unknown'}`;
  } else if (!info.signed) {
    info.supportReason = 'installed Clash Verge signature verification failed';
  } else if (!info.notarized) {
    info.supportReason = 'installed Clash Verge is not accepted by Gatekeeper';
  } else if (!inspection.valid) {
    info.supportReason = `installed Clash Verge bundle validation failed: ${inspection.errors.join('; ')}`;
  } else if (!info.version) {
    info.supportReason = 'cannot determine version';
  } else if (info.multipleInstallations) {
    info.supportReason = 'multiple installations detected — ambiguous';
  } else if (SUPPORTED_VERGE_VERSIONS.includes(info.version)) {
    info.supported = true;
    info.supportReason = `version ${info.version} is in tested matrix`;
  } else {
    info.supportReason = `version ${info.version} is not in the tested support matrix`;
  }

  return info;
}

export async function assertClashVergeStopped() {
  try {
    await execFileAsync('pgrep', ['-x', 'clash-verge']);
  } catch (error) {
    if (error?.code === 1) return;
    throw new Error(`cannot verify Clash Verge running state: ${error.message}`);
  }
  throw new Error('Clash Verge is running; quit it before replacing the App');
}

async function isClashVergeRunning() {
  try {
    await execFileAsync('pgrep', ['-x', 'clash-verge']);
    return true;
  } catch (error) {
    if (error?.code === 1) return false;
    throw new Error(`cannot inspect Clash Verge process state: ${error.message}`);
  }
}

async function waitForClashVergeRunning(expected, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await isClashVergeRunning() === expected) return;
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 250));
  }
  throw new Error(`Clash Verge did not ${expected ? 'start' : 'stop'} within ${timeoutMs}ms`);
}

/** Request a normal App quit; acceptance recovery deliberately never force-kills. */
export async function quitClashVergeGracefully(timeoutMs = 15_000) {
  if (!await isClashVergeRunning()) return { wasRunning: false };
  await execFileAsync('/usr/bin/osascript', [
    '-e',
    'tell application id "io.github.clash-verge-rev.clash-verge-rev" to quit',
  ]);
  await waitForClashVergeRunning(false, timeoutMs);
  return { wasRunning: true };
}

export async function launchClashVergeAndWait(appPath = '/Applications/Clash Verge.app', timeoutMs = 15_000) {
  if (resolve(appPath) !== '/Applications/Clash Verge.app') {
    throw new Error('refusing to launch an unexpected Clash Verge App path');
  }
  await execFileAsync('/usr/bin/open', [appPath]);
  await waitForClashVergeRunning(true, timeoutMs);
  return { running: true };
}

export async function fetchTextBounded(
  url,
  init = {},
  timeoutMs = 5_000,
  maxBytes = MAX_ADAPTER_RESPONSE_BYTES,
  label = 'HTTP response',
) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...init, signal: abort.signal });
    const contentLength = response.headers.get('content-length');
    if (contentLength !== null) {
      const declaredBytes = Number(contentLength);
      if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
        await response.body?.cancel().catch(() => {});
        throw new Error(`${label} exceeds ${maxBytes} bytes`);
      }
    }

    if (!response.body) {
      return { ok: response.ok, status: response.status, headers: response.headers, text: '' };
    }

    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`${label} exceeds ${maxBytes} bytes`);
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock();
    }

    return {
      ok: response.ok,
      status: response.status,
      headers: response.headers,
      text: Buffer.concat(chunks, totalBytes).toString('utf8'),
    };
  } finally {
    clearTimeout(timer);
  }
}

function parseBoundedJson(result, label) {
  if (!result.text) {
    throw new Error(`${label} returned an empty response`);
  }
  try {
    return JSON.parse(result.text);
  } catch {
    throw new Error(`${label} returned invalid JSON`);
  }
}

/** Non-mutating Mihomo Controller check used after restoring the original App. */
export async function verifyControllerReadOnly(controller, timeoutMs = 5_000) {
  const base = new URL(controller.controllerUrl);
  const host = base.hostname.replace(/^\[|\]$/g, '');
  if (base.protocol !== 'http:' || !['127.0.0.1', 'localhost', '::1'].includes(host)) {
    throw new Error('Controller verification requires an HTTP loopback URL');
  }
  const headers = { Authorization: `Bearer ${controller.controllerSecret}` };
  for (const pathname of ['/version', '/proxies']) {
    try {
      const response = await fetchTextBounded(
        new URL(pathname, base),
        { headers },
        timeoutMs,
        MAX_CONTROLLER_RESPONSE_BYTES,
        'Controller response',
      );
      if (!response.ok) return false;
      const body = parseBoundedJson(response, 'Controller');
      if (!body || typeof body !== 'object') return false;
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Read-only outbound probe through one existing Mihomo proxy/group. This calls
 * the Controller delay endpoint only; it never selects a node or changes mode.
 */
export async function verifyControllerNetworkReadOnly(controller, timeoutMs = 8_000) {
  const base = new URL(controller.controllerUrl);
  const host = base.hostname.replace(/^\[|\]$/g, '');
  if (base.protocol !== 'http:' || !['127.0.0.1', 'localhost', '::1'].includes(host)) {
    throw new Error('Controller network verification requires an HTTP loopback URL');
  }
  const headers = { Authorization: `Bearer ${controller.controllerSecret}` };
  try {
    const proxiesResponse = await fetchTextBounded(
      new URL('/proxies', base),
      { headers },
      timeoutMs,
      MAX_CONTROLLER_RESPONSE_BYTES,
      'Controller response',
    );
    if (!proxiesResponse.ok) return false;
    const proxiesBody = parseBoundedJson(proxiesResponse, 'Controller');
    const proxies = proxiesBody?.proxies;
    if (!proxies || typeof proxies !== 'object' || Array.isArray(proxies)) return false;
    const entries = Object.entries(proxies);
    const candidate = entries.find(([name, value]) => name === 'GLOBAL' && value && typeof value === 'object')
      ?? entries.find(([, value]) => value && typeof value === 'object' && typeof value.now === 'string')
      ?? entries.find(([, value]) => value && typeof value === 'object' && value.type === 'Direct');
    if (!candidate) return false;
    const [name] = candidate;
    const delayUrl = new URL(`/proxies/${encodeURIComponent(name)}/delay`, base);
    delayUrl.searchParams.set('timeout', String(timeoutMs));
    delayUrl.searchParams.set('url', 'https://www.gstatic.com/generate_204');
    const delayResponse = await fetchTextBounded(
      delayUrl,
      { headers },
      timeoutMs,
      MAX_CONTROLLER_RESPONSE_BYTES,
      'Controller response',
    );
    if (!delayResponse.ok) return false;
    const delayBody = parseBoundedJson(delayResponse, 'Controller');
    return Number.isFinite(delayBody?.delay) && delayBody.delay >= 0;
  } catch {
    return false;
  }
}

/** Read the current Verge Profile UID from the same validated detector used by MCP. */
export async function readActiveProfileSnapshot() {
  try {
    const { detectVerge } = await import('../dist/verge-detector.js');
    const detection = detectVerge();
    const uid = detection.profilesYaml?.current;
    const verified = typeof uid === 'string'
      && uid.length > 0
      && detection.activeProfile?.uid === uid;
    return {
      uid: verified ? uid : null,
      verified,
      source: verified ? 'profiles.yaml' : 'unverified',
    };
  } catch (error) {
    return {
      uid: null,
      verified: false,
      source: 'unverified',
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

// ============================================================================
// Adapter Build staging 验证 (P0-1.4)
// ============================================================================

/**
 * 在 staging 路径验证 Adapter Build
 *
 * @param {string} buildPath — 本地 Adapter Build 路径 (.app 或 .dmg)
 * @param {string} stagingDir — staging 目录
 * @param {boolean} dryRun
 * @returns {Object} 验证结果
 */
export async function validateAdapterBuild(buildPath, stagingDir, dryRun, options = {}) {
  if (dryRun) return inspectAdapterApp(buildPath, options);
  try {
    const staged = await stageAdapterApp(buildPath, stagingDir, options);
    return { ...staged.inspection, buildPath, stagedApp: staged.stagedApp, stageDir: staged.stageDir };
  } catch (error) {
    return { valid: false, buildPath, errors: [error instanceof Error ? error.message : String(error)] };
  }
}

// ============================================================================
// 备份 Manifest (P0-1.5)
// ============================================================================

/**
 * 生成完整备份 manifest
 */
export async function writeBackupManifest(data, dryRun) {
  const manifest = {
    schemaVersion: 1,
    kind: 'adapter-install-manifest',
    createdAt: new Date().toISOString(),
    operation: data.operation,
    originalApp: data.originalApp,
    adapterBuild: data.adapterBuild,
    appBackupPath: data.appBackupPath || null,
    clientConfigBackups: data.clientConfigBackups || {},
    activeProfileUid: data.activeProfileUid || null,
    activeProfileUidVerified: data.activeProfileUidVerified ?? false,
    currentAdapterHash: data.currentAdapterHash || data.adapterBuild?.hash || null,
    appTransactionJournalPath: data.appTransactionJournalPath || null,
    acceptanceJournalPath: data.acceptanceJournalPath || null,
    acceptanceOperationId: data.acceptanceOperationId || null,
    acceptanceState: data.acceptanceState ?? (data.acceptanceJournalPath ? 'PENDING_RESTART' : null),
    pendingAdapterHash: data.pendingAdapterHash ?? null,
    pendingAcceptanceOperationId: data.pendingAcceptanceOperationId ?? null,
    selectedClients: Array.isArray(data.selectedClients) ? [...data.selectedClients] : [],
    adapterHistory: Array.isArray(data.adapterHistory) ? data.adapterHistory : [],
    restoration: 'pending',
  };

  const manifestPath = join(BACKUPS_DIR, `manifest-${ts()}.json`);
  if (dryRun) {
    log('DRY-RUN', `would write backup manifest ${manifestPath}`);
    return manifestPath;
  }

  await ensureOwnedRealDirectory(BACKUPS_DIR, 0o700);
  await writePrivateJsonAtomic(manifestPath, manifest);
  log('OK', `backup manifest: ${manifestPath}`);
  return manifestPath;
}

async function normalizeBackupRecoveryPath(path) {
  const absolute = resolve(path);
  if (process.platform !== 'darwin') return absolute;
  for (const alias of ['/var', '/tmp']) {
    if (absolute !== alias && !absolute.startsWith(`${alias}${sep}`)) continue;
    const canonicalAlias = await realpath(alias);
    const suffix = absolute.slice(alias.length).split(sep).filter(Boolean);
    return join(canonicalAlias, ...suffix);
  }
  return absolute;
}

/**
 * Validate every existing component used for backup recovery. O_NOFOLLOW only
 * protects the final manifest component; without this walk, readdir/open and
 * later App restoration could still traverse a symlinked ancestor. System
 * `/var` and `/tmp` aliases are normalized before the walk on macOS.
 */
async function assertSecureBackupRecoveryPath(path, protectedRoot, finalKind = 'directory') {
  const absolute = await normalizeBackupRecoveryPath(path);
  const boundary = await normalizeBackupRecoveryPath(protectedRoot);
  const contained = absolute === boundary || absolute.startsWith(`${boundary}${sep}`);
  if (!contained) throw new Error(`backup recovery path escapes its root: ${path}`);

  const filesystemRoot = parse(absolute).root;
  let current = filesystemRoot;
  const segments = absolute.slice(filesystemRoot.length).split(sep).filter(Boolean);
  if (segments.length === 0) {
    const metadata = await lstat(filesystemRoot);
    if (finalKind === 'file' ? !metadata.isFile() : !metadata.isDirectory()) {
      throw new Error(`backup recovery path has an unexpected type: ${filesystemRoot}`);
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error(`backup recovery path owner mismatch: ${filesystemRoot}`);
    }
    if ((metadata.mode & 0o022) !== 0) {
      throw new Error(`backup recovery path must not be group/world writable: ${filesystemRoot}`);
    }
    return true;
  }
  for (let index = 0; index < segments.length; index += 1) {
    current = join(current, segments[index]);
    let metadata;
    try {
      metadata = await lstat(current);
    } catch (error) {
      if (error?.code === 'ENOENT') return false;
      throw error;
    }

    const final = index === segments.length - 1;
    if (metadata.isSymbolicLink()) {
      throw new Error(`backup recovery path must not contain a symlink: ${current}`);
    }
    if (final && finalKind === 'file') {
      if (!metadata.isFile() || metadata.nlink !== 1) {
        throw new Error(`backup recovery manifest must be a single-link regular file: ${current}`);
      }
    } else if (!metadata.isDirectory()) {
      throw new Error(`backup recovery path must contain only directories: ${current}`);
    }

    const protectedComponent = current === boundary || current.startsWith(`${boundary}${sep}`);
    if (!protectedComponent) continue;
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error(`backup recovery path owner mismatch: ${current}`);
    }
    if ((metadata.mode & 0o022) !== 0) {
      throw new Error(`backup recovery path must not be group/world writable: ${current}`);
    }
  }
  return true;
}

/** Return the newest committed install manifest that still has a recoverable official App backup. */
export async function findLatestOfficialBackupManifest(customBackupsDir = BACKUPS_DIR, options = {}) {
  const backupRoot = resolve(customBackupsDir);
  if (!await assertSecureBackupRecoveryPath(backupRoot, backupRoot)) return null;
  const normalizedBackupRoot = await normalizeBackupRecoveryPath(backupRoot);
  const assertSecureBackupDescendant = async (path, finalKind = 'directory') => {
    const normalized = await normalizeBackupRecoveryPath(path);
    if (!normalized.startsWith(`${normalizedBackupRoot}${sep}`)) return false;
    return assertSecureBackupRecoveryPath(path, backupRoot, finalKind);
  };
  const readPrivateManifest = async (path) => {
    if (!await assertSecureBackupDescendant(path, 'file')) return null;
    const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    try {
      const metadata = await handle.stat();
      if (!metadata.isFile() || metadata.nlink !== 1 || (metadata.mode & 0o077) !== 0) return null;
      if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) return null;
      if (metadata.size > 64 * 1024) return null;
      return JSON.parse(await handle.readFile('utf8'));
    } finally {
      await handle.close();
    }
  };
  const names = (await readdir(customBackupsDir))
    .filter((name) => name.startsWith('manifest-') && name.endsWith('.json'))
    .sort()
    .reverse();
  const parsedManifests = [];
  for (const name of names) {
    const path = join(customBackupsDir, name);
    try {
      const manifest = await readPrivateManifest(path);
      if (manifest) parsedManifests.push({ path, manifest });
    } catch { /* ignore malformed manifests and continue */ }
  }
  const completedBackupPaths = new Set();
  for (const { manifest } of parsedManifests) {
    if (manifest.schemaVersion !== 1
      || manifest.kind !== 'adapter-install-manifest'
      || manifest.operation !== 'install'
      || manifest.restoration !== 'completed'
      || resolve(manifest.originalApp?.appPath ?? '') !== '/Applications/Clash Verge.app'
      || typeof manifest.appBackupPath !== 'string') continue;
    try {
      const backupPath = resolve(manifest.appBackupPath);
      if (await assertSecureBackupDescendant(backupPath)) {
        completedBackupPaths.add(await normalizeBackupRecoveryPath(backupPath));
      }
    } catch { /* an unsafe completed lineage cannot consume a recovery backup */ }
  }
  const linkedAcceptance = options.linkedAcceptance;
  const matchesLinkedAcceptance = (manifest) => {
    if (linkedAcceptance === undefined) return true;
    if (!linkedAcceptance || typeof linkedAcceptance !== 'object') return false;
    const { journalField, operationField, journalPath, operationId } = linkedAcceptance;
    if (![journalField, operationField, journalPath, operationId].every((value) => typeof value === 'string')) {
      return false;
    }
    return manifest[journalField] === journalPath && manifest[operationField] === operationId;
  };
  for (const { path, manifest } of parsedManifests) {
    try {
      const backupPath = typeof manifest.appBackupPath === 'string' ? resolve(manifest.appBackupPath) : null;
      const contained = backupPath
        && await assertSecureBackupDescendant(backupPath);
      const fixedTarget = resolve(manifest.originalApp?.appPath ?? '') === '/Applications/Clash Verge.app';
      const restorationAllowed = manifest.restoration !== 'completed' || options.includeRestored === true;
      if (manifest.schemaVersion === 1
        && manifest.kind === 'adapter-install-manifest'
        && manifest.operation === 'install'
        && restorationAllowed
        && matchesLinkedAcceptance(manifest)
        && fixedTarget
        && contained) {
        return { path, manifest };
      }
    } catch { /* ignore malformed/non-install manifests and continue */ }
  }

  // A linked acceptance operation must recover only through its exact install
  // lineage. Never substitute an unrelated App transaction fallback.
  if (linkedAcceptance !== undefined) return null;

  // Crash fallback: installStagedApp persists the verified official backup in
  // its own COMMITTED journal before the outer installer writes its manifest.
  const appTransactionsRoot = join(customBackupsDir, 'apps');
  if (await assertSecureBackupRecoveryPath(appTransactionsRoot, backupRoot)) {
    const operations = (await readdir(appTransactionsRoot)).sort().reverse();
    for (const operation of operations) {
      const path = join(appTransactionsRoot, operation, 'transaction.json');
      try {
        const journal = await readPrivateManifest(path);
        if (!journal
          || journal.schemaVersion !== 1
          || journal.kind !== 'install'
          || journal.operationId !== operation
          || journal.state !== 'COMMITTED'
          || journal.restoration === 'completed'
          || resolve(journal.targetApp ?? '') !== '/Applications/Clash Verge.app') continue;
        const backupPath = typeof journal.backupApp === 'string' ? resolve(journal.backupApp) : null;
        if (!backupPath || !await assertSecureBackupDescendant(backupPath)) continue;
        if (completedBackupPaths.has(await normalizeBackupRecoveryPath(backupPath))) continue;
        if (typeof journal.targetApp !== 'string') continue;
        return {
          path,
          manifest: {
            ...journal,
            operation: 'install',
            originalApp: { appPath: journal.targetApp },
            appBackupPath: backupPath,
            restoration: journal.restoration ?? 'pending',
          },
        };
      } catch { /* continue to older committed transaction */ }
    }
  }
  return null;
}

// ============================================================================
// 凭据文件原子写入/安全读取 (P1-1/P1-2)
// ============================================================================

/**
 * 原子写入凭据文件：tmp + rename + chmod 0600，目录 0700
 */
export async function writeCredentialsAtomic(creds, dryRun, customDir) {
  const dir = customDir ?? ADAPTER_DIR;
  const credPath = customDir ? join(customDir, 'credentials.json') : CREDENTIALS_PATH;

  if (dryRun) {
    log('DRY-RUN', `would mkdir ${dir} (mode 0700)`);
    log('DRY-RUN', `would atomically write ${credPath} (mode 0600)`);
    log('DRY-RUN', `credentials: protocolVersion=${creds.protocolVersion} endpoint=${creds.endpoint} installationId=${creds.installationId} token=<redacted>`);
    return credPath;
  }

  await ensureOwnedRealDirectory(dir, 0o700);
  const tmpPath = join(dir, `.credentials.json.tmp.${process.pid}.${Date.now()}`);
  let handle;
  try {
    handle = await open(tmpPath, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
    await handle.writeFile(JSON.stringify(creds, null, 2) + '\n', 'utf8');
    await chmod(tmpPath, 0o600);
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(tmpPath, credPath);
    try {
      const dirHandle = await open(dir, 'r');
      try { await dirHandle.sync(); } finally { await dirHandle.close(); }
    } catch (error) {
      log('WARN', `credentials committed but directory fsync failed for ${dir}: ${error.message}`);
    }
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tmpPath, { force: true }).catch(() => {});
    throw error;
  }
  log('OK', `credentials file written (atomic): ${credPath}`);
  return credPath;
}

/**
 * 安全读取凭据文件（用于 upgrade/verify）
 * 校验：regular file、nlink=1、mode 0600、owner、schema
 */
export async function readCredentialsStrict(path) {
  const credPath = path ?? CREDENTIALS_PATH;
  const parentExists = await assertClientConfigParentSafe(credPath);
  if (!parentExists) throw new Error(`credentials file not found: ${credPath}`);
  let handle;
  try {
    handle = await open(credPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error?.code === 'ENOENT') throw new Error(`credentials file not found: ${credPath}`);
    throw new Error(`failed to open credentials file safely: ${error?.code ?? error}`);
  }
  let content;
  try {
    const st = await handle.stat();
    if (!st.isFile()) throw new Error('credentials is not a regular file');
    if (st.nlink !== 1) throw new Error(`credentials nlink=${st.nlink}, expected 1`);
    const mode = st.mode & 0o777;
    if (mode !== 0o600) throw new Error(`credentials mode ${mode.toString(8)} != 0600`);
    if (typeof st.uid === 'number' && typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new Error(`credentials owner uid=${st.uid} != ${process.getuid()}`);
    }
    if (st.size > 4096) throw new Error(`credentials file too large: ${st.size}`);
    content = await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
  const parsed = JSON.parse(content);

  // 严格 schema 校验
  const required = ['protocolVersion', 'endpoint', 'token', 'createdAt', 'installationId'];
  for (const f of required) {
    if (!(f in parsed)) throw new Error(`credentials missing field: ${f}`);
  }
  if (typeof parsed.token !== 'string' || parsed.token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`credentials token invalid (< ${MIN_TOKEN_LENGTH} chars)`);
  }
  if (parsed.protocolVersion !== 'v1') {
    throw new Error(`credentials protocolVersion must be v1`);
  }
  if (parsed.endpoint !== DEFAULT_ENDPOINT) {
    throw new Error('credentials endpoint must be exactly http://127.0.0.1:33331');
  }
  if (!Number.isSafeInteger(parsed.createdAt)
    || parsed.createdAt < MIN_CREDENTIALS_CREATED_AT_MS
    || parsed.createdAt > Date.now() + MAX_CREDENTIALS_FUTURE_SKEW_MS) {
    throw new Error('credentials createdAt is invalid');
  }
  if (typeof parsed.installationId !== 'string' || !UUID_RE.test(parsed.installationId)) {
    throw new Error('credentials installationId is not a valid UUID');
  }
  if (Object.keys(parsed).some((key) => !required.includes(key))) {
    throw new Error('credentials contains unknown fields');
  }

  return parsed;
}

// ============================================================================
// 客户端配置管理 (P0-2: 单 clash-control key，保留 Controller env vars)
// ============================================================================

/**
 * 返回各客户端的配置文件路径
 * TRAE 使用全局路径探测，不默认写项目内 .trae/mcp.json
 */
export function getClientConfigPaths(selectedClients = ['codex', 'zcode', 'trae']) {
  const home = homedir();
  const selected = new Set(selectedClients);
  return Object.fromEntries([
    selected.has('codex') ? ['codex', join(home, '.codex', 'config.toml')] : null,
    selected.has('zcode') ? ['zcode', join(home, '.zcode', 'cli', 'config.json')] : null,
    selected.has('trae') ? ['trae', detectTraeGlobalConfig()] : null,
  ].filter(Boolean));
}

/**
 * Preserve the exact client set recorded by the verified install lineage.
 * Omitting --clients reuses the recorded set; an explicit set must match it.
 * Client additions/removals require a separately journaled lifecycle flow.
 */
export function resolveManagedClientSelection(requestedClients, clientsExplicit, recordedClients) {
  const allowed = new Set(['codex', 'zcode', 'trae']);
  const normalize = (value, label) => {
    if (!Array.isArray(value) || value.length === 0) {
      throw new Error(`${label} client set is missing or empty`);
    }
    const normalized = value.map((client) => String(client).trim().toLowerCase());
    if (normalized.some((client) => !allowed.has(client))) {
      throw new Error(`${label} client set contains an unknown client`);
    }
    if (new Set(normalized).size !== normalized.length) {
      throw new Error(`${label} client set contains duplicates`);
    }
    return normalized;
  };

  const recorded = normalize(recordedClients, 'recorded');
  if (!clientsExplicit) return recorded;

  const requested = normalize(requestedClients, 'requested');
  const left = [...requested].sort();
  const right = [...recorded].sort();
  if (left.length !== right.length
    || left.some((client, index) => client !== right[index])) {
    throw new Error('--clients must exactly match the clients recorded by the install manifest');
  }
  return recorded;
}

/**
 * 探测 TRAE 全局配置路径
 * 优先级：
 *   1. ~/.trae/mcp.json
 *   2. ~/Library/Application Support/Trae/mcp.json
 *   3. 如果都不存在，返回 null（fail-closed，由调用方决定）
 */
function detectTraeGlobalConfig() {
  const home = homedir();
  const override = process.env.TRAE_MCP_CONFIG;
  if (override !== undefined) {
    if (!isAbsolute(override) || resolve(override) !== override) {
      throw new Error('TRAE_MCP_CONFIG must be a canonical absolute path');
    }
    return override;
  }
  const candidates = [
    join(home, 'Library', 'Application Support', 'TRAE SOLO CN', 'User', 'mcp.json'),
    join(home, 'Library', 'Application Support', 'Trae CN', 'User', 'mcp.json'),
    join(home, 'Library', 'Application Support', 'TRAE SOLO', 'User', 'mcp.json'),
    join(home, 'Library', 'Application Support', 'Trae', 'User', 'mcp.json'),
    join(home, '.trae', 'mcp.json'),
  ].filter(Boolean);
  const existing = candidates.filter((path) => existsSync(path));
  if (existing.length > 1) {
    throw new Error(`multiple TRAE MCP configs detected: ${existing.join(', ')}`);
  }
  return existing[0] ?? null;
}

/**
 * 从现有客户端配置中提取 Controller URL 和 Secret
 * 用于在升级/重新安装时保留现有 Controller 配置
 */
export async function extractControllerFromClientConfig(clientName, configPath) {
  try {
    const snapshot = await readClientConfigStrict(configPath, { allowMissing: true });
    if (!snapshot.exists) return null;
    if (clientName === 'codex') {
      const managed = parseManagedCodexBlock(getManagedTOMLBlock(snapshot.content), CREDENTIALS_PATH);
      if (managed) return managed;
      const normalized = parseNormalizedCodexServer(snapshot.content, CREDENTIALS_PATH);
      if (normalized) {
        return {
          controllerUrl: normalized.controllerUrl,
          controllerSecret: normalized.controllerSecret,
          controllerSocket: normalized.controllerSocket,
        };
      }
    } else {
      const data = JSON.parse(snapshot.content);
      const servers = data?.mcp?.servers?.[MCP_SERVER_KEY] ?? data?.mcpServers?.[MCP_SERVER_KEY];
      if (isManagedJsonServer(servers, CREDENTIALS_PATH)) {
        const env = servers.env;
        return {
          controllerUrl: env.CLASH_CONTROLLER_URL,
          controllerSecret: env.CLASH_CONTROLLER_SECRET,
          controllerSocket: env.CLASH_CONTROLLER_SOCKET,
        };
      }
    }
  } catch { /* ignore */ }

  return null;
}

/**
 * 从 Clash Verge 配置中发现 Controller URL 和 Secret
 */
export async function discoverControllerFromVerge() {
  const home = homedir();
  const candidates = [
    process.env.CLASH_VERGE_CONFIG,
    join(home, 'Library', 'Application Support', 'io.github.clash-verge-rev.clash-verge-rev', 'clash-verge.yaml'),
    join(home, '.config', 'clash-verge', 'clash-verge.yaml'),
    join(home, '.config', 'clash-verge-rev', 'clash-verge.yaml'),
  ].filter(Boolean);

  for (const path of candidates) {
    if (!existsSync(path)) continue;
    try {
      const { default: YAML } = await import('yaml');
      const parsed = YAML.parse(await readFile(path, 'utf8')) ?? {};
      const controller = process.env.CLASH_CONTROLLER_URL || parsed['external-controller'];
      const secret = process.env.CLASH_CONTROLLER_SECRET || parsed.secret;
      if (controller && secret) {
        const controllerUrl = /^https?:\/\//.test(String(controller))
          ? String(controller)
          : `http://${String(controller)}`;
        return { controllerUrl, secret: String(secret), source: path };
      }
    } catch { /* continue */ }
  }

  if (process.env.CLASH_CONTROLLER_URL && process.env.CLASH_CONTROLLER_SECRET) {
    return {
      controllerUrl: process.env.CLASH_CONTROLLER_URL,
      controllerSecret: process.env.CLASH_CONTROLLER_SECRET,
      source: 'environment variables',
    };
  }

  return null;
}

/**
 * 获取 Controller 配置：优先从现有客户端配置提取，回退到 Clash Verge 配置
 * 如果都不可用，返回 null（调用方应 fail-closed）
 */
export async function resolveController(clientPaths) {
  // 1. 从现有客户端配置提取
  for (const [name, path] of Object.entries(clientPaths)) {
    if (!path || !existsSync(path)) continue;
    const extracted = await extractControllerFromClientConfig(name, path);
    if (extracted) {
      log('OK', `Controller config extracted from existing ${name} config: ${path}`);
      return { ...extracted, source: `${name} config` };
    }
  }

  // 2. 从 Clash Verge 配置发现
  const fromVerge = await discoverControllerFromVerge();
  if (fromVerge) {
    log('OK', `Controller config discovered from: ${fromVerge.source}`);
    return {
      controllerUrl: fromVerge.controllerUrl,
      controllerSecret: fromVerge.controllerSecret ?? fromVerge.secret,
      controllerSocket: fromVerge.controllerSocket,
      source: fromVerge.source,
    };
  }

  return null;
}

// --- TOML 处理 ---

function removeTOMLBlock(text) {
  const s = TOML_MARKER_START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const e = TOML_MARKER_END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text
    .replace(new RegExp(`\\n?${s}[\\s\\S]*?${e}\\n?`, 'g'), '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trimEnd();
}

function getManagedTOMLBlock(text) {
  const starts = text.split(TOML_MARKER_START).length - 1;
  const ends = text.split(TOML_MARKER_END).length - 1;
  if (starts === 0 && ends === 0) return null;
  if (starts !== 1 || ends !== 1) {
    throw new Error('Codex managed block markers are malformed or duplicated');
  }
  const start = text.indexOf(TOML_MARKER_START);
  const end = text.indexOf(TOML_MARKER_END, start);
  if (end < start) throw new Error('Codex managed block markers are out of order');
  return text.slice(start, end + TOML_MARKER_END.length);
}

const CODEX_SERVER_TABLE_RE = /^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.\s*(?:clash-control|"clash-control"|'clash-control')(?:\s*\.\s*(env|"env"|'env'))?\s*\]\s*(?:#.*)?$/;

function parseTomlAssignmentSection(lines) {
  const values = {};
  for (const line of lines) {
    if (/^\s*(?:#.*)?$/.test(line)) continue;
    const match = line.match(/^\s*([A-Za-z0-9_-]+)\s*=\s*(.*?)\s*(?:#.*)?$/);
    if (!match || Object.prototype.hasOwnProperty.call(values, match[1])) return null;
    values[match[1]] = match[2];
  }
  return values;
}

function decodeTomlJsonValue(encoded, expectedType) {
  try {
    const value = JSON.parse(encoded);
    return expectedType(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * Recognize the marker-free canonical table emitted by `codex mcp add`.
 * Adoption is allowed only when command, entrypoint, token file, schema, and
 * Controller fields prove that the table belongs to this installation.
 */
function parseNormalizedCodexServer(text, tokenFilePath) {
  if (typeof text !== 'string' || text.includes(TOML_MARKER_START) || text.includes(TOML_MARKER_END)) {
    return null;
  }
  const lines = text.split(/\r?\n/);
  const sections = [];
  for (let index = 0; index < lines.length; index++) {
    const match = lines[index].match(CODEX_SERVER_TABLE_RE);
    if (!match) continue;
    let end = index + 1;
    while (end < lines.length && !/^\s*\[.*\]\s*(?:#.*)?$/.test(lines[end])) end++;
    sections.push({ kind: match[1] ? 'env' : 'server', start: index, end, lines: lines.slice(index + 1, end) });
  }
  const servers = sections.filter((section) => section.kind === 'server');
  const envs = sections.filter((section) => section.kind === 'env');
  if (servers.length !== 1 || envs.length !== 1) return null;

  const server = parseTomlAssignmentSection(servers[0].lines);
  const env = parseTomlAssignmentSection(envs[0].lines);
  if (!server || !env) return null;
  const allowedServerKeys = new Set(['command', 'args', 'startup_timeout_sec', 'enabled']);
  if (Object.keys(server).some((key) => !allowedServerKeys.has(key))) return null;
  const command = decodeTomlJsonValue(server.command, (value) => typeof value === 'string');
  const args = decodeTomlJsonValue(
    server.args,
    (value) => Array.isArray(value) && value.every((entry) => typeof entry === 'string'),
  );
  const timeout = server.startup_timeout_sec === undefined
    ? 30
    : Number(server.startup_timeout_sec);
  if (command !== nodePath()
    || !args
    || args.length !== 1
    || args[0] !== serverEntry()
    || !Number.isFinite(timeout)
    || timeout < 1
    || timeout > 300
    || (server.enabled !== undefined && !['true', 'false'].includes(server.enabled))) {
    return null;
  }

  const optionalTimeoutKeys = OPTIONAL_MCP_TIMEOUT_ENV_KEYS.filter(
    (key) => Object.prototype.hasOwnProperty.call(env, key),
  );
  const allowedEnvKeys = new Set([
    'CLASH_CONTROLLER_URL',
    'CLASH_CONTROLLER_SECRET',
    'CLASH_CONTROLLER_SOCKET',
    'CLASH_VERGE_ADAPTER_TOKEN_FILE',
    ...optionalTimeoutKeys,
  ]);
  if (Object.keys(env).some((key) => !allowedEnvKeys.has(key))) return null;
  const decodeString = (key) => decodeTomlJsonValue(env[key], (value) => typeof value === 'string');
  const controllerUrl = decodeString('CLASH_CONTROLLER_URL');
  const controllerSecret = decodeString('CLASH_CONTROLLER_SECRET');
  const controllerSocket = env.CLASH_CONTROLLER_SOCKET === undefined
    ? undefined
    : decodeString('CLASH_CONTROLLER_SOCKET');
  const installedTokenFile = decodeString('CLASH_VERGE_ADAPTER_TOKEN_FILE');
  if (!controllerUrl || !controllerSecret || installedTokenFile !== tokenFilePath) return null;
  if (env.CLASH_CONTROLLER_SOCKET !== undefined && controllerSocket === null) return null;
  if (optionalTimeoutKeys.some((key) => {
    const value = decodeString(key);
    return value === null || !/^\d{1,6}$/.test(value) || Number(value) < 1000 || Number(value) > 300000;
  })) return null;

  return {
    controllerUrl,
    controllerSecret,
    controllerSocket,
    sections,
  };
}

function removeNormalizedCodexServer(text, parsed) {
  const lines = text.split(/\r?\n/);
  for (const section of [...parsed.sections].sort((left, right) => right.start - left.start)) {
    lines.splice(section.start, section.end - section.start);
  }
  return lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd();
}

/**
 * 构建 TOML managed block（单 clash-control key，包含 Controller + Adapter TOKEN_FILE）
 */
function buildTOMLBlock(controller, tokenFilePath) {
  const envLines = [
    `CLASH_CONTROLLER_URL = ${JSON.stringify(controller.controllerUrl)}`,
    `CLASH_CONTROLLER_SECRET = ${JSON.stringify(controller.controllerSecret)}`,
  ];
  if (controller.controllerSocket) {
    envLines.push(`CLASH_CONTROLLER_SOCKET = ${JSON.stringify(controller.controllerSocket)}`);
  }
  envLines.push(`CLASH_VERGE_ADAPTER_TOKEN_FILE = ${JSON.stringify(tokenFilePath)}`);

  return `${TOML_MARKER_START}
[mcp_servers.${MCP_SERVER_KEY}]
command = ${JSON.stringify(nodePath())}
args = [${JSON.stringify(serverEntry())}]
startup_timeout_sec = 30

[mcp_servers.${MCP_SERVER_KEY}.env]
${envLines.join('\n')}
${TOML_MARKER_END}`;
}

// --- JSON 处理 ---

/**
 * 构建 JSON server 对象（包含 Controller + Adapter TOKEN_FILE）
 */
function buildServerObject(controller, tokenFilePath, previousServer = null) {
  const env = {
    CLASH_CONTROLLER_URL: controller.controllerUrl,
    CLASH_CONTROLLER_SECRET: controller.controllerSecret,
  };
  if (controller.controllerSocket) {
    env.CLASH_CONTROLLER_SOCKET = controller.controllerSocket;
  }
  env.CLASH_VERGE_ADAPTER_TOKEN_FILE = tokenFilePath;
  for (const key of OPTIONAL_MCP_TIMEOUT_ENV_KEYS) {
    const value = previousServer?.env?.[key];
    if (value !== undefined) env[key] = value;
  }
  return {
    command: nodePath(),
    args: [serverEntry()],
    env,
  };
}

// --- 客户端配置写入 ---

function configuredClientPath(clientName, options = {}) {
  if (options.configPath === undefined) {
    return getClientConfigPaths([clientName])[clientName];
  }
  if (typeof options.configPath !== 'string'
    || !isAbsolute(options.configPath)
    || resolve(options.configPath) !== options.configPath) {
    throw new Error(`${clientName} configPath must be a canonical absolute path`);
  }
  if (clientName !== 'trae'
    && options.configPath !== getClientConfigPaths([clientName])[clientName]) {
    throw new Error(`${clientName} configPath does not match the managed client path`);
  }
  return options.configPath;
}

export async function readClientConfigStrict(path, options = {}) {
  const allowMissing = options.allowMissing ?? false;
  const parentExists = await assertClientConfigParentSafe(path);
  if (!parentExists) {
    if (allowMissing) return { exists: false, content: '', identity: null };
    throw new Error(`client config parent directory does not exist: ${dirname(path)}`);
  }

  let handle;
  try {
    handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (allowMissing && error?.code === 'ENOENT') {
      return { exists: false, content: '', identity: null };
    }
    if (error?.code === 'ELOOP') {
      throw new Error(`client config must be a non-symlink regular file: ${path}`);
    }
    throw new Error(`failed to open client config safely: ${path}: ${error?.code ?? error}`);
  }

  try {
    const metadata = await handle.stat();
    if (!metadata.isFile()) {
      throw new Error(`client config must be a non-symlink regular file: ${path}`);
    }
    if (metadata.nlink !== 1) {
      throw new Error(`client config must have link count 1: ${path}`);
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error(`client config owner mismatch: ${path}`);
    }
    const mode = metadata.mode & 0o777;
    if (mode !== 0o600) {
      throw new Error(`client config mode ${mode.toString(8)} != 0600: ${path}`);
    }
    if (metadata.size > MAX_CLIENT_CONFIG_BYTES) {
      throw new Error(`client config is too large: ${path}`);
    }
    const content = await handle.readFile('utf8');
    return {
      exists: true,
      content,
      identity: {
        dev: metadata.dev,
        ino: metadata.ino,
        size: metadata.size,
        hash: sha256Text(content),
      },
    };
  } finally {
    await handle.close();
  }
}

export async function assertClientConfigUnchanged(path, expected) {
  const current = await readClientConfigStrict(path, { allowMissing: true });
  if (current.exists !== expected.exists) {
    throw new Error(`client config changed during operation: ${path}`);
  }
  if (!expected.exists) return;
  if (current.identity.dev !== expected.identity.dev
    || current.identity.ino !== expected.identity.ino
    || current.identity.size !== expected.identity.size
    || current.identity.hash !== expected.identity.hash) {
    throw new Error(`client config changed during operation: ${path}`);
  }
}

/**
 * Restore a client config only while it is still either the exact content
 * installed by this operation or already back at its recorded original state.
 */
export async function restoreClientConfigBackup({
  configPath,
  backupPath,
  existedBefore,
  installedHash,
  originalHash,
}) {
  if (typeof configPath !== 'string'
    || typeof installedHash !== 'string'
    || !/^[a-f0-9]{64}$/.test(installedHash)) {
    throw new Error('client rollback metadata is invalid');
  }

  const current = await readClientConfigStrict(configPath, { allowMissing: true });
  if (existedBefore) {
    if (typeof backupPath !== 'string'
      || typeof originalHash !== 'string'
      || !/^[a-f0-9]{64}$/.test(originalHash)) {
      throw new Error(`client rollback backup metadata is invalid: ${configPath}`);
    }
    if (current.exists && current.identity.hash === originalHash) {
      return { status: 'ALREADY_RESTORED', configPath };
    }
    if (!current.exists || current.identity.hash !== installedHash) {
      throw new Error(`client config changed after installation: ${configPath}`);
    }
    const backup = await readClientConfigStrict(backupPath);
    if (backup.identity.hash !== originalHash) {
      throw new Error(`client rollback backup changed during operation: ${backupPath}`);
    }
    await writeTextAtomic(configPath, backup.content);
    const restored = await readClientConfigStrict(configPath);
    if (restored.identity.hash !== originalHash) {
      throw new Error(`client config restore verification failed: ${configPath}`);
    }
    return { status: 'RESTORED', configPath };
  }

  if (backupPath !== null || originalHash !== null) {
    throw new Error(`new client config has unexpected rollback backup metadata: ${configPath}`);
  }
  if (!current.exists) return { status: 'ALREADY_REMOVED', configPath };
  if (current.identity.hash !== installedHash) {
    throw new Error(`client config changed after installation: ${configPath}`);
  }
  await unlink(configPath);
  const removed = await readClientConfigStrict(configPath, { allowMissing: true });
  if (removed.exists) {
    throw new Error(`client config removal verification failed: ${configPath}`);
  }
  return { status: 'REMOVED', configPath };
}

function assertNoUnmanagedCodexConflict(text) {
  const quoted = (value) => `(?:${value}|"${value}"|'${value}')`;
  const root = quoted('mcp_servers');
  const key = quoted(MCP_SERVER_KEY.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const prefix = `${root}\\s*\\.\\s*${key}`;
  const table = new RegExp(`^\\s*\\[\\s*${prefix}(?:\\s*\\.[^\\]]+)?\\s*\\]\\s*(?:#.*)?$`, 'm');
  const dottedAssignment = new RegExp(`^\\s*${prefix}(?:\\s*\\.|\\s*=)`, 'm');
  if (table.test(text) || dottedAssignment.test(text)) {
    throw new Error(`unmanaged Codex MCP table already uses server key "${MCP_SERVER_KEY}"`);
  }
}

function isManagedJsonServer(server, tokenFilePath, { allowLegacyWithoutToken = false } = {}) {
  if (!server || typeof server !== 'object' || Array.isArray(server)) return false;
  const serverKeys = Object.keys(server).sort();
  if (serverKeys.join('\0') !== ['args', 'command', 'env'].join('\0')) return false;
  const args = Array.isArray(server.args) ? server.args : [];
  const env = server.env;
  if (!env || typeof env !== 'object' || Array.isArray(env)) return false;
  const envKeys = Object.keys(env).sort();
  const hasTokenFile = Object.prototype.hasOwnProperty.call(
    env,
    'CLASH_VERGE_ADAPTER_TOKEN_FILE',
  );
  if (!hasTokenFile && !allowLegacyWithoutToken) return false;
  const optionalTimeoutKeys = OPTIONAL_MCP_TIMEOUT_ENV_KEYS.filter(
    (key) => Object.prototype.hasOwnProperty.call(env, key),
  );
  const expectedEnvKeys = [
    'CLASH_CONTROLLER_SECRET',
    'CLASH_CONTROLLER_URL',
    ...(hasTokenFile ? ['CLASH_VERGE_ADAPTER_TOKEN_FILE'] : []),
    ...(Object.prototype.hasOwnProperty.call(env, 'CLASH_CONTROLLER_SOCKET')
      ? ['CLASH_CONTROLLER_SOCKET']
      : []),
    ...optionalTimeoutKeys,
  ].sort();
  if (envKeys.join('\0') !== expectedEnvKeys.join('\0')) return false;
  if (optionalTimeoutKeys.some((key) => {
    const value = env[key];
    return typeof value !== 'string'
      || !/^\d{1,6}$/.test(value)
      || Number(value) < 1000
      || Number(value) > 300000;
  })) return false;
  return server.command === nodePath()
    && args.length === 1
    && args[0] === serverEntry()
    && (!hasTokenFile || env.CLASH_VERGE_ADAPTER_TOKEN_FILE === tokenFilePath)
    && typeof env.CLASH_CONTROLLER_URL === 'string'
    && typeof env.CLASH_CONTROLLER_SECRET === 'string'
    && (!Object.prototype.hasOwnProperty.call(env, 'CLASH_CONTROLLER_SOCKET')
      || typeof env.CLASH_CONTROLLER_SOCKET === 'string');
}

function parseCanonicalTomlString(line, key) {
  const prefix = `${key} = `;
  if (typeof line !== 'string' || !line.startsWith(prefix)) return null;
  const encoded = line.slice(prefix.length);
  try {
    const value = JSON.parse(encoded);
    if (typeof value !== 'string' || JSON.stringify(value) !== encoded) return null;
    return value;
  } catch {
    return null;
  }
}

function parseManagedCodexBlock(block, tokenFilePath) {
  if (typeof block !== 'string') return null;
  const lines = block.split('\n');
  const fixed = [
    TOML_MARKER_START,
    `[mcp_servers.${MCP_SERVER_KEY}]`,
    `command = ${JSON.stringify(nodePath())}`,
    `args = [${JSON.stringify(serverEntry())}]`,
    'startup_timeout_sec = 30',
    '',
    `[mcp_servers.${MCP_SERVER_KEY}.env]`,
  ];
  if (fixed.some((line, index) => lines[index] !== line)) return null;
  let cursor = fixed.length;
  const controllerUrl = parseCanonicalTomlString(lines[cursor++], 'CLASH_CONTROLLER_URL');
  const controllerSecret = parseCanonicalTomlString(lines[cursor++], 'CLASH_CONTROLLER_SECRET');
  if (controllerUrl === null || controllerSecret === null) return null;
  let controllerSocket;
  if (lines[cursor]?.startsWith('CLASH_CONTROLLER_SOCKET = ')) {
    controllerSocket = parseCanonicalTomlString(lines[cursor++], 'CLASH_CONTROLLER_SOCKET');
    if (controllerSocket === null) return null;
  }
  const installedTokenFile = parseCanonicalTomlString(
    lines[cursor++],
    'CLASH_VERGE_ADAPTER_TOKEN_FILE',
  );
  if (installedTokenFile !== tokenFilePath) return null;
  if (lines[cursor++] !== TOML_MARKER_END || cursor !== lines.length) return null;
  return {
    controllerUrl,
    controllerSecret,
    controllerSocket: controllerSocket || undefined,
  };
}

function isManagedCodexBlock(block, tokenFilePath) {
  return parseManagedCodexBlock(block, tokenFilePath) !== null;
}

async function backupFile(path, snapshot, dryRun) {
  if (!snapshot.exists) {
    log('INFO', `no existing file to backup: ${path}`);
    return null;
  }
  const backupPath = `${path}.adapter.${ts()}.${randomUUID()}.bak`;
  if (dryRun) {
    log('DRY-RUN', `would backup ${path} -> ${backupPath}`);
    return backupPath;
  }
  await writeTextAtomic(backupPath, snapshot.content, 0o600);
  log('OK', `backup ${path} -> ${backupPath}`);
  return backupPath;
}

/**
 * 配置 Codex（TOML）：更新单 clash-control managed block
 * 不删除其他 MCP Server
 */
export async function configureCodex(controller, tokenFilePath, dryRun, options = {}) {
  const codexConfig = configuredClientPath('codex', options);
  const snapshot = await readClientConfigStrict(codexConfig, { allowMissing: true });
  const existedBefore = snapshot.exists;
  const existing = snapshot.content;
  const managedBlock = getManagedTOMLBlock(existing);
  if (managedBlock && !isManagedCodexBlock(managedBlock, tokenFilePath)) {
    throw new Error(`existing Codex managed block is no longer owned by this installation`);
  }
  const normalized = managedBlock ? null : parseNormalizedCodexServer(existing, tokenFilePath);
  const cleaned = normalized
    ? removeNormalizedCodexServer(existing, normalized)
    : removeTOMLBlock(existing);
  assertNoUnmanagedCodexConflict(cleaned);
  const backupPath = await backupFile(codexConfig, snapshot, dryRun);
  const block = buildTOMLBlock(controller, tokenFilePath);
  const next = `${cleaned}${cleaned ? '\n\n' : ''}${block}\n`;
  const installedHash = sha256Text(next);
  const originalHash = snapshot.exists ? snapshot.identity.hash : null;

  if (dryRun) {
    log('DRY-RUN', `would update ${codexConfig}: managed block for "${MCP_SERVER_KEY}" (Controller + TOKEN_FILE)`);
    return { configPath: codexConfig, backupPath, existedBefore, installedHash, originalHash };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({
      configPath: codexConfig,
      backupPath,
      existedBefore,
      installedHash,
      originalHash,
    });
  }
  await assertClientConfigUnchanged(codexConfig, snapshot);
  await writeTextAtomic(codexConfig, next);
  log('OK', `Codex config updated: ${codexConfig}`);
  return { configPath: codexConfig, backupPath, existedBefore, installedHash, originalHash };
}

/**
 * 配置 ZCode（JSON）：更新单 clash-control server key
 * 不删除其他 MCP Server
 */
export async function configureZcode(controller, tokenFilePath, dryRun, options = {}) {
  const zcodeConfig = configuredClientPath('zcode', options);
  const snapshot = await readClientConfigStrict(zcodeConfig, { allowMissing: true });
  const existedBefore = snapshot.exists;
  const data = snapshot.exists ? JSON.parse(snapshot.content) : {};
  data.mcp ??= {};
  data.mcp.servers ??= {};
  const previousServer = data.mcp.servers[MCP_SERVER_KEY];
  if (previousServer
    && !isManagedJsonServer(previousServer, tokenFilePath, { allowLegacyWithoutToken: true })) {
    throw new Error(`unmanaged ZCode MCP server already uses key "${MCP_SERVER_KEY}"`);
  }
  const backupPath = await backupFile(zcodeConfig, snapshot, dryRun);

  // 更新同一个 key（不新增 adapter key）
  data.mcp.servers[MCP_SERVER_KEY] = buildServerObject(
    controller,
    tokenFilePath,
    previousServer,
  );

  const next = JSON.stringify(data, null, 2) + '\n';
  const installedHash = sha256Text(next);
  const originalHash = snapshot.exists ? snapshot.identity.hash : null;
  if (dryRun) {
    log('DRY-RUN', `would update ${zcodeConfig}: server "${MCP_SERVER_KEY}" (Controller + TOKEN_FILE)`);
    return { configPath: zcodeConfig, backupPath, existedBefore, installedHash, originalHash };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({
      configPath: zcodeConfig,
      backupPath,
      existedBefore,
      installedHash,
      originalHash,
    });
  }
  await assertClientConfigUnchanged(zcodeConfig, snapshot);
  await writeTextAtomic(zcodeConfig, next);
  log('OK', `ZCode config updated: ${zcodeConfig}`);
  return { configPath: zcodeConfig, backupPath, existedBefore, installedHash, originalHash };
}

/**
 * 配置 TRAE（JSON，全局路径）：更新单 clash-control server key
 * 不写项目内 .trae/mcp.json；使用全局路径探测
 */
export async function configureTrae(controller, tokenFilePath, dryRun, options = {}) {
  const traeConfig = configuredClientPath('trae', options);
  if (!traeConfig) {
    throw new Error('TRAE global config path could not be determined; set TRAE_MCP_CONFIG explicitly');
  }

  const snapshot = await readClientConfigStrict(traeConfig, { allowMissing: true });
  const existedBefore = snapshot.exists;
  const data = snapshot.exists ? JSON.parse(snapshot.content) : {};
  data.mcpServers ??= {};
  const previousServer = data.mcpServers[MCP_SERVER_KEY];
  if (previousServer
    && !isManagedJsonServer(previousServer, tokenFilePath, { allowLegacyWithoutToken: true })) {
    throw new Error(`unmanaged TRAE MCP server already uses key "${MCP_SERVER_KEY}"`);
  }
  const backupPath = await backupFile(traeConfig, snapshot, dryRun);

  data.mcpServers[MCP_SERVER_KEY] = buildServerObject(
    controller,
    tokenFilePath,
    previousServer,
  );

  const next = JSON.stringify(data, null, 2) + '\n';
  const installedHash = sha256Text(next);
  const originalHash = snapshot.exists ? snapshot.identity.hash : null;
  if (dryRun) {
    log('DRY-RUN', `would update ${traeConfig}: server "${MCP_SERVER_KEY}" (Controller + TOKEN_FILE)`);
    return { configPath: traeConfig, backupPath, existedBefore, installedHash, originalHash };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({
      configPath: traeConfig,
      backupPath,
      existedBefore,
      installedHash,
      originalHash,
    });
  }
  await assertClientConfigUnchanged(traeConfig, snapshot);
  await writeTextAtomic(traeConfig, next);
  log('OK', `TRAE config updated: ${traeConfig}`);
  return { configPath: traeConfig, backupPath, existedBefore, installedHash, originalHash };
}

// --- 客户端配置卸载 ---

function uninstallConfigPath(clientName, options = {}) {
  const discovered = getClientConfigPaths([clientName])[clientName];
  if (options.configPath === undefined) return discovered;
  if (typeof options.configPath !== 'string'
    || !isAbsolute(options.configPath)
    || resolve(options.configPath) !== options.configPath) {
    throw new Error(`${clientName} uninstall configPath must be a canonical absolute path`);
  }
  if (clientName !== 'trae' && options.configPath !== discovered) {
    throw new Error(`${clientName} uninstall configPath does not match the supported global path`);
  }
  if (clientName === 'trae') {
    const reserved = getClientConfigPaths(['codex', 'zcode']);
    if (Object.values(reserved).includes(options.configPath)) {
      throw new Error('TRAE uninstall configPath collides with another client');
    }
  }
  return options.configPath;
}

/**
 * 从 Codex TOML 配置中移除 managed block
 * 恢复为备份的原配置（移除 TOKEN_FILE，同时移除整个 managed block）
 */
export async function uninstallCodex(dryRun, options = {}) {
  const codexConfig = uninstallConfigPath('codex', options);
  const snapshot = await readClientConfigStrict(codexConfig, { allowMissing: true });
  if (!snapshot.exists) {
    log('INFO', `Codex config not found: ${codexConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({
        configPath: codexConfig,
        installedExists: false,
        installedHash: null,
        changed: false,
      });
    }
    return {
      configPath: codexConfig,
      backupPath: null,
      existedBefore: false,
      installedExists: false,
      installedHash: null,
      changed: false,
    };
  }
  const managedBlock = getManagedTOMLBlock(snapshot.content);
  if (!managedBlock) {
    log('INFO', `Codex managed block not found: ${codexConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({
        configPath: codexConfig,
        installedExists: true,
        installedHash: snapshot.identity.hash,
        changed: false,
      });
    }
    return {
      configPath: codexConfig,
      backupPath: null,
      existedBefore: true,
      installedExists: true,
      installedHash: snapshot.identity.hash,
      changed: false,
    };
  }
  if (!isManagedCodexBlock(managedBlock, CREDENTIALS_PATH)) {
    throw new Error('Codex clash-control block is not owned by this installation');
  }
  const backupPath = await backupFile(codexConfig, snapshot, dryRun);
  const cleaned = removeTOMLBlock(snapshot.content);
  const next = `${cleaned ? cleaned + '\n' : ''}`;
  const installedHash = sha256Text(next);

  if (dryRun) {
    log('DRY-RUN', `would remove managed block from ${codexConfig}`);
    return { configPath: codexConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({ configPath: codexConfig, installedExists: true, installedHash, changed: true });
  }
  await assertClientConfigUnchanged(codexConfig, snapshot);
  await writeTextAtomic(codexConfig, next);
  log('OK', `Codex managed block removed: ${codexConfig}`);
  return { configPath: codexConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
}

/**
 * 从 ZCode JSON 配置中移除 clash-control server key
 */
export async function uninstallZcode(dryRun, options = {}) {
  const zcodeConfig = uninstallConfigPath('zcode', options);
  const snapshot = await readClientConfigStrict(zcodeConfig, { allowMissing: true });
  if (!snapshot.exists) {
    log('INFO', `ZCode config not found: ${zcodeConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({ configPath: zcodeConfig, installedExists: false, installedHash: null, changed: false });
    }
    return { configPath: zcodeConfig, backupPath: null, existedBefore: false, installedExists: false, installedHash: null, changed: false };
  }
  const data = JSON.parse(snapshot.content);
  const server = data?.mcp?.servers?.[MCP_SERVER_KEY];
  if (!server) {
    log('INFO', `ZCode server "${MCP_SERVER_KEY}" not found: ${zcodeConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({ configPath: zcodeConfig, installedExists: true, installedHash: snapshot.identity.hash, changed: false });
    }
    return { configPath: zcodeConfig, backupPath: null, existedBefore: true, installedExists: true, installedHash: snapshot.identity.hash, changed: false };
  }
  if (!isManagedJsonServer(server, CREDENTIALS_PATH)) {
    throw new Error(`ZCode server "${MCP_SERVER_KEY}" is not owned by this installation`);
  }
  const backupPath = await backupFile(zcodeConfig, snapshot, dryRun);
  delete data.mcp.servers[MCP_SERVER_KEY];
  const next = JSON.stringify(data, null, 2) + '\n';
  const installedHash = sha256Text(next);

  if (dryRun) {
    log('DRY-RUN', `would remove "${MCP_SERVER_KEY}" from ${zcodeConfig}`);
    return { configPath: zcodeConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({ configPath: zcodeConfig, installedExists: true, installedHash, changed: true });
  }
  await assertClientConfigUnchanged(zcodeConfig, snapshot);
  await writeTextAtomic(zcodeConfig, next);
  log('OK', `ZCode server "${MCP_SERVER_KEY}" removed: ${zcodeConfig}`);
  return { configPath: zcodeConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
}

/**
 * 从 TRAE JSON 配置中移除 clash-control server key
 */
export async function uninstallTrae(dryRun, options = {}) {
  const traeConfig = uninstallConfigPath('trae', options);
  if (!traeConfig) {
    if (options.beforeWrite) {
      throw new Error('TRAE global config path disappeared during uninstall');
    }
    log('INFO', `TRAE config not found: ${traeConfig ?? 'null'}`);
    return;
  }
  const snapshot = await readClientConfigStrict(traeConfig, { allowMissing: true });
  if (!snapshot.exists) {
    log('INFO', `TRAE config not found: ${traeConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({ configPath: traeConfig, installedExists: false, installedHash: null, changed: false });
    }
    return { configPath: traeConfig, backupPath: null, existedBefore: false, installedExists: false, installedHash: null, changed: false };
  }
  const data = JSON.parse(snapshot.content);
  const server = data?.mcpServers?.[MCP_SERVER_KEY];
  if (!server) {
    log('INFO', `TRAE server "${MCP_SERVER_KEY}" not found: ${traeConfig}`);
    if (!dryRun && options.beforeWrite) {
      await options.beforeWrite({ configPath: traeConfig, installedExists: true, installedHash: snapshot.identity.hash, changed: false });
    }
    return { configPath: traeConfig, backupPath: null, existedBefore: true, installedExists: true, installedHash: snapshot.identity.hash, changed: false };
  }
  if (!isManagedJsonServer(server, CREDENTIALS_PATH)) {
    throw new Error(`TRAE server "${MCP_SERVER_KEY}" is not owned by this installation`);
  }
  const backupPath = await backupFile(traeConfig, snapshot, dryRun);
  delete data.mcpServers[MCP_SERVER_KEY];
  const next = JSON.stringify(data, null, 2) + '\n';
  const installedHash = sha256Text(next);

  if (dryRun) {
    log('DRY-RUN', `would remove "${MCP_SERVER_KEY}" from ${traeConfig}`);
    return { configPath: traeConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
  }

  if (options.beforeWrite) {
    await options.beforeWrite({ configPath: traeConfig, installedExists: true, installedHash, changed: true });
  }
  await assertClientConfigUnchanged(traeConfig, snapshot);
  await writeTextAtomic(traeConfig, next);
  log('OK', `TRAE server "${MCP_SERVER_KEY}" removed: ${traeConfig}`);
  return { configPath: traeConfig, backupPath, existedBefore: true, installedExists: true, installedHash, changed: true };
}

// ============================================================================
// MCP 子进程握手 (P0-2.5: 安装后启动 MCP initialize/tools-list)
// ============================================================================

/**
 * 启动 MCP 子进程并完成 initialize + tools-list 握手
 *
 * @param {Object} env — 环境变量
 * @param {number} timeoutMs — 超时（毫秒）
 * @returns {Object} { ok, tools, error }
 */
export async function spawnMcpAndHandshake(env, timeoutMs = 10000, options = {}) {
  const entry = serverEntry();
  if (!existsSync(entry)) {
    return { ok: false, tools: [], error: `server entry not found: ${entry} (run npm run build)` };
  }

  return new Promise((resolve) => {
    const child = spawn(nodePath(), [entry], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    });

    let stdout = '';
    let stderr = '';
    let settled = false;
    const tools = [];
    let capabilitiesResult = null;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGTERM');
        resolve({ ok: false, tools, error: `MCP handshake timed out after ${timeoutMs}ms` });
      }
    }, timeoutMs);

    child.stdout.on('data', (data) => {
      stdout += data.toString();
      // 按行解析 JSON-RPC 响应
      const lines = stdout.split('\n');
      stdout = lines.pop() || ''; // 保留最后一行不完整的

      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id === 1 && msg.result?.protocolVersion) {
            // initialize 成功，发送 tools-list
            const toolsListReq = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };
            child.stdin.write(JSON.stringify(toolsListReq) + '\n');
          } else if (msg.id === 2 && msg.result?.tools) {
            // tools-list 成功
            tools.push(...msg.result.tools);
            if (options.callCapabilities) {
              if (!tools.some((tool) => tool.name === 'clash.capabilities')) {
                settled = true;
                clearTimeout(timer);
                child.kill('SIGTERM');
                resolve({ ok: false, tools, capabilitiesResult: null, error: 'clash.capabilities tool is missing' });
              } else {
                child.stdin.write(`${JSON.stringify({
                  jsonrpc: '2.0',
                  id: 3,
                  method: 'tools/call',
                  params: { name: 'clash.capabilities', arguments: {} },
                })}\n`);
              }
            } else {
              settled = true;
              clearTimeout(timer);
              child.kill('SIGTERM');
              resolve({ ok: true, tools, capabilitiesResult, error: null });
            }
          } else if (msg.id === 3) {
            settled = true;
            clearTimeout(timer);
            child.kill('SIGTERM');
            if (msg.error || msg.result?.isError) {
              resolve({ ok: false, tools, capabilitiesResult: msg.result ?? null, error: msg.error?.message ?? 'clash.capabilities returned an error' });
            } else {
              capabilitiesResult = msg.result ?? null;
              resolve({ ok: true, tools, capabilitiesResult, error: null });
            }
          }
        } catch { /* not JSON, ignore */ }
      }
    });

    child.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ ok: false, tools, error: `spawn error: ${err.message}` });
      }
    });

    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          ok: false,
          tools,
          error: `MCP exited with code ${code}` + (stderr ? ` (stderr: ${stderr.slice(0, 500)})` : ''),
        });
      }
    });

    // 发送 initialize
    const initReq = {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'adapter-installer', version: '1.0.0-rc.1' },
      },
    };
    child.stdin.write(JSON.stringify(initReq) + '\n');
  });
}

// ============================================================================
// 凭据与 leases 清理
// ============================================================================

export async function removeCredentialsAndLeases(dryRun, customDir) {
  const managedRoot = resolve(customDir ?? ADAPTER_DIR);
  const credPath = customDir ? join(managedRoot, 'credentials.json') : CREDENTIALS_PATH;
  const leasesDir = customDir ? join(managedRoot, 'leases') : LEASES_DIR;
  for (const candidate of [credPath, leasesDir]) {
    const resolvedCandidate = resolve(candidate);
    if (!resolvedCandidate.startsWith(`${managedRoot}${sep}`)) {
      throw new Error(`refusing to clean path outside Adapter directory: ${resolvedCandidate}`);
    }
  }

  const assertCleanupRootSafe = async () => {
    const exists = await assertClientConfigParentSafe(join(managedRoot, '.cleanup-sentinel'));
    if (!exists) return false;
    const metadata = await lstat(managedRoot);
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`Adapter cleanup root must be a real directory: ${managedRoot}`);
    }
    return true;
  };
  if (!await assertCleanupRootSafe()) return { ok: true, errors: [] };

  if (dryRun) {
    if (existsSync(credPath)) log('DRY-RUN', `would delete ${credPath}`);
    log('DRY-RUN', `would remove leases directory ${leasesDir} (if present)`);
    return { ok: true, errors: [] };
  }

  const errors = [];
  if (existsSync(credPath)) {
    try {
      await assertCleanupRootSafe();
      await unlink(credPath);
      log('OK', `deleted credentials: ${credPath}`);
    } catch (e) {
      const message = `failed to delete ${credPath}: ${e.message}`;
      errors.push(message);
      log('WARN', message);
    }
  }
  if (existsSync(leasesDir)) {
    try {
      await assertCleanupRootSafe();
      // fs.rm removes a symlink itself and does not recurse through its target.
      // The former readdir/unlink loop followed a malicious leases-directory
      // symlink and could delete files outside the Adapter directory.
      await rm(leasesDir, { recursive: true, force: false, maxRetries: 2 });
      log('OK', `removed leases directory: ${leasesDir}`);
    } catch (e) {
      const message = `failed to remove leases dir: ${e.message}`;
      errors.push(message);
      log('WARN', message);
    }
  }
  return { ok: errors.length === 0, errors };
}

// ============================================================================
// 辅助：execFile Promise 封装
// ============================================================================

function execFileAsync(cmd, args, includeStderr = false) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { encoding: 'utf-8' }, (err, stdout, stderr) => {
      if (err) {
        reject(err);
      } else {
        resolve((includeStderr ? stdout + stderr : stdout).trim());
      }
    });
  });
}
