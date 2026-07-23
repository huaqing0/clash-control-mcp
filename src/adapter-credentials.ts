/**
 * Adapter 凭据文件安全读取
 *
 * v0.5-D 整改 P1-1/P1-2：fail-closed + 严格 schema 校验
 *
 * 优先级与 fail-closed 语义：
 *   1. 显式 CLASH_VERGE_ADAPTER_TOKEN_FILE 指向的文件：
 *      - 不存在 → 抛错（不得回退）
 *      - 存在但 stat/JSON/schema/endpoint 任何校验失败 → 抛错（不得回退）
 *   2. 默认路径 ~/Library/Application Support/clash-control-mcp/adapter/credentials.json：
 *      - 不存在 → 允许回退到旧环境变量兼容路径
 *      - 存在但校验失败 → 抛错（不得回退）
 *   3. 旧环境变量 CLASH_VERGE_ADAPTER_TOKEN + CLASH_VERGE_ADAPTER_URL（向后兼容 PoC）
 *
 * 安全打开：O_NOFOLLOW + lstat pre-check + fstat 校验
 *   - regular file
 *   - nlink === 1（无硬链接）
 *   - owner === current uid
 *   - mode === 0600
 *   - size ≤ 4 KiB
 */

import {
  openSync,
  fstatSync,
  readFileSync,
  closeSync,
  lstatSync,
  existsSync,
  constants as fsConstants,
} from 'node:fs';
import { resolve, join } from 'node:path';
import { homedir } from 'node:os';
import { parseBoundedIntegerEnv } from './env-config.js';

/** 凭据文件最大大小 (4 KiB) */
const MAX_CREDENTIALS_FILE_SIZE = 4 * 1024;

/** 支持的 protocolVersion 列表 */
const SUPPORTED_PROTOCOL_VERSIONS = ['v1'];

/** Token 最小长度（32 字符 ≈ 128 bit hex） */
const MIN_TOKEN_LENGTH = 32;

/** installationId UUID 正则（大小写不敏感， canonical 8-4-4-4-12） */
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/** createdAt 合理下限（2024-01-01 UTC，早于此时间视为非法） */
const MIN_CREATED_AT_MS = 1_704_067_200_000;

/** 凭据文件 schema */
export interface AdapterCredentials {
  /** Adapter 协议版本（如 "v1"） */
  protocolVersion: string;
  /** Adapter endpoint URL（如 "http://127.0.0.1:33331"） */
  endpoint: string;
  /** Bearer Token（至少 32 字符） */
  token: string;
  /** 凭据创建时间（Unix 毫秒） */
  createdAt: number;
  /** 安装实例 ID（UUID） */
  installationId: string;
}

/**
 * 返回 macOS 默认凭据文件路径
 * 不得根据 cwd、桌面、项目目录或 Profile 路径推导凭据位置
 */
export function defaultCredentialsPath(): string {
  return join(
    homedir(),
    'Library',
    'Application Support',
    'clash-control-mcp',
    'adapter',
    'credentials.json',
  );
}

/** 返回默认凭据所在目录（用于路径校验） */
function defaultCredentialsDir(): string {
  return resolve(
    join(homedir(), 'Library', 'Application Support', 'clash-control-mcp', 'adapter'),
  );
}

/**
 * 安全读取凭据文件（fail-closed：任何校验失败均抛错，不回退）
 *
 * 在 Unix 系统上使用 O_NOFOLLOW 打开（防止 symlink 攻击），
 * 在同一 fd 上 fstat 校验：
 * - 必须为 regular file
 * - link count 必须为 1（无硬链接）
 * - owner 必须为当前用户
 * - mode 必须为 0600
 * - 大小不超过 MAX_CREDENTIALS_FILE_SIZE
 *
 * 然后从同一 fd 读取内容并解析 JSON，严格校验 schema。
 *
 * 不得使用 existsSync + 按路径 open 的 TOCTOU 组合。
 */
export function readCredentialsSecure(filePath?: string): AdapterCredentials {
  const path = filePath ?? defaultCredentialsPath();
  const resolved = resolve(path);

  // 路径校验：默认路径必须在固定凭据目录内（防 traversal）
  // 用户显式传入的路径由调用方负责，但仍执行 O_NOFOLLOW + fstat 保护
  if (!filePath) {
    const defaultDir = defaultCredentialsDir();
    if (resolved !== join(defaultDir, 'credentials.json') && !resolved.startsWith(defaultDir + '/')) {
      throw new Error(`default credentials path must be within ${defaultDir}, got ${resolved}`);
    }
  }

  // lstat pre-check：拒绝 symlink（与 O_NOFOLLOW 双重防护，规避 macOS 平台差异）
  // 注意：lstat 失败不在这里抛错，让下面的 openSync 统一处理"文件不存在"
  try {
    const lstat = lstatSync(resolved);
    if (lstat.isSymbolicLink()) {
      throw new Error(`credentials file is a symlink: ${resolved}`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('symlink')) {
      throw err;
    }
    // lstat 失败可能是 ENOENT，继续 open 以获得准确错误
  }

  // O_NOFOLLOW: 如果 path 是 symlink 则直接失败
  const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
  let fd: number;
  try {
    fd = openSync(resolved, O_NOFOLLOW | 0); // O_RDONLY
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new Error(`credentials file not found: ${resolved}`);
    }
    throw new Error(`failed to open credentials file (no-follow): ${resolved} (${code ?? 'unknown'})`);
  }

  try {
    const stat = fstatSync(fd);

    // 1. 必须为 regular file
    if (!stat.isFile()) {
      throw new Error('credentials file is not a regular file');
    }

    // 2. link count 必须为 1（无硬链接）
    if (stat.nlink !== 1) {
      throw new Error(`credentials file has multiple hard links (nlink=${stat.nlink}), expected 1`);
    }

    // 3. owner 必须为当前用户 (Unix only)
    if (typeof stat.uid === 'number' && process.getuid) {
      const currentUid = process.getuid();
      if (stat.uid !== currentUid) {
        throw new Error(
          `credentials file owner uid=${stat.uid} does not match current user uid=${currentUid}`,
        );
      }
    }

    // 4. mode 必须为 0600（仅 owner 读写）
    if (typeof stat.mode === 'number') {
      const mode = stat.mode & 0o777;
      if (mode !== 0o600) {
        throw new Error(`credentials file mode=${mode.toString(8)}, expected 0600`);
      }
    }

    // 5. 大小不超过上限
    if (stat.size > MAX_CREDENTIALS_FILE_SIZE) {
      throw new Error(
        `credentials file size ${stat.size} exceeds max ${MAX_CREDENTIALS_FILE_SIZE}`,
      );
    }

    // 从同一 fd 读取内容
    const content = readFileSync(fd, 'utf-8');
    return parseCredentialsStrict(content);
  } finally {
    closeSync(fd);
  }
}

/**
 * 严格解析凭据 JSON 并校验 schema（P1-2）
 *
 * 不得使用 String()/Number() 强制转换错误类型。
 * 所有字段类型不匹配直接抛错。
 */
function parseCredentialsStrict(content: string): AdapterCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new Error('failed to parse credentials JSON');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('credentials JSON must be an object');
  }

  const obj = parsed as Record<string, unknown>;

  // 必填字段存在性
  const required = ['protocolVersion', 'endpoint', 'token', 'createdAt', 'installationId'];
  for (const field of required) {
    if (!(field in obj)) {
      throw new Error(`credentials JSON missing required field: ${field}`);
    }
  }
  const unknown = Object.keys(obj).filter((field) => !required.includes(field));
  if (unknown.length > 0) {
    throw new Error(`credentials JSON contains unknown fields: ${unknown.join(', ')}`);
  }

  // protocolVersion: 非空字符串且在支持列表中
  const { protocolVersion } = obj;
  if (typeof protocolVersion !== 'string' || protocolVersion.length === 0) {
    throw new Error('credentials.protocolVersion must be a non-empty string');
  }
  if (!SUPPORTED_PROTOCOL_VERSIONS.includes(protocolVersion)) {
    throw new Error(
      `credentials.protocolVersion "${protocolVersion}" not in supported list ${JSON.stringify(SUPPORTED_PROTOCOL_VERSIONS)}`,
    );
  }

  // endpoint: 必须是字符串
  const { endpoint } = obj;
  if (typeof endpoint !== 'string' || endpoint.length === 0) {
    throw new Error('credentials.endpoint must be a non-empty string');
  }
  validateLoopbackEndpointStrict(endpoint);
  if (endpoint !== 'http://127.0.0.1:33331') {
    throw new Error('credentials.endpoint must be exactly http://127.0.0.1:33331');
  }

  // token: 字符串且长度 ≥ 32
  const { token } = obj;
  if (typeof token !== 'string') {
    throw new Error('credentials.token must be a string');
  }
  if (token.length < MIN_TOKEN_LENGTH) {
    throw new Error(`credentials.token length ${token.length} < ${MIN_TOKEN_LENGTH}`);
  }

  // createdAt: 必须是 number（不接受字符串），且为有限安全整数且合理
  const { createdAt } = obj;
  if (typeof createdAt !== 'number' || !Number.isFinite(createdAt) || !Number.isSafeInteger(createdAt)) {
    throw new Error('credentials.createdAt must be a finite safe integer');
  }
  if (createdAt < MIN_CREATED_AT_MS) {
    throw new Error(`credentials.createdAt ${createdAt} is before minimum ${MIN_CREATED_AT_MS}`);
  }
  if (createdAt > Date.now() + 60_000) {
    throw new Error(`credentials.createdAt ${createdAt} is in the future`);
  }

  // installationId: UUID 字符串
  const { installationId } = obj;
  if (typeof installationId !== 'string' || !UUID_RE.test(installationId)) {
    throw new Error('credentials.installationId must be a canonical UUID string');
  }

  return {
    protocolVersion,
    endpoint,
    token,
    createdAt,
    installationId,
  };
}

/**
 * 严格校验 endpoint 为 loopback HTTP origin（P1-2）
 *
 * 要求：
 *   - scheme = http
 *   - host ∈ {127.0.0.1, localhost, ::1}
 *   - 无 username/password
 *   - 无 query/fragment
 *   - path 为空或仅为 "/"（不允许多余 path）
 */
function validateLoopbackEndpointStrict(endpoint: string): void {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error(`credentials.endpoint is not a valid URL: ${endpoint}`);
  }

  if (url.protocol !== 'http:') {
    throw new Error(`credentials.endpoint must use http scheme, got ${url.protocol}`);
  }

  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
    throw new Error(`credentials.endpoint must be loopback, got ${host}`);
  }

  if (url.username !== '' || url.password !== '') {
    throw new Error('credentials.endpoint must not contain credentials');
  }
  if (url.search !== '') {
    throw new Error(`credentials.endpoint must not contain query: ${url.search}`);
  }
  if (url.hash !== '') {
    throw new Error(`credentials.endpoint must not contain fragment: ${url.hash}`);
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new Error(`credentials.endpoint must not contain path: ${url.pathname}`);
  }
}

/**
 * resolveAdapterConfig — fail-closed 版本（P1-1）
 *
 * 优先级与回退规则：
 *   1. 显式 CLASH_VERGE_ADAPTER_TOKEN_FILE：文件不存在或校验失败 → 抛错（不回退）
 *   2. 默认路径凭据文件：
 *      - 不存在 → 回退到旧环境变量
 *      - 存在但校验失败 → 抛错（不回退）
 *   3. 旧环境变量 CLASH_VERGE_ADAPTER_TOKEN + CLASH_VERGE_ADAPTER_URL（向后兼容 PoC）
 *
 * @returns Adapter 配置或 null（完全未配置时）
 * @throws 当显式 TOKEN_FILE 指向无效凭据，或默认凭据文件存在但校验失败时抛错
 */
export function resolveAdapterConfig(): {
  url: string;
  token: string;
  timeoutMs: number;
  protocolVersion?: string;
} | null {
  const explicitTokenFile = process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;
  const defaultPath = defaultCredentialsPath();
  const tokenFile = explicitTokenFile ?? defaultPath;
  const isExplicit = !!explicitTokenFile;
  const fileExists = existsSync(tokenFile);

  // 1. 显式 TOKEN_FILE：文件不存在 → 抛错
  if (isExplicit && !fileExists) {
    throw new Error(
      `CLASH_VERGE_ADAPTER_TOKEN_FILE points to "${tokenFile}" but file does not exist`,
    );
  }

  // 2. 默认凭据文件存在（或显式文件存在）：必须通过校验，否则抛错（不回退）
  if (fileExists) {
    const creds = readCredentialsSecure(tokenFile);
    return {
      url: creds.endpoint,
      token: creds.token,
      timeoutMs: parseBoundedIntegerEnv(
        'CLASH_VERGE_ADAPTER_TIMEOUT_MS',
        process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS,
        30_000,
        1_000,
        60_000,
      ),
      protocolVersion: creds.protocolVersion,
    };
  }

  // 3. 默认凭据文件不存在 → 回退到旧环境变量兼容路径
  const envToken = process.env.CLASH_VERGE_ADAPTER_TOKEN;
  if (envToken) {
    if (envToken.length < MIN_TOKEN_LENGTH) {
      throw new Error(
        `CLASH_VERGE_ADAPTER_TOKEN length ${envToken.length} < ${MIN_TOKEN_LENGTH} (credentials file not present)`,
      );
    }
    const envUrl = process.env.CLASH_VERGE_ADAPTER_URL ?? 'http://127.0.0.1:33331';
    // 校验 envUrl 也必须是 loopback HTTP（fail-closed）
    validateLoopbackEndpointStrict(envUrl);
    return {
      url: envUrl,
      token: envToken,
      timeoutMs: parseBoundedIntegerEnv(
        'CLASH_VERGE_ADAPTER_TIMEOUT_MS',
        process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS,
        30_000,
        1_000,
        60_000,
      ),
    };
  }

  return null;
}
