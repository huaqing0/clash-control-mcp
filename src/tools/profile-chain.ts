/**
 * Tools: v0.5-A 只读检查
 *   clash.profiles.inspect_chain
 *   clash.merge.inspect
 *   clash.override.inspect
 *   clash.rules.inspect
 *
 * Per v2.3.1 §6 v0.5-A:
 *   - 只读检查与安全刷新
 *   - 识别 Profile 真实类型（本地、远程订阅、Merge、Script、Rules、Proxies、Groups）
 *   - 返回活动 Profile UID、类型、owner 引用链和各层指纹
 *   - Profile/Merge/Script/Rules/Proxies/Groups 引用关系可审计
 *   - 所有订阅 URL/Token/Secret 默认脱敏
 *   - v0.5-A 默认只读
 *
 * 安全约束（v0.5-A 整改）:
 *   - UID 输入必须匹配 ^[A-Za-z0-9_-]{1,120}$，拒绝任何路径分隔符、点号穿越
 *   - 所有解析的文件路径必须严格落在 <configRoot>/profiles/ 目录内
 *   - Script 文件按原始内容计算指纹，不得作为 YAML 解析
 *   - 解析失败必须返回结构化 parseError，不得静默吞没
 *   - 列表型结果（rules）必须支持分页与 payload 上限
 */

import type { VergeDetectionResult, VergeProfile } from '../verge-detector.js';
import { readFileSync, existsSync, realpathSync, statSync } from 'node:fs';
import { resolve, relative, isAbsolute, dirname } from 'node:path';
import * as yaml from 'yaml';
import { createHash } from 'node:crypto';
import { redactValue } from '../redaction.js';
import {
  configFingerprint,
  rulesetFingerprint,
  buildRuleIndex,
  normalizeRule,
} from '../rule-fingerprint.js';
import { ErrorCode, ClashControlMcpError } from '../errors.js';

// --- 安全常量 ---

/** Verge Profile UID 合法字符集（与 profiles.yaml 一致，禁止路径分隔符与点号）。 */
const UID_PATTERN = /^[A-Za-z0-9_-]{1,120}$/;

/** 单工具返回的规则条目硬上限（payload 上限保护）。 */
const MAX_RULES_RETURNED = 200;
const DEFAULT_RULES_LIMIT = 50;

// --- 类型定义 ---

export type ProfileLayerType =
  | 'profile' | 'merge' | 'script' | 'rules' | 'proxies' | 'groups';

export type LayerParseStatus = 'ok' | 'missing' | 'parse_error' | 'not_yaml';

export interface StructuredParseError {
  file: string;
  message: string;
}

export interface ChainLayer {
  type: ProfileLayerType;
  uid: string | null;
  name: string | null;
  path: string | null;
  exists: boolean;
  fingerprint: string | null;
  /** 指纹算法：yaml-config（规范化 JSON 哈希） | raw-content（原始字节 sha256） */
  fingerprintAlgorithm: 'yaml-config' | 'raw-content' | null;
  configKeys: string[];
  parseStatus: LayerParseStatus;
  parseError?: StructuredParseError;
  sizeBytes?: number;
  summary?: Record<string, unknown>;
}

export interface InspectChainResult {
  activeProfileUid: string;
  activeProfileType: string;
  activeProfileName: string | null;
  layers: ChainLayer[];
  totalLayers: number;
  hasSubscription: boolean;
  /** 脱敏后的订阅 URL（永远不含 token/secret） */
  subscriptionUrl: string | null;
  lastUpdated: number | null;
  notes: string[];
}

export interface MergeInspectResult {
  uid: string | null;
  path: string | null;
  exists: boolean;
  parseStatus: LayerParseStatus;
  parseError?: StructuredParseError;
  configKeys: string[];
  fingerprint: string | null;
  summary: {
    hasDns: boolean;
    hasTun: boolean;
    hasRules: boolean;
    hasProxyGroups: boolean;
    ruleCount: number;
  };
  rules: PaginatedRules;
}

export interface OverrideInspectResult {
  uid: string | null;
  path: string | null;
  exists: boolean;
  parseStatus: LayerParseStatus;
  parseError?: StructuredParseError;
  configKeys: string[];
  fingerprint: string | null;
  /** Override 文件类型：yaml | script */
  fileType: 'yaml' | 'script' | null;
}

export interface RulesInspectResult {
  source: 'profile' | 'merge' | 'rules' | 'runtime';
  sourcePath: string | null;
  parseStatus: LayerParseStatus;
  parseError?: StructuredParseError;
  ruleCount: number;
  rulesetFingerprint: string;
  rules: PaginatedRules;
  hasMatch: boolean;
  matchIndex: number | null;
  summary: string;
  /** 当 source='rules' 时，Verge 规则增强模板的分区统计。 */
  rulesEnhancement?: {
    prependCount: number;
    appendCount: number;
    deleteCount: number;
    /** 当前分页展示的分区（prepend / append / delete）。 */
    section: 'prepend' | 'append' | 'delete';
  };
}

export interface PaginatedRules {
  total: number;
  returned: number;
  nextCursor: string | undefined;
  items: Array<{
    index: number;
    rule: string;
    fingerprint: string;
    type: string;
  }>;
  limit: number;
  cursor: number;
}

// --- 安全辅助函数 ---

/**
 * 校验 UID 格式。拒绝任何含路径分隔符、点号或空字符的输入，防止目录穿越。
 */
export function isValidUid(uid: string | undefined | null): uid is string {
  return typeof uid === 'string' && UID_PATTERN.test(uid);
}

/**
 * 抛出 INVALID_UID 错误。统一错误语义。
 */
function assertValidUid(uid: string | undefined | null, field: string): asserts uid is string {
  if (!isValidUid(uid)) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Invalid ${field}: must match ^[A-Za-z0-9_-]{1,120}$`,
      false,
    );
  }
}

/**
 * 安全解析 profile 目录内的文件路径。
 *
 * 1. 校验 UID
 * 2. 拼接 <configRoot>/profiles/<filename>
 * 3. 通过 realpath + relative 检查解析结果必须落在 profiles 目录内
 *
 * 返回绝对路径，或在穿越尝试时返回 null。
 */
export function safeResolveProfileFile(
  configRoot: string,
  uid: string,
  filename: string,
): string | null {
  if (!isValidUid(uid)) return null;
  // filename 由调用方基于 UID + 已知扩展名构造，不再接受任意字符
  if (!/^[A-Za-z0-9_.-]{1,140}$/.test(filename)) return null;
  if (filename.includes('/') || filename.includes('\\') || filename.includes('..')) return null;
  // 拒绝 '.'（当前目录）和仅由点/横线组成的文件名
  if (filename === '.' || filename === '-') return null;

  const profilesRoot = resolve(configRoot, 'profiles');
  const candidate = resolve(profilesRoot, filename);

  // 严格检查：候选路径的 dirname 必须等于 profilesRoot（或其真实路径）
  let canonicalProfilesRoot = profilesRoot;
  try {
    if (existsSync(profilesRoot)) canonicalProfilesRoot = realpathSync(profilesRoot);
  } catch {
    return null;
  }

  let canonicalCandidate = candidate;
  try {
    if (existsSync(candidate)) canonicalCandidate = realpathSync(candidate);
  } catch {
    return null;
  }

  // 候选文件必须位于 profiles 目录内
  const rel = relative(canonicalProfilesRoot, canonicalCandidate);
  if (rel.startsWith('..') || isAbsolute(rel)) return null;
  // 拒绝中间目录穿越（如 uid/../../etc/passwd）
  if (rel.split(/[\\/]/).some((seg) => seg === '..')) return null;

  // dirname(candidate) 必须等于 profilesRoot（不允许子目录写入，但允许读取子目录文件）
  // 这里只读检查，要求最终真实路径的父目录链中包含 profilesRoot
  let dir: string = canonicalCandidate;
  for (let i = 0; i < 16; i++) {
    if (dir === canonicalProfilesRoot) return canonicalCandidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

// --- 分页辅助 ---

interface PaginationInput {
  limit?: number;
  cursor?: string;
}

function normalizePagination(params: PaginationInput): { limit: number; cursor: number } {
  const rawLimit = params.limit;
  let limit = DEFAULT_RULES_LIMIT;
  if (typeof rawLimit === 'number' && Number.isFinite(rawLimit) && rawLimit > 0) {
    limit = Math.min(Math.trunc(rawLimit), MAX_RULES_RETURNED);
  }
  const rawCursor = params.cursor;
  let cursor = 0;
  if (typeof rawCursor === 'string' && rawCursor.length > 0) {
    const parsed = Number.parseInt(rawCursor, 10);
    if (Number.isFinite(parsed) && parsed > 0) cursor = parsed;
  }
  return { limit, cursor };
}

function paginateRules(
  rules: string[],
  params: PaginationInput,
): PaginatedRules {
  const { limit, cursor } = normalizePagination(params);
  const index = buildRuleIndex(rules);
  const total = index.length;
  const startIndex = Math.min(cursor, total);
  const endIndex = Math.min(startIndex + limit, total);
  const page = index.slice(startIndex, endIndex);
  const nextCursor = endIndex < total ? String(endIndex) : undefined;

  return {
    total,
    returned: page.length,
    nextCursor,
    items: page.map((entry) => ({
      index: entry.index,
      rule: entry.rule,
      fingerprint: entry.fingerprint,
      type: entry.rule.split(',')[0]?.trim() ?? 'UNKNOWN',
    })),
    limit,
    cursor: startIndex,
  };
}

// --- 通用文件读取与指纹 ---

interface ParsedYaml {
  config: Record<string, unknown> | null;
  parseStatus: LayerParseStatus;
  parseError?: StructuredParseError;
  fingerprint: string | null;
  configKeys: string[];
}

function readAndParseYaml(path: string): ParsedYaml {
  let content: string;
  try {
    content = readFileSync(path, 'utf-8');
  } catch (err) {
    return {
      config: null,
      parseStatus: 'missing',
      parseError: { file: path, message: 'Failed to read file' },
      fingerprint: null,
      configKeys: [],
    };
  }

  try {
    const parsed = yaml.parse(content);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      // 顶层不是对象：可能是纯字符串/数字/数组。记录但不视为可审计配置。
      return {
        config: null,
        parseStatus: 'not_yaml',
        parseError: { file: path, message: 'Top-level YAML value is not a mapping' },
        fingerprint: rawContentFingerprint(content),
        configKeys: [],
      };
    }
    const config = parsed as Record<string, unknown>;
    return {
      config,
      parseStatus: 'ok',
      fingerprint: configFingerprint(config),
      configKeys: Object.keys(config),
    };
  } catch (err) {
    return {
      config: null,
      parseStatus: 'parse_error',
      parseError: {
        file: path,
        message: err instanceof Error ? err.message : 'YAML parse failed',
      },
      fingerprint: rawContentFingerprint(content),
      configKeys: [],
    };
  }
}

/**
 * 计算原始内容的 sha256 指纹（前 16 hex 位，与 configFingerprint 长度一致）。
 * 用于 Script 文件和解析失败时的降级指纹。
 */
export function rawContentFingerprint(content: string): string {
  return createHash('sha256').update(content, 'utf-8').digest('hex').slice(0, 16);
}

function fileSize(path: string): number | undefined {
  try {
    return statSync(path).size;
  } catch {
    return undefined;
  }
}

/**
 * 对订阅 URL 进行深度脱敏：仅保留 scheme + host，路径与查询参数全部替换为 ***。
 * 比 redactValue 的通用字符串脱敏更严格，因为订阅 URL 的路径段往往本身就是凭据。
 */
function redactSubscriptionUrl(url: string | null): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.host}/***`;
  } catch {
    return '***';
  }
}

// --- clash.profiles.inspect_chain ---

export function inspectChain(detection: VergeDetectionResult): InspectChainResult {
  const notes: string[] = [];

  if (!detection.detected || !detection.profilesYaml || !detection.configRoot) {
    return {
      activeProfileUid: '',
      activeProfileType: '',
      activeProfileName: null,
      layers: [],
      totalLayers: 0,
      hasSubscription: false,
      subscriptionUrl: null,
      lastUpdated: null,
      notes: ['Verge not detected or profiles.yaml not available'],
    };
  }

  const activeProfile = detection.activeProfile;
  if (!activeProfile) {
    return {
      activeProfileUid: '',
      activeProfileType: '',
      activeProfileName: null,
      layers: [],
      totalLayers: 0,
      hasSubscription: false,
      subscriptionUrl: null,
      lastUpdated: null,
      notes: ['No active profile found'],
    };
  }

  const layers: ChainLayer[] = [];

  // Layer 1: 活动 Profile 自身
  // activeProfilePath 已由 verge-detector 通过 realpath 校验
  const profileLayer = buildProfileLayer(detection, activeProfile);
  layers.push(profileLayer);

  // Layer 2-6: option 引用的 merge/script/rules/proxies/groups
  const option = activeProfile.option ?? {};
  if (option.merge) {
    layers.push(buildReferencedLayer(detection.configRoot, 'merge', option.merge, 'yaml'));
  }
  if (option.script) {
    layers.push(buildReferencedLayer(detection.configRoot, 'script', option.script, 'js'));
  }
  if (option.rules) {
    layers.push(buildReferencedLayer(detection.configRoot, 'rules', option.rules, 'yaml'));
  }
  if (option.proxies) {
    layers.push(buildReferencedLayer(detection.configRoot, 'proxies', option.proxies, 'yaml'));
  }
  if (option.groups) {
    layers.push(buildReferencedLayer(detection.configRoot, 'groups', option.groups, 'yaml'));
  }

  return redactValue({
    activeProfileUid: activeProfile.uid,
    activeProfileType: activeProfile.type,
    activeProfileName: activeProfile.name,
    layers,
    totalLayers: layers.length,
    hasSubscription: !!activeProfile.url,
    subscriptionUrl: redactSubscriptionUrl(activeProfile.url ?? null),
    lastUpdated: activeProfile.updated ?? null,
    notes,
  }) as InspectChainResult;
}

function buildProfileLayer(
  detection: VergeDetectionResult,
  profile: VergeProfile,
): ChainLayer {
  const path = detection.activeProfilePath;
  const base: ChainLayer = {
    type: 'profile',
    uid: profile.uid,
    name: profile.name,
    path,
    exists: !!path && existsSync(path),
    fingerprint: null,
    fingerprintAlgorithm: null,
    configKeys: [],
    parseStatus: 'missing',
    sizeBytes: path ? fileSize(path) : undefined,
  };

  if (!path || !base.exists) return base;

  const parsed = readAndParseYaml(path);
  base.parseStatus = parsed.parseStatus;
  if (parsed.parseError) base.parseError = parsed.parseError;
  base.fingerprint = parsed.fingerprint;
  base.fingerprintAlgorithm = parsed.config ? 'yaml-config' : 'raw-content';
  base.configKeys = parsed.configKeys;

  if (parsed.config) {
    base.summary = {
      mode: parsed.config['mode'] ?? null,
      'mixed-port': parsed.config['mixed-port'] ?? null,
      proxyCount: Array.isArray(parsed.config['proxies']) ? parsed.config['proxies'].length : 0,
      groupCount: Array.isArray(parsed.config['proxy-groups']) ? parsed.config['proxy-groups'].length : 0,
      ruleCount: Array.isArray(parsed.config['rules']) ? parsed.config['rules'].length : 0,
      hasTun: !!parsed.config['tun'],
      hasDns: !!parsed.config['dns'],
    };
  }
  return base;
}

function buildReferencedLayer(
  configRoot: string,
  type: ProfileLayerType,
  uid: string,
  extension: string,
): ChainLayer {
  // 安全：UID 必须合法；非法 UID 仍返回一层，但 parseStatus 标记并 path 为 null
  if (!isValidUid(uid)) {
    return {
      type,
      uid,
      name: null,
      path: null,
      exists: false,
      fingerprint: null,
      fingerprintAlgorithm: null,
      configKeys: [],
      parseStatus: 'missing',
      parseError: { file: `<${type}:${uid}>`, message: 'Invalid UID format' },
    };
  }

  const filename = `${uid}.${extension}`;
  const path = safeResolveProfileFile(configRoot, uid, filename);
  if (!path) {
    return {
      type,
      uid,
      name: null,
      path: null,
      exists: false,
      fingerprint: null,
      fingerprintAlgorithm: null,
      configKeys: [],
      parseStatus: 'missing',
      parseError: { file: `<${type}:${uid}>`, message: 'Path escapes profiles directory' },
    };
  }

  const exists = existsSync(path);
  const base: ChainLayer = {
    type,
    uid,
    name: null,
    path,
    exists,
    fingerprint: null,
    fingerprintAlgorithm: null,
    configKeys: [],
    parseStatus: 'missing',
    sizeBytes: fileSize(path),
  };
  if (!exists) return base;

  // Script 文件按原始内容计算指纹，不解析 YAML
  if (type === 'script' || extension === 'js') {
    try {
      const content = readFileSync(path, 'utf-8');
      base.parseStatus = 'ok';
      base.fingerprint = rawContentFingerprint(content);
      base.fingerprintAlgorithm = 'raw-content';
      base.configKeys = [];
      // Script 不解析为 config，但提供行数/大小作为审计线索
      base.summary = {
        lineCount: content.split('\n').length,
        byteCount: Buffer.byteLength(content, 'utf-8'),
      };
    } catch (err) {
      base.parseStatus = 'parse_error';
      base.parseError = {
        file: path,
        message: err instanceof Error ? err.message : 'Failed to read script',
      };
    }
    return base;
  }

  const parsed = readAndParseYaml(path);
  base.parseStatus = parsed.parseStatus;
  if (parsed.parseError) base.parseError = parsed.parseError;
  base.fingerprint = parsed.fingerprint;
  base.fingerprintAlgorithm = parsed.config ? 'yaml-config' : 'raw-content';
  base.configKeys = parsed.configKeys;

  if (parsed.config && type === 'merge') {
    base.summary = {
      hasDns: !!parsed.config['dns'],
      hasTun: !!parsed.config['tun'],
      hasRules: !!parsed.config['rules'],
      ruleCount: Array.isArray(parsed.config['rules']) ? parsed.config['rules'].length : 0,
    };
  }
  return base;
}

// --- clash.merge.inspect ---

export function inspectMerge(
  detection: VergeDetectionResult,
  params: { uid?: string } & PaginationInput = {},
): MergeInspectResult {
  const empty: MergeInspectResult = {
    uid: null,
    path: null,
    exists: false,
    parseStatus: 'missing',
    configKeys: [],
    fingerprint: null,
    summary: { hasDns: false, hasTun: false, hasRules: false, hasProxyGroups: false, ruleCount: 0 },
    rules: { total: 0, returned: 0, nextCursor: undefined, items: [], limit: DEFAULT_RULES_LIMIT, cursor: 0 },
  };

  if (!detection.detected || !detection.configRoot) return empty;

  // UID 优先来自参数；否则来自活动 Profile 的 option.merge
  let uid = params.uid;
  if (!uid) {
    uid = detection.activeProfile?.option?.merge ?? undefined;
  }
  if (!uid) return empty;
  // 校验 UID 格式（不抛错，返回结构化结果以便 Agent 理解）
  if (!isValidUid(uid)) {
    return {
      ...empty,
      uid,
      parseStatus: 'parse_error',
      parseError: { file: `<merge:${uid}>`, message: 'Invalid UID format' },
    };
  }

  const path = safeResolveProfileFile(detection.configRoot, uid, `${uid}.yaml`);
  if (!path) {
    return {
      ...empty,
      uid,
      parseStatus: 'parse_error',
      parseError: { file: `<merge:${uid}>`, message: 'Path escapes profiles directory' },
    };
  }
  if (!existsSync(path)) {
    return { ...empty, uid, path, exists: false, parseStatus: 'missing' };
  }

  const parsed = readAndParseYaml(path);
  const config = parsed.config ?? {};
  const rawRules = Array.isArray(config['rules']) ? (config['rules'] as unknown[]).filter((r): r is string => typeof r === 'string') : [];
  const rules = paginateRules(rawRules, params);

  return redactValue({
    uid,
    path,
    exists: true,
    parseStatus: parsed.parseStatus,
    parseError: parsed.parseError,
    configKeys: parsed.configKeys,
    fingerprint: parsed.fingerprint,
    summary: {
      hasDns: !!config['dns'],
      hasTun: !!config['tun'],
      hasRules: !!config['rules'],
      hasProxyGroups: !!config['proxy-groups'],
      ruleCount: rawRules.length,
    },
    rules,
  }) as MergeInspectResult;
}

// --- clash.override.inspect ---

export function inspectOverride(
  detection: VergeDetectionResult,
  params: { uid?: string } = {},
): OverrideInspectResult {
  const empty: OverrideInspectResult = {
    uid: null,
    path: null,
    exists: false,
    parseStatus: 'missing',
    configKeys: [],
    fingerprint: null,
    fileType: null,
  };

  if (!detection.detected || !detection.configRoot) return empty;

  // Override/Script owner：优先显式 UID，否则使用活动 Profile 引用的 script UID。
  // 不使用活动 Profile 自身 UID；两者在真实 Verge 2.5.1 中通常不同。
  const uid = params.uid ?? detection.activeProfile?.option?.script ?? undefined;
  if (!uid) return empty;
  if (!isValidUid(uid)) {
    return {
      ...empty,
      uid,
      parseStatus: 'parse_error',
      parseError: { file: `<override:${uid}>`, message: 'Invalid UID format' },
    };
  }

  // 以 profiles.yaml 中 script 条目的 file 字段为准；只有旧配置缺少对应
  // 条目时才回退到 <uid>.js。不得依赖猜测覆盖真实 owner 映射。
  const scriptProfile = detection.profilesYaml?.items.find(
    (item) => item.uid === uid && item.type === 'script',
  );
  const candidates = [
    { filename: scriptProfile?.file ?? `${uid}.js`, fileType: 'script' as const },
  ];

  for (const cand of candidates) {
    const path = safeResolveProfileFile(detection.configRoot, uid, cand.filename);
    if (!path || !existsSync(path)) continue;

    if (cand.fileType === 'script') {
      // Script 文件按原始内容计算指纹
      try {
        const content = readFileSync(path, 'utf-8');
        return redactValue({
          uid,
          path,
          exists: true,
          parseStatus: 'ok',
          configKeys: [],
          fingerprint: rawContentFingerprint(content),
          fileType: 'script',
        }) as OverrideInspectResult;
      } catch (err) {
        return {
          uid,
          path,
          exists: true,
          parseStatus: 'parse_error',
          parseError: { file: path, message: err instanceof Error ? err.message : 'read failed' },
          configKeys: [],
          fingerprint: null,
          fileType: 'script',
        };
      }
    }

    const parsed = readAndParseYaml(path);
    return redactValue({
      uid,
      path,
      exists: true,
      parseStatus: parsed.parseStatus,
      parseError: parsed.parseError,
      configKeys: parsed.configKeys,
      fingerprint: parsed.fingerprint,
      fileType: 'yaml',
    }) as OverrideInspectResult;
  }

  return { ...empty, uid, exists: false, parseStatus: 'missing' };
}

// --- clash.rules.inspect ---

export function inspectRules(
  detection: VergeDetectionResult,
  params: { targetProfileUid?: string; source?: 'profile' | 'merge' | 'rules' | 'runtime'; section?: 'prepend' | 'append' | 'delete' } & PaginationInput = {},
): RulesInspectResult {
  const empty: RulesInspectResult = {
    source: 'profile',
    sourcePath: null,
    parseStatus: 'missing',
    ruleCount: 0,
    rulesetFingerprint: '',
    rules: { total: 0, returned: 0, nextCursor: undefined, items: [], limit: DEFAULT_RULES_LIMIT, cursor: 0 },
    hasMatch: false,
    matchIndex: null,
    summary: 'No rules',
  };

  if (!detection.detected || !detection.configRoot) {
    return { ...empty, summary: 'Verge not detected' };
  }

  const source = params.source ?? 'profile';
  const targetProfile = params.targetProfileUid
    ? detection.profilesYaml?.items.find((item) => item.uid === params.targetProfileUid)
    : detection.activeProfile;
  if (!targetProfile) {
    return { ...empty, source, summary: `Target profile not found: ${params.targetProfileUid ?? 'active'}` };
  }
  if (!isValidUid(targetProfile.uid)) {
    return { ...empty, source, summary: 'Target profile UID is invalid' };
  }

  // runtime 来源：v0.5-A 不直接调用 Mihomo API；引导用户使用 clash.config.get_effective
  if (source === 'runtime') {
    return {
      source: 'runtime',
      sourcePath: null,
      parseStatus: 'missing',
      ruleCount: 0,
      rulesetFingerprint: '',
      rules: { total: 0, returned: 0, nextCursor: undefined, items: [], limit: DEFAULT_RULES_LIMIT, cursor: 0 },
      hasMatch: false,
      matchIndex: null,
      summary: 'Use clash.config.get_effective with section="rules" for runtime rules',
    };
  }

  let rulesPath: string | null = null;
  if (source === 'profile') {
    if (!params.targetProfileUid) {
      rulesPath = detection.activeProfilePath;
    } else {
      const filename = targetProfile.file;
      rulesPath = filename
        ? safeResolveProfileFile(detection.configRoot, targetProfile.uid, filename)
        : null;
    }
  } else if (source === 'merge') {
    const mergeUid = targetProfile.option?.merge;
    if (!mergeUid || !isValidUid(mergeUid)) {
      return { ...empty, source, summary: 'Active profile has no valid merge reference' };
    }
    rulesPath = safeResolveProfileFile(detection.configRoot, mergeUid, `${mergeUid}.yaml`);
  } else if (source === 'rules') {
    // 独立 rules 层文件：Verge 规则增强模板，结构为 prepend/append/delete 三个数组
    const rulesUid = targetProfile.option?.rules;
    if (!rulesUid || !isValidUid(rulesUid)) {
      return { ...empty, source, summary: 'Active profile has no valid rules reference' };
    }
    const rulesItem = detection.profilesYaml?.items.find((item) => item.uid === rulesUid);
    // Read-only inspection keeps compatibility with older profiles.yaml files
    // that omit enhancement-owner entries. Write tools remain strict and never
    // use this convention fallback.
    const rulesFilename = rulesItem?.file ?? `${rulesUid}.yaml`;
    rulesPath = safeResolveProfileFile(detection.configRoot, rulesUid, rulesFilename);
  }

  if (!rulesPath || !existsSync(rulesPath)) {
    return { ...empty, source, sourcePath: rulesPath, summary: 'Source file not found' };
  }

  const parsed = readAndParseYaml(rulesPath);
  if (!parsed.config) {
    return {
      source,
      sourcePath: rulesPath,
      parseStatus: parsed.parseStatus,
      parseError: parsed.parseError,
      ruleCount: 0,
      rulesetFingerprint: '',
      rules: { total: 0, returned: 0, nextCursor: undefined, items: [], limit: DEFAULT_RULES_LIMIT, cursor: 0 },
      hasMatch: false,
      matchIndex: null,
      summary: 'Source file has no parseable config',
    };
  }

  // source='rules'：解析 Verge 规则增强模板（prepend/append/delete）
  // 真实 Verge 2.5.1 的 rules 层文件用此结构，不是 rules: 列表
  if (source === 'rules') {
    const config = parsed.config as Record<string, unknown>;
    const extractRules = (key: string): string[] =>
      Array.isArray(config[key])
        ? (config[key] as unknown[]).filter((r): r is string => typeof r === 'string')
        : [];
    const prependRules = extractRules('prepend');
    const appendRules = extractRules('append');
    const deleteRules = extractRules('delete');

    // 按 section 选择展示的规则（默认 prepend，因为这是最常审计的分区）
    const section = params.section ?? 'prepend';
    const sectionRules = section === 'prepend' ? prependRules : section === 'append' ? appendRules : deleteRules;
    const rules = paginateRules(sectionRules, params);
    const fp = rulesetFingerprint([...prependRules, ...appendRules, ...deleteRules]);
    const matchIndex = sectionRules.findIndex((r) => normalizeRule(r).startsWith('MATCH'));

    return redactValue({
      source,
      sourcePath: rulesPath,
      parseStatus: 'ok',
      ruleCount: sectionRules.length,
      rulesetFingerprint: fp,
      rules,
      hasMatch: matchIndex >= 0,
      matchIndex: matchIndex >= 0 ? matchIndex : null,
      summary: `rules layer: prepend=${prependRules.length} append=${appendRules.length} delete=${deleteRules.length}, showing ${section} (${sectionRules.length} rules), fingerprint ${fp}`,
      rulesEnhancement: {
        prependCount: prependRules.length,
        appendCount: appendRules.length,
        deleteCount: deleteRules.length,
        section,
      },
    }) as RulesInspectResult;
  }

  // source='profile' 或 'merge'：标准 rules: 列表（parsed 已在上方读取）

  const rawRules = Array.isArray(parsed.config['rules'])
    ? (parsed.config['rules'] as unknown[]).filter((r): r is string => typeof r === 'string')
    : [];
  const rules = paginateRules(rawRules, params);
  const fp = rulesetFingerprint(rawRules);
  const matchIndex = rawRules.findIndex((r) => normalizeRule(r).startsWith('MATCH'));

  return redactValue({
    source,
    sourcePath: rulesPath,
    parseStatus: 'ok',
    ruleCount: rawRules.length,
    rulesetFingerprint: fp,
    rules,
    hasMatch: matchIndex >= 0,
    matchIndex: matchIndex >= 0 ? matchIndex : null,
    summary: `${rawRules.length} rules, fingerprint ${fp}, MATCH at index ${matchIndex >= 0 ? matchIndex : 'n/a'}`,
  }) as RulesInspectResult;
}

// 导出校验函数供 server.ts 复用
export { assertValidUid };
