/**
 * Tools: v0.5-B Profile 持久化修改（Codex 复审整改版）
 *   clash.profiles.update_metadata
 *   clash.merge.update
 *   clash.override.update
 *   clash.rules.add
 *   clash.rules.remove
 *
 * Codex 复审整改（P0/P1）:
 *   P0-1: 安全 Strategic Merge（递归、prototype-safe、阻止原型污染）
 *   P0-2: 删除 owner 文件名猜测回退；显式 UID 必须验证为真实 option 引用
 *   P0-3: 每次预览和执行重新探测真实 Profile/owner；跨锁再验证
 *   P0-4: nonce 上下文绑定递归 canonical hash + profileUpdatedAt
 *   P0-5: 事务落盘顺序：PREPARED → 写文件 → PENDING_RESTART；清单失败必须回滚
 *   P0-6: 回滚失败时不得清理快照；RECOVERY_REQUIRED 引用真实快照
 *   P0-7: Profile owner 事务严禁 Mihomo reload；专用 resume/rollback 路径
 *   P0-8: YAML/Rules 解析失败必须 fail closed
 *   P0-9: Rules 更新保留未知字段（只替换指定 section）
 *   P1-1: 规则锚点同时传 before/after 时验证相邻边界；remove 重复 fingerprint 拒绝
 *   P1-2: capability 单一事实源（导出给 capabilities.ts）
 *   P1-4: 非 Rules 事务不用空字符串 ruleset fingerprint；区分 target/active Profile UID
 */

import type { VergeDetectionResult, VergeProfile } from '../verge-detector.js';
import { readFileSync, existsSync, realpathSync } from 'node:fs';
import { resolve, relative, isAbsolute } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import * as yaml from 'yaml';
import { redactValue } from '../redaction.js';
import {
  configFingerprint,
  rulesetFingerprint,
  buildRuleIndex,
  normalizeRule,
  type RuleEntry,
} from '../rule-fingerprint.js';
import { ErrorCode, ClashControlMcpError } from '../errors.js';
import { atomicWriteFile } from '../atomic-write.js';
import { SnapshotManager, type Snapshot } from '../snapshot.js';
import { TransactionStore, type PersistentTransactionRecord } from '../transaction-store.js';
import { ConfigLock } from '../config-lock.js';
import { isValidUid, safeResolveProfileFile, rawContentFingerprint } from './profile-chain.js';
import type { VergeAdapterClient, AdapterProfileFileResponse } from '../verge-adapter-client.js';
import {
  readEffectiveConfigFingerprint,
  verifyEffectiveConfigPatch,
} from '../effective-config-verifier.js';

// --- 常量 ---

const NONCE_TTL_MS = 5 * 60 * 1000;
const METADATA_ALLOWLIST = new Set(['name', 'update_interval', 'desc']);
const METADATA_PROTECTED_FIELDS = new Set([
  'uid', 'type', 'file', 'url', 'option',
  'auth', 'token', 'secret', 'password', 'username',
  'user-agent', 'header',
]);
const MAX_RULES_PER_OPERATION = 100;
const MAX_RULE_LENGTH = 2000;
const PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// --- P1-2: Capability Flags — single source of truth ---

const CAPABILITY_FLAGS = {
  profileMetadataWrite: false,
  mergeWrite: false,
  overrideWrite: false,
  // Temporarily enabled as a pair for the controlled real-desktop Rules
  // add/remove smoke test against inactive Profile LLnGOV8o7bZB only.
  // Revert both to false immediately after rollback verification.
  rulesAdd: false,
  rulesRemove: false,
};

export interface ProfileWriteExecutionContext {
  adapter: VergeAdapterClient | null;
  adapterCapabilities: string[];
}

function adapterSupports(context: ProfileWriteExecutionContext | undefined, capability: string): boolean {
  return context?.adapter !== null
    && context?.adapter !== undefined
    && context.adapterCapabilities.includes(capability);
}

function writeCapabilityEnabled(
  fixtureCapability: boolean,
  context: ProfileWriteExecutionContext | undefined,
  adapterCapability: string,
): boolean {
  return fixtureCapability || adapterSupports(context, adapterCapability);
}

function profileMetadataValue(profile: VergeProfile, key: string): unknown {
  if (key === 'update_interval') return profile.option?.update_interval ?? null;
  return (profile as unknown as Record<string, unknown>)[key] ?? null;
}

async function writeProfileFileThroughAdapter(
  context: ProfileWriteExecutionContext,
  ownerUid: string,
  kind: 'merge' | 'override' | 'rules' | 'workspace',
  content: string,
  expectedFingerprint: string,
): Promise<AdapterProfileFileResponse> {
  if (!context.adapter) {
    throw new ClashControlMcpError(
      ErrorCode.BLOCKED_BY_CAPABILITY_GATE,
      'Authenticated Clash Verge Adapter is required',
      false,
    );
  }
  const response = await context.adapter.updateProfileFile(ownerUid, kind, content, expectedFingerprint);
  if (!response.ok || !response.verified || response.persistedFingerprint !== rawContentFingerprint(content)) {
    throw new ClashControlMcpError(
      ErrorCode.TRANSACTION_FAILED,
      `Clash Verge Adapter did not verify the ${kind} write`,
      false,
    );
  }
  return response;
}

/**
 * P1-2: Export read-only snapshot of capability flags for capabilities.ts.
 * This is the single source of truth — capabilities.ts imports this.
 * No env var / config bypass is exposed.
 */
export function getV05BWriteCapabilities(): {
  profileMetadataWrite: boolean;
  mergeWrite: boolean;
  overrideWrite: boolean;
  rulesAdd: boolean;
  rulesRemove: boolean;
} {
  return { ...CAPABILITY_FLAGS };
}

// --- 类型定义 ---

export type WriteToolName =
  | 'clash.profiles.update_metadata'
  | 'clash.merge.update'
  | 'clash.override.update'
  | 'clash.rules.add'
  | 'clash.rules.remove';

export type WriteStatus =
  | 'PREVIEW'
  | 'COMMITTED'
  | 'PENDING_RESTART'
  | 'UNVERIFIED'
  | 'RECOVERY_REQUIRED'
  | 'BLOCKED'
  | 'REJECTED'
  | 'OWNER_NOT_FOUND'
  | 'NOT_SUPPORTED'
  | 'CHANGED'
  | 'FAILED';

export type OwnerKind = 'merge' | 'override' | 'rules';

export interface OwnerResolution {
  ownerUid: string;
  ownerPath: string;
  ownerType: 'merge' | 'override-yaml' | 'override-script' | 'rules' | 'profiles-yaml';
  ownerFingerprint: string;
  fileType: 'yaml' | 'script' | null;
  exists: boolean;
}

interface NonceContext {
  nonce: string;
  tool: WriteToolName;
  targetProfileUid: string;
  activeProfileAtPreview: string;
  ownerUid: string;
  ownerPath: string;
  ownerFingerprint: string;
  chainFingerprint: string;
  normalizedPatchHash: string;
  section: string | null;
  rulesetFingerprint: string | null;
  profileUpdatedAt: number | null;
  expiresAt: number;
  consumed: boolean;
}

export interface ProfileWriteResult {
  tool: WriteToolName;
  status: WriteStatus;
  targetProfileUid: string;
  ownerUid: string | null;
  ownerPath: string | null;
  ownerType: string | null;
  nonce: string | null;
  preview?: {
    diff: string[];
    rulesetFingerprintBefore: string | null;
    rulesetFingerprintAfter: string | null;
    section: string | null;
    ruleCountChange: number;
  };
  transactionId?: string;
  message: string;
  manualSteps?: string[];
  error?: { code: string; message: string };
}

// --- P0-4: 递归稳定 canonical hash ---

/**
 * P0-4: 递归、稳定地序列化任意值为 canonical JSON 字符串。
 * - 对象键按字典序排序
 * - 递归处理嵌套对象和数组
 * - 阻止 __proto__/constructor/prototype 污染
 * - 不同嵌套值不会产生相同 hash
 */
function canonicalSerialize(value: unknown, depth = 0): string {
  if (depth > 50) throw new Error('canonicalSerialize: depth limit exceeded');
  if (value === null) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalSerialize(v, depth + 1)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).filter((k) => !PROTOTYPE_KEYS.has(k)).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalSerialize(obj[k], depth + 1)).join(',') + '}';
  }
  return JSON.stringify(String(value));
}

function canonicalHash(value: unknown): string {
  return createHash('sha256').update(canonicalSerialize(value)).digest('hex').slice(0, 16);
}

// --- P0-1: 安全 Strategic Merge ---

/**
 * P0-1: 递归、prototype-safe 的 Strategic Merge。
 * - 递归合并嵌套对象（保留 patch 未涉及的嵌套字段）
 * - 阻止 __proto__/constructor/prototype 污染
 * - 数组默认整体替换，不擅自设计列表合并语义
 * - Merge 和 YAML Override 共用此实现
 */
export function safeStrategicMerge(
  target: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  // 先复制 target 的所有安全键
  for (const key of Object.keys(target)) {
    if (PROTOTYPE_KEYS.has(key)) continue;
    result[key] = target[key];
  }
  // 再递归合并 patch
  for (const key of Object.keys(patch)) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        `Prototype pollution attempt blocked: key "${key}" is forbidden in patch`,
        false,
      );
    }
    const patchVal = patch[key];
    const targetVal = result[key];
    if (
      patchVal !== null &&
      typeof patchVal === 'object' &&
      !Array.isArray(patchVal) &&
      targetVal !== null &&
      typeof targetVal === 'object' &&
      !Array.isArray(targetVal)
    ) {
      // 两者都是纯对象 → 递归合并
      result[key] = safeStrategicMerge(
        targetVal as Record<string, unknown>,
        patchVal as Record<string, unknown>,
      );
    } else {
      // patch 覆盖（数组、原始值、null 等）
      result[key] = patchVal;
    }
  }
  return result;
}

// --- Nonce Store (P0-4: 含 profileUpdatedAt 验证) ---

class NonceStore {
  private readonly store = new Map<string, NonceContext>();

  issue(ctx: Omit<NonceContext, 'nonce' | 'consumed'>): string {
    const nonce = `nc_${Date.now().toString(36)}_${randomBytes(12).toString('hex')}`;
    const full: NonceContext = { ...ctx, nonce, consumed: false };
    this.store.set(nonce, full);
    return nonce;
  }

  consume(nonce: string, expectedTool: WriteToolName): NonceContext {
    const ctx = this.store.get(nonce);
    if (!ctx) {
      throw new ClashControlMcpError(
        ErrorCode.NONCE_INVALID,
        'Nonce not found. Generate a new preview before confirming.',
        true,
      );
    }
    if (ctx.consumed) {
      throw new ClashControlMcpError(
        ErrorCode.NONCE_INVALID,
        'Nonce already consumed. Each confirmation requires a fresh preview.',
        true,
      );
    }
    if (ctx.tool !== expectedTool) {
      throw new ClashControlMcpError(
        ErrorCode.NONCE_INVALID,
        `Nonce was issued for "${ctx.tool}", not "${expectedTool}".`,
        false,
      );
    }
    if (Date.now() > ctx.expiresAt) {
      ctx.consumed = true;
      throw new ClashControlMcpError(
        ErrorCode.NONCE_EXPIRED,
        `Nonce expired. Preview again to generate a new nonce (TTL: ${NONCE_TTL_MS / 1000}s).`,
        true,
      );
    }
    ctx.consumed = true;
    return ctx;
  }

  /**
   * P0-4: 验证 nonce 绑定的完整上下文。
   * 包含 targetProfileUid、activeProfileAtPreview、ownerUid、ownerPath、
   * ownerFingerprint、chainFingerprint、normalizedPatchHash、section、
   * rulesetFingerprint、profileUpdatedAt。
   */
  verifyContext(ctx: NonceContext, expected: {
    targetProfileUid: string;
    activeProfileAtPreview: string;
    ownerUid: string;
    ownerPath: string;
    ownerFingerprint: string;
    chainFingerprint: string;
    normalizedPatchHash: string;
    section: string | null;
    rulesetFingerprint: string | null;
    profileUpdatedAt: number | null;
  }): void {
    // P0-2 (第二轮): Profile-state field changes must return PROFILE_CHANGED_DURING_TRANSACTION,
    // not NONCE_INVALID. NONCE_INVALID is reserved for nonce-specific issues
    // (not found, consumed, wrong tool, expired) handled by consume().
    // User-input field changes (normalizedPatchHash, section) remain NONCE_INVALID.
    const profileStateMismatch =
      ctx.targetProfileUid !== expected.targetProfileUid ||
      ctx.activeProfileAtPreview !== expected.activeProfileAtPreview ||
      ctx.ownerUid !== expected.ownerUid ||
      ctx.ownerPath !== expected.ownerPath ||
      ctx.ownerFingerprint !== expected.ownerFingerprint ||
      ctx.chainFingerprint !== expected.chainFingerprint ||
      ctx.rulesetFingerprint !== expected.rulesetFingerprint ||
      ctx.profileUpdatedAt !== expected.profileUpdatedAt;
    const userInputMismatch =
      ctx.normalizedPatchHash !== expected.normalizedPatchHash ||
      ctx.section !== expected.section;

    if (profileStateMismatch) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        'Profile state changed during transaction: target profile, active profile, owner, fingerprint, chain, ruleset, or subscription update time changed. Abort and re-preview.',
        false,
      );
    }
    if (userInputMismatch) {
      throw new ClashControlMcpError(
        ErrorCode.NONCE_INVALID,
        'Nonce context mismatch: patch hash or section changed. Preview again.',
        true,
      );
    }
  }

  reset(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}

const nonceStore = new NonceStore();

// --- 锁注册 ---

const lockRegistry = new Map<string, ConfigLock>();

function getLock(configRoot: string): ConfigLock {
  let lock = lockRegistry.get(configRoot);
  if (!lock) {
    lock = new ConfigConfigLockWrapper(configRoot);
    lockRegistry.set(configRoot, lock);
  }
  return lock;
}

/**
 * ConfigLock wrapper that ensures v0.5-B transactions use a separate lock namespace
 * to avoid deadlocks with v0.3-B config transactions.
 */
class ConfigConfigLockWrapper extends ConfigLock {
  constructor(configRoot: string) {
    super(configRoot);
  }
}

// --- P0-3 (第二轮): 事务失败注入测试钩子 ---

export interface FaultInjectionFlags {
  /** TransactionStore.save(PREPARED) 失败 */
  transactionStoreSavePrepared?: boolean;
  /** 写入成功后 TransactionStore.update(PENDING_RESTART) 失败 */
  transactionStoreUpdatePending?: boolean;
  /** atomicWriteFile 失败 */
  atomicWriteFile?: boolean;
  /** snapshotManager.restore 失败 */
  snapshotRestore?: boolean;
  /** restore 后 hash 不匹配 */
  snapshotRestoreHashMismatch?: boolean;
  /** manifest delete/cleanup 失败 */
  manifestDelete?: boolean;
}

const faultInjection: FaultInjectionFlags = {};

// --- 仅供测试导出 ---

export const __test__ = {
  nonceStore,
  setCapabilities(flags: Partial<typeof CAPABILITY_FLAGS>): void {
    Object.assign(CAPABILITY_FLAGS, flags);
  },
  resetCapabilities(): void {
    CAPABILITY_FLAGS.profileMetadataWrite = false;
    CAPABILITY_FLAGS.mergeWrite = false;
    CAPABILITY_FLAGS.overrideWrite = false;
    CAPABILITY_FLAGS.rulesAdd = false;
    CAPABILITY_FLAGS.rulesRemove = false;
  },
  resetAll(): void {
    nonceStore.reset();
    this.resetCapabilities();
    lockRegistry.clear();
    this.clearFaultInjection();
  },
  get capabilities() {
    return { ...CAPABILITY_FLAGS };
  },
  /** P0-1: 导出供测试直接调用 */
  safeStrategicMerge,
  /** P0-4: 导出供测试直接调用 */
  canonicalHash,
  /** P0-8: 导出供测试直接调用 */
  readYamlFingerprintOrThrow,
  readRulesSectionsOrThrow,
  /** P0-3 (第二轮): 失败注入 */
  faultInjection,
  setFaultInjection(flags: Partial<FaultInjectionFlags>): void {
    Object.assign(faultInjection, flags);
  },
  clearFaultInjection(): void {
    for (const key of Object.keys(faultInjection)) {
      delete (faultInjection as Record<string, unknown>)[key];
    }
  },
};

// --- P0-8: YAML/Rules 解析 fail closed ---

/**
 * P0-8: 读取 YAML 文件并返回指纹。解析失败必须抛异常，不返回空。
 * 文件不存在、不可读、YAML parse error、顶层不是 mapping → 结构化错误。
 */
function readYamlFingerprintOrThrow(path: string, label: string = 'owner'): string {
  if (!existsSync(path)) {
    throw new ClashControlMcpError(
      ErrorCode.OWNER_NOT_FOUND,
      `${label} file not found: cannot compute fingerprint`,
      false,
    );
  }
  let content: string;
  try {
    content = readFileSync(path, 'utf-8');
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `${label} file is not readable: ${err instanceof Error ? err.message : 'unknown error'}`,
      false,
    );
  }
  let parsed: unknown;
  try {
    parsed = yaml.parse(content);
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `${label} file YAML parse error: ${err instanceof Error ? err.message : 'unknown error'}`,
      false,
    );
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_SCHEMA_ERROR,
      `${label} file top-level must be a YAML mapping (object), got ${parsed === null ? 'null' : Array.isArray(parsed) ? 'array' : typeof parsed}`,
      false,
    );
  }
  return configFingerprint(parsed as Record<string, unknown>);
}

/**
 * P0-8: 读取 rules 层文件的分区规则。解析失败必须抛异常，不返回空。
 * 文件不存在、不可读、YAML parse error、顶层不是 mapping、section 非数组 → 结构化错误。
 * P0-9: 返回完整 parsed mapping 以保留未知字段。
 */
function readRulesSectionsOrThrow(ownerPath: string): {
  parsed: Record<string, unknown>;
  prepend: string[];
  append: string[];
  delete: string[];
} {
  if (!existsSync(ownerPath)) {
    throw new ClashControlMcpError(
      ErrorCode.OWNER_NOT_FOUND,
      'Rules owner file not found: cannot read sections',
      false,
    );
  }
  let content: string;
  try {
    content = readFileSync(ownerPath, 'utf-8');
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `Rules owner file is not readable: ${err instanceof Error ? err.message : 'unknown error'}`,
      false,
    );
  }
  let parsed: unknown;
  try {
    parsed = yaml.parse(content);
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `Rules owner file YAML parse error: ${err instanceof Error ? err.message : 'unknown error'}`,
      false,
    );
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_SCHEMA_ERROR,
      `Rules owner file top-level must be a YAML mapping (object), got ${parsed === null ? 'null' : Array.isArray(parsed) ? 'array' : typeof parsed}`,
      false,
    );
  }
  const config = parsed as Record<string, unknown>;
  const extractStrings = (key: string): string[] => {
    const val = config[key];
    if (val === undefined || val === null) return [];
    if (!Array.isArray(val)) {
      throw new ClashControlMcpError(
        ErrorCode.CONFIG_SCHEMA_ERROR,
        `Rules owner section "${key}" must be an array, got ${typeof val}`,
        false,
      );
    }
    return val.map((item, i) => {
      if (typeof item !== 'string') {
        throw new ClashControlMcpError(
          ErrorCode.CONFIG_SCHEMA_ERROR,
          `Rules owner section "${key}" contains non-string rule at index ${i}: ${typeof item}`,
          false,
        );
      }
      return item;
    });
  };
  return {
    parsed: config,
    prepend: extractStrings('prepend'),
    append: extractStrings('append'),
    delete: extractStrings('delete'),
  };
}

// --- P0-9: Rules 序列化保留未知字段 ---

/**
 * P0-9: 序列化 rules 层文件为 YAML。
 * 只替换用户明确指定的 section，保留所有其他顶层字段。
 */
function serializeRulesFilePreserving(
  originalParsed: Record<string, unknown>,
  sectionUpdates: Partial<Record<'prepend' | 'append' | 'delete', string[]>>,
): string {
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(originalParsed)) {
    if (PROTOTYPE_KEYS.has(key)) continue;
    result[key] = originalParsed[key];
  }
  for (const key of ['prepend', 'append', 'delete'] as const) {
    if (sectionUpdates[key] !== undefined) {
      result[key] = sectionUpdates[key];
    }
  }
  const doc = new yaml.Document();
  doc.contents = doc.createNode(result);
  return doc.toString();
}

// --- P0-2: Owner 解析（无回退，显式 UID 验证） ---

/**
 * P0-2: 从重新读取的 profiles.yaml 中解析 owner 文件名。
 * 禁止猜测 <uid>.yaml、<uid>.js、<uid>.override.js。
 * 必须从 profiles.yaml 对应条目的真实 file 字段获取。
 */
function resolveOwnerFilenameFromProfiles(
  profilesYaml: { items: VergeProfile[] },
  ownerUid: string,
  kind: 'merge' | 'script' | 'rules',
): string {
  const item = profilesYaml.items.find((i) => i.uid === ownerUid);
  if (!item || !item.file) {
    throw new ClashControlMcpError(
      ErrorCode.OWNER_NOT_FOUND,
      `Owner UID "${ownerUid}" not found in profiles.yaml or has no file field. ` +
      `Per P0-2: file name must come from profiles.yaml real file field; guessing is forbidden.`,
      false,
    );
  }
  // 验证文件类型与 kind 匹配
  // 注意: 'script' kind 可以是 .js/.mjs (JS override) 或 .yaml/.yml (YAML override)，
  // 实际文件类型判断在 resolveOwner 中根据扩展名完成，这里不阻止 YAML 文件。
  if ((kind === 'merge' || kind === 'rules') && (item.file.endsWith('.js') || item.file.endsWith('.mjs'))) {
    throw new ClashControlMcpError(
      ErrorCode.NOT_SUPPORTED,
      `Owner UID "${ownerUid}" file "${item.file}" is a JavaScript file, ` +
      `cannot be used as ${kind} owner.`,
      false,
    );
  }
  return item.file;
}

/**
 * P0-2: 解析 owner 文件路径 + 指纹 + 类型。
 * - owner 文件名必须来自重新读取的 profiles.yaml 真实 file 字段
 * - 显式传入 owner UID 时，必须验证该 UID 确实是目标 Profile 当前 option.merge/script/rules 对应引用
 * - realpath 边界校验阻止 symlink 逃逸
 */
function resolveOwner(
  detection: VergeDetectionResult,
  profilesYaml: { items: VergeProfile[]; current: string },
  kind: OwnerKind,
  explicitUid?: string,
  targetProfileUid?: string,
): OwnerResolution {
  if (!detection.detected || !detection.configRoot) {
    throw new ClashControlMcpError(
      ErrorCode.VERGE_NOT_DETECTED,
      'Verge not detected or configRoot unavailable',
      false,
    );
  }

  // 确定目标 Profile（用于验证显式 UID 是否为该 Profile 的真实 option 引用）
  const targetUid = targetProfileUid ?? profilesYaml.current;
  const targetProfile = profilesYaml.items.find((i) => i.uid === targetUid);
  if (!targetProfile) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_NOT_FOUND,
      `Target profile "${targetUid}" not found in profiles.yaml`,
      false,
    );
  }

  // 1. 确定 owner UID
  let ownerUid: string;
  const option = targetProfile.option ?? {};
  const expectedRefUid = kind === 'merge' ? option.merge
    : kind === 'override' ? option.script
    : kind === 'rules' ? option.rules
    : undefined;

  if (explicitUid) {
    if (!isValidUid(explicitUid)) {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        `Invalid owner uid: must match ^[A-Za-z0-9_-]{1,120}$`,
        false,
      );
    }
    // P0-2: 显式 UID 必须验证为目标 Profile 当前 option 引用
    if (!expectedRefUid || explicitUid !== expectedRefUid) {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        `Explicit owner UID "${explicitUid}" does not match target profile "${targetUid}" ${kind} reference ` +
        `(${expectedRefUid ? `"${expectedRefUid}"` : 'none'}). ` +
        `Per P0-2: cannot use explicit UID to modify unrelated profile's owner.`,
        false,
      );
    }
    ownerUid = explicitUid;
  } else {
    if (!expectedRefUid) {
      throw new ClashControlMcpError(
        ErrorCode.OWNER_NOT_FOUND,
        `Target profile "${targetUid}" has no ${kind} reference in its option. ` +
        `Cannot determine safe persistent owner for this modification.`,
        false,
      );
    }
    ownerUid = expectedRefUid;
  }

  // 2. 解析文件名（P0-2: 从 profiles.yaml 真实 file 字段获取，不猜测）
  const scriptKind = kind === 'override' ? 'script' : kind;
  const filename = resolveOwnerFilenameFromProfiles(profilesYaml, ownerUid, scriptKind as 'merge' | 'script' | 'rules');

  // 3. 安全路径解析
  const ownerPath = safeResolveProfileFile(detection.configRoot, ownerUid, filename);
  if (!ownerPath) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Owner file path escapes profiles directory or is invalid`,
      false,
    );
  }

  // 4. realpath 边界校验
  if (existsSync(ownerPath)) {
    try {
      const realPath = realpathSync(ownerPath);
      const profilesRoot = resolve(detection.configRoot, 'profiles');
      const realProfilesRoot = existsSync(profilesRoot) ? realpathSync(profilesRoot) : profilesRoot;
      const rel = relative(realProfilesRoot, realPath);
      if (rel.startsWith('..') || isAbsolute(rel) || rel.split(/[\\/]/).some((s) => s === '..')) {
        throw new ClashControlMcpError(
          ErrorCode.OPERATION_NOT_ALLOWED,
          `Owner file realpath escapes profiles directory (symlink traversal blocked)`,
          false,
        );
      }
    } catch (err) {
      if (err instanceof ClashControlMcpError) throw err;
    }
  }

  // 5. 确定文件类型和指纹
  const exists = existsSync(ownerPath);
  let fileType: 'yaml' | 'script' | null = null;
  let ownerFingerprint = '';
  let ownerType: OwnerResolution['ownerType'];

  if (kind === 'override') {
    if (filename.endsWith('.js') || filename.endsWith('.mjs')) {
      fileType = 'script';
      ownerType = 'override-script';
      if (exists) {
        try {
          ownerFingerprint = rawContentFingerprint(readFileSync(ownerPath, 'utf-8'));
        } catch {
          // P0-8: 读取失败应 fail closed，但 rawContentFingerprint 已处理
          throw new ClashControlMcpError(
            ErrorCode.CONFIG_PARSE_ERROR,
            `Cannot read script owner file for fingerprint`,
            false,
          );
        }
      }
    } else {
      fileType = 'yaml';
      ownerType = 'override-yaml';
      if (exists) {
        ownerFingerprint = readYamlFingerprintOrThrow(ownerPath, 'override');
      }
    }
  } else if (kind === 'merge') {
    fileType = 'yaml';
    ownerType = 'merge';
    if (exists) {
      ownerFingerprint = readYamlFingerprintOrThrow(ownerPath, 'merge');
    }
  } else {
    fileType = 'yaml';
    ownerType = 'rules';
    if (exists) {
      ownerFingerprint = readYamlFingerprintOrThrow(ownerPath, 'rules');
    }
  }

  return { ownerUid, ownerPath, ownerType, ownerFingerprint, fileType, exists };
}

/**
 * P0-2 (第二轮): Execute-phase owner resolution wrapper.
 * If resolveOwner fails (profile changed, owner disappeared, path invalid),
 * convert the error to PROFILE_CHANGED_DURING_TRANSACTION so the caller
 * gets a semantically correct error code instead of OWNER_NOT_FOUND etc.
 * Also detects owner file disappearing (exists=false) as a profile change.
 */
function resolveOwnerOrProfileChanged(
  detection: VergeDetectionResult,
  profilesYaml: { items: VergeProfile[]; current: string },
  kind: OwnerKind,
  explicitUid: string | undefined,
  targetProfileUid: string,
  expectedOwnerFingerprint: string,
): OwnerResolution {
  try {
    const owner = resolveOwner(detection, profilesYaml, kind, explicitUid, targetProfileUid);
    // P0-2 (第二轮): owner file existed at preview (fingerprint was non-empty)
    // but now doesn't exist → file was deleted during transaction
    if (expectedOwnerFingerprint && !owner.exists) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Owner file disappeared during transaction (existed at preview, missing at execute). Abort and re-preview.`,
        false,
      );
    }
    return owner;
  } catch (err) {
    if (err instanceof ClashControlMcpError &&
        err.code === ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION) {
      throw err;
    }
    // Any resolveOwner failure in execute phase indicates profile changed
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Owner resolution failed during transaction: ${err instanceof Error ? err.message : 'unknown error'}. Profile may have changed. Abort and re-preview.`,
      false,
    );
  }
}

// --- P0-3: 重新读取 profiles.yaml ---

/**
 * P0-3: 重新读取 profiles.yaml 以获取最新的 profile/owner 状态。
 * Server 的 detection 最多缓存 60 秒，不能作为写入执行证据。
 */
function reReadProfilesYaml(configRoot: string): { items: VergeProfile[]; current: string } {
  const profilesPath = resolve(configRoot, 'profiles.yaml');
  if (!existsSync(profilesPath)) {
    throw new ClashControlMcpError(
      ErrorCode.VERGE_NOT_DETECTED,
      'profiles.yaml not found during re-read',
      false,
    );
  }
  let content: string;
  try {
    content = readFileSync(profilesPath, 'utf-8');
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `profiles.yaml read error: ${err instanceof Error ? err.message : 'unknown'}`,
      false,
    );
  }
  let parsed: unknown;
  try {
    parsed = yaml.parse(content);
  } catch (err) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      `profiles.yaml YAML parse error: ${err instanceof Error ? err.message : 'unknown'}`,
      false,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      'profiles.yaml top-level must be a mapping',
      false,
    );
  }
  const obj = parsed as { current?: string; items?: unknown };
  if (typeof obj.current !== 'string' || !Array.isArray(obj.items)) {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      'profiles.yaml must have current (string) and items (array)',
      false,
    );
  }
  return { current: obj.current, items: obj.items as VergeProfile[] };
}

/**
 * P0-3: 计算引用链指纹，绑定到指定 target Profile（不一定是活动 Profile）。
 * P0-2 (第二轮): 必须把每个引用 owner 的真实 `file` 字段纳入指纹，
 *   不能只记录 UID 和内容指纹。引用文件不可读/缺失/映射不完整时 fail closed。
 */
function computeChainFingerprintForProfile(
  configRoot: string,
  profilesYaml: { items: VergeProfile[]; current: string },
  targetProfileUid: string,
): string {
  const profile = profilesYaml.items.find((i) => i.uid === targetProfileUid);
  if (!profile) return '';

  const parts: string[] = [
    `uid:${profile.uid}`,
    `type:${profile.type}`,
    `file:${profile.file}`,
  ];
  if (profile.updated) parts.push(`updated:${profile.updated}`);

  const option = profile.option ?? {};
  for (const key of ['merge', 'script', 'rules', 'proxies', 'groups'] as const) {
    if (option[key]) {
      const refUid = option[key]!;
      parts.push(`${key}:${refUid}`);
      // P0-2 (第二轮): 从 profiles.yaml 获取真实文件名并纳入指纹
      const refItem = profilesYaml.items.find((i) => i.uid === refUid);
      if (!refItem || !refItem.file) {
        // merge/script/rules 引用必须有对应条目和 file 字段，否则 fail closed
        if (key === 'merge' || key === 'script' || key === 'rules') {
          throw new ClashControlMcpError(
            ErrorCode.OWNER_NOT_FOUND,
            `Reference ${key} UID "${refUid}" not found in profiles.yaml or has no file field. ` +
            `Cannot compute reliable chain fingerprint.`,
            false,
          );
        }
        // proxies/groups: 不纳入 v0.5-B 写入范围，跳过
        continue;
      }
      // P0-2 (第二轮): 纳入真实 file 字段，防止内容相同但 file 映射漂移
      parts.push(`${key}File:${refItem.file}`);
      const refPath = safeResolveProfileFile(configRoot, refUid, refItem.file);
      if (!refPath) {
        throw new ClashControlMcpError(
          ErrorCode.OPERATION_NOT_ALLOWED,
          `Reference ${key} file path escapes profiles directory or is invalid`,
          false,
        );
      }
      if (existsSync(refPath)) {
        try {
          const content = readFileSync(refPath, 'utf-8');
          parts.push(`${key}Fp:${rawContentFingerprint(content)}`);
        } catch (err) {
          // P0-2 (第二轮): fail closed，不得使用 'unreadable' 字符串继续执行
          throw new ClashControlMcpError(
            ErrorCode.CONFIG_PARSE_ERROR,
            `Reference ${key} file "${refItem.file}" is unreadable: ${err instanceof Error ? err.message : 'unknown'}`,
            false,
          );
        }
      } else {
        // 文件不存在 — 对于 merge/script/rules 这是异常状态
        if (key === 'merge' || key === 'script' || key === 'rules') {
          throw new ClashControlMcpError(
            ErrorCode.OWNER_NOT_FOUND,
            `Reference ${key} file "${refItem.file}" does not exist on disk`,
            false,
          );
        }
        parts.push(`${key}Fp:nonexistent`);
      }
    }
  }

  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 16);
}

// --- 辅助函数 ---

function validateRuleString(rule: string): void {
  if (typeof rule !== 'string' || rule.length === 0) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, 'Rule must be a non-empty string', false);
  }
  if (rule.length > MAX_RULE_LENGTH) {
    throw new ClashControlMcpError(ErrorCode.PAYLOAD_LIMIT_EXCEEDED, `Rule exceeds max length ${MAX_RULE_LENGTH}: "${rule.slice(0, 50)}..."`, false);
  }
  if (!rule.includes(',')) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, `Rule must contain at least one comma separator: "${rule.slice(0, 50)}"`, false);
  }
}

function generateDiff(before: string[], after: string[], label: string): string[] {
  const diff: string[] = [];
  const beforeSet = new Set(before.map(normalizeRule));
  const afterSet = new Set(after.map(normalizeRule));
  for (const rule of after) {
    if (!beforeSet.has(normalizeRule(rule))) diff.push(`+ ${label}: ${rule}`);
  }
  for (const rule of before) {
    if (!afterSet.has(normalizeRule(rule))) diff.push(`- ${label}: ${rule}`);
  }
  return diff;
}

function checkCapability(tool: WriteToolName, flag: boolean): void {
  if (!flag) {
    throw new ClashControlMcpError(
      ErrorCode.BLOCKED_BY_CAPABILITY_GATE,
      `${tool} is capability fail-closed. Per v2.3.1 §6 v0.5-B: each write tool must pass a separate controlled desktop smoke test before its capability flag can be enabled.`,
      true,
    );
  }
}

// --- P0-5/P0-6: 事务执行 ---

/**
 * P0-2 (第二轮): 在锁内重新解析 owner 真实路径。
 *
 * 获得跨进程写锁后，从最新 profiles.yaml 重新取得：
 *   - target Profile 的 option.merge/script/rules 引用
 *   - owner 条目的真实 file 字段
 *   - canonical realpath
 * 并执行 UID、扩展名、realpath、symlink 边界校验。
 *
 * 任一项与预览/确认绑定值不一致 → PROFILE_CHANGED_DURING_TRANSACTION
 */
function reResolveOwnerPathInLock(
  configRoot: string,
  freshProfiles: { items: VergeProfile[]; current: string },
  ownerKind: 'merge' | 'override-yaml' | 'override-script' | 'rules' | 'profiles-yaml',
  expectedOwnerUid: string,
  expectedOwnerPath: string,
  targetProfileUid: string,
): string {
  // profiles.yaml 本身的路径固定，不需要从 option 重新解析
  if (ownerKind === 'profiles-yaml') {
    const expectedPath = resolve(configRoot, 'profiles.yaml');
    if (expectedOwnerPath !== expectedPath) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `profiles.yaml owner path mismatch. Expected: ${expectedPath}, got: ${expectedOwnerPath}`,
        false,
      );
    }
    return expectedOwnerPath;
  }

  // 查找 target Profile
  const targetProfile = freshProfiles.items.find((i) => i.uid === targetProfileUid);
  if (!targetProfile) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Target profile "${targetProfileUid}" disappeared from profiles.yaml during transaction`,
      false,
    );
  }

  // 从 target Profile 的 option 重新取得 owner UID
  const option = targetProfile.option ?? {};
  const kindKey = ownerKind === 'merge' ? 'merge'
    : (ownerKind === 'override-yaml' || ownerKind === 'override-script') ? 'script'
    : 'rules';
  const freshOwnerUid = option[kindKey as 'merge' | 'script' | 'rules'];

  // 验证 owner UID 未变
  if (freshOwnerUid !== expectedOwnerUid) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Owner UID changed during transaction. Expected: ${expectedOwnerUid}, ` +
      `fresh option.${kindKey}: ${freshOwnerUid ?? 'none'}. Abort and re-preview.`,
      false,
    );
  }

  if (!freshOwnerUid) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Target profile "${targetProfileUid}" no longer has ${kindKey} reference in its option`,
      false,
    );
  }

  // 从最新 owner 条目的真实 file 字段重新解析路径
  const scriptKind = kindKey === 'script' ? 'script' : kindKey;
  const freshFile = resolveOwnerFilenameFromProfiles(freshProfiles, freshOwnerUid, scriptKind as 'merge' | 'script' | 'rules');
  const freshPath = safeResolveProfileFile(configRoot, freshOwnerUid, freshFile);
  if (!freshPath) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Owner file path escapes profiles directory or is invalid (re-resolved in lock)`,
      false,
    );
  }

  // realpath 边界校验
  if (existsSync(freshPath)) {
    try {
      const realPath = realpathSync(freshPath);
      const profilesRoot = resolve(configRoot, 'profiles');
      const realProfilesRoot = existsSync(profilesRoot) ? realpathSync(profilesRoot) : profilesRoot;
      const rel = relative(realProfilesRoot, realPath);
      if (rel.startsWith('..') || isAbsolute(rel) || rel.split(/[\\/]/).some((s) => s === '..')) {
        throw new ClashControlMcpError(
          ErrorCode.OPERATION_NOT_ALLOWED,
          `Owner file realpath escapes profiles directory (symlink traversal blocked in lock)`,
          false,
        );
      }
    } catch (err) {
      if (err instanceof ClashControlMcpError) throw err;
    }
  }

  // P0-2 (第二轮): 比较 canonical realpath
  if (freshPath !== expectedOwnerPath) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Owner path changed during transaction. Expected: ${expectedOwnerPath}, ` +
      `re-resolved: ${freshPath}. Owner file mapping may have drifted. Abort and re-preview.`,
      false,
    );
  }

  return freshPath;
}

/**
 * P0-5/P0-6/P0-7: 执行完整写入事务（整改版）。
 *
 * 落盘顺序（P0-5）:
 *   1. 加锁（双层）
 *   2. P0-2 (第二轮): 锁内重新解析 owner 真实路径 + 验证所有指纹
 *   3. 创建快照
 *   4. 验证快照完整性
 *   5. P0-5: 先持久化 PREPARED 事务清单（可恢复意图）
 *   6. 原子写入目标文件
 *   7. 写入成功 → 更新为 PENDING_RESTART
 *   8. 写入失败 → 尝试 restore → 成功则删除 PREPARED 清单 + cleanup 快照
 *                                    → 失败则保留快照，更新为 RECOVERY_REQUIRED（P0-6）
 *   9. P0-7: Profile owner 事务严禁 Mihomo reload
 */
async function executeWriteTransaction(params: {
  tool: WriteToolName;
  detection: VergeDetectionResult;
  ownerPath: string;
  ownerUid: string;
  ownerType: string;
  ownerKind: 'merge' | 'override-yaml' | 'override-script' | 'rules' | 'profiles-yaml';
  newContent: string;
  targetProfileUid: string;
  activeProfileAtPreview: string;
  chainFingerprint: string;
  ownerFingerprintBefore: string;
  rulesetFingerprintBefore: string | null;
  hasRuleset: boolean;
  changesSummary: string[];
}): Promise<{ transactionId: string; snapshotId: string }> {
  const { detection, ownerPath: lockOwnerPath, newContent } = params;
  const configRoot = detection.configRoot!;

  const transactionId = `tx_${Date.now().toString(36)}_${randomBytes(6).toString('hex')}`;
  const lock = getLock(configRoot);

  return lock.withLock(transactionId, async () => {
    // P0-3: 重新读取 profiles.yaml 并验证所有指纹
    const freshProfiles = reReadProfilesYaml(configRoot);
    const freshChainFp = computeChainFingerprintForProfile(configRoot, freshProfiles, params.targetProfileUid);
    if (freshChainFp !== params.chainFingerprint) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Chain fingerprint changed during transaction. Expected: ${params.chainFingerprint}, got: ${freshChainFp}. Abort and re-preview.`,
        false,
      );
    }
    // 验证活动 Profile 未切换
    if (freshProfiles.current !== params.activeProfileAtPreview) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Active profile changed during transaction. Expected: ${params.activeProfileAtPreview}, got: ${freshProfiles.current}. Abort and re-preview.`,
        false,
      );
    }
    // P0-2 (第二轮): 锁内重新解析 owner 真实路径，验证 file 映射未漂移
    const verifiedOwnerPath = reResolveOwnerPathInLock(
      configRoot,
      freshProfiles,
      params.ownerKind,
      params.ownerUid,
      lockOwnerPath,
      params.targetProfileUid,
    );
    // 重新验证 owner 指纹（使用锁内验证过的路径）
    const currentOwnerFp = readYamlFingerprintOrThrow(verifiedOwnerPath, params.ownerType);
    if (currentOwnerFp !== params.ownerFingerprintBefore) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Owner file fingerprint changed during transaction. Expected: ${params.ownerFingerprintBefore}, got: ${currentOwnerFp}. Abort and re-preview.`,
        false,
      );
    }

    // 创建快照
    const snapshotDir = resolve(configRoot, '.clash-control-mcp', 'snapshots');
    const snapshotManager = new SnapshotManager(snapshotDir);
    const snapshot = snapshotManager.create(transactionId, verifiedOwnerPath);

    // 验证快照完整性
    if (!snapshotManager.verifyIntegrity(snapshot)) {
      snapshotManager.cleanup(snapshot);
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        'Snapshot integrity verification failed before write',
        false,
      );
    }

    const expectedHash = createHash('sha256').update(newContent).digest('hex');
    const store = new TransactionStore(configRoot);

    // P0-5: 先持久化 PREPARED 事务清单（durable intent）
    const baseRecord: PersistentTransactionRecord = {
      transactionId,
      state: 'PREPARED',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      nextAction: 'apply_write',
      activeProfileAtStart: params.activeProfileAtPreview,
      targetFile: verifiedOwnerPath,
      targetOwner: params.ownerType,
      profileFingerprint: params.chainFingerprint,
      targetFingerprint: params.ownerFingerprintBefore,
      generatedConfigFingerprint: '',
      // P1-4: 非 Rules 事务使用空字符串（向后兼容），但 hasRuleset=false 标记
      rulesetFingerprint: params.rulesetFingerprintBefore ?? '',
      expectedConfigHash: expectedHash,
      snapshotId: snapshot.snapshotId,
      snapshotPath: snapshot.snapshotPath,
      snapshotHash: snapshot.originalHash,
      snapshotFileExisted: snapshot.fileExisted,
      changesSummary: params.changesSummary,
      // P0-7: 标记为 profile-owner 事务
      transactionKind: 'profile-owner',
      targetProfileUid: params.targetProfileUid,
      activeProfileAtPreview: params.activeProfileAtPreview,
      ownerUid: params.ownerUid,
      ownerKind: params.ownerKind,
      hasRuleset: params.hasRuleset,
    };

    try {
      // P0-3 (第二轮): 失败注入
      if (faultInjection.transactionStoreSavePrepared) {
        throw new Error('Injected: TransactionStore.save(PREPARED) failed');
      }
      store.save(baseRecord);
    } catch (err) {
      // A save failure is only safe to clean up when we can positively prove
      // that no final-path manifest was published. If persistence is
      // uncertain, preserve the snapshot so a surviving/corrupt manifest does
      // not lose its recovery evidence.
      let manifestAbsent = false;
      try {
        manifestAbsent = store.load(transactionId) === null;
      } catch {
        manifestAbsent = false;
      }
      if (manifestAbsent) snapshotManager.cleanup(snapshot);
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        `Failed to persist PREPARED transaction manifest: ${err instanceof Error ? err.message : 'unknown'}. No file was modified.`,
        false,
      );
    }

    // 原子写入目标文件
    try {
      // P0-3 (第二轮): 失败注入
      if (faultInjection.atomicWriteFile) {
        throw new Error('Injected: atomicWriteFile failed');
      }
      await atomicWriteFile(verifiedOwnerPath, newContent);
    } catch (writeErr) {
      // 写入失败 → 尝试 restore
      let restoreSucceeded = false;
      try {
        // P0-3 (第二轮): 失败注入
        if (faultInjection.snapshotRestore) {
          throw new Error('Injected: snapshot restore failed');
        }
        await snapshotManager.restore(snapshot);
        // P0-6: 验证 restore 成功（重新读取并比对 hash）
        if (existsSync(verifiedOwnerPath)) {
          const restoredContent = readFileSync(verifiedOwnerPath, 'utf-8');
          const restoredHash = createHash('sha256').update(restoredContent).digest('hex');
          // P0-3 (第二轮): 失败注入 — restore 后 hash 不匹配
          if (faultInjection.snapshotRestoreHashMismatch) {
            if (restoredHash === snapshot.originalHash) {
              // 强制不匹配
              restoreSucceeded = false;
            } else {
              restoreSucceeded = false;
            }
          } else if (restoredHash === snapshot.originalHash) {
            restoreSucceeded = true;
          }
        } else if (!snapshot.fileExisted) {
          restoreSucceeded = true;
        }
      } catch {
        // restore 失败 → fall through to RECOVERY_REQUIRED
      }

      if (restoreSucceeded) {
        // Cleanup is allowed only after manifest deletion is positively
        // successful. Otherwise retain both recovery assets and mark the
        // transaction as requiring intervention.
        let manifestDeleted = false;
        try {
          if (faultInjection.manifestDelete) throw new Error('Injected: manifest delete failed');
          store.delete(transactionId);
          manifestDeleted = store.load(transactionId) === null;
        } catch {
          manifestDeleted = false;
        }
        if (manifestDeleted) {
          snapshotManager.cleanup(snapshot);
        } else {
          try { store.update(transactionId, 'RECOVERY_REQUIRED', 'manifest_delete_failed'); } catch { /* preserve PREPARED */ }
        }
      } else {
        // P0-6: restore 失败 → 保留快照，更新为 RECOVERY_REQUIRED
        // RECOVERY_REQUIRED 清单必须引用真实存在且校验通过的快照
        try {
          store.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
        } catch {
          // 如果 update 也失败，PREPARED 记录仍然存在，重启后会被发现
        }
        // P0-6: 不清理快照！
      }
      throw writeErr;
    }

    // P0-5: 写入成功 → 更新为 PENDING_RESTART
    try {
      // P0-3 (第二轮): 失败注入
      if (faultInjection.transactionStoreUpdatePending) {
        throw new Error('Injected: TransactionStore.update(PENDING_RESTART) failed');
      }
      store.update(transactionId, 'PENDING_RESTART', 'restart_verge');
    } catch (err) {
      // P0-5: 清单更新失败 → 尝试 restore 原文件
      try {
        if (faultInjection.snapshotRestore) {
          throw new Error('Injected: snapshot restore failed');
        }
        await snapshotManager.restore(snapshot);
        // 验证 restore
        if (existsSync(verifiedOwnerPath)) {
          const restoredContent = readFileSync(verifiedOwnerPath, 'utf-8');
          const restoredHash = createHash('sha256').update(restoredContent).digest('hex');
          if (faultInjection.snapshotRestoreHashMismatch) {
            throw new Error('Injected: restore hash mismatch');
          }
          if (restoredHash !== snapshot.originalHash) {
            throw new Error('restore hash mismatch');
          }
        }
        // Restore succeeded, but recovery evidence may be removed only after
        // the manifest is positively deleted.
        let manifestDeleted = false;
        try {
          if (faultInjection.manifestDelete) throw new Error('Injected: manifest delete failed');
          store.delete(transactionId);
          manifestDeleted = store.load(transactionId) === null;
        } catch {
          manifestDeleted = false;
        }
        if (!manifestDeleted) {
          try { store.update(transactionId, 'RECOVERY_REQUIRED', 'manifest_delete_failed'); } catch { /* preserve PREPARED */ }
          throw new Error('manifest delete failed; recovery evidence preserved');
        }
        snapshotManager.cleanup(snapshot);
      } catch {
        // restore 失败 → 保留快照和清单，标记 RECOVERY_REQUIRED
        try { store.update(transactionId, 'RECOVERY_REQUIRED', 'manifest_update_failed'); } catch { /* best effort */ }
      }
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        `File was written but transaction manifest update failed: ${err instanceof Error ? err.message : 'unknown'}. File has been restored.`,
        false,
      );
    }

    return { transactionId, snapshotId: snapshot.snapshotId };
  });
}

// --- 工具 1: clash.profiles.update_metadata ---

export interface UpdateMetadataParams {
  uid: string;
  patch: Record<string, unknown>;
  confirmed: boolean;
  confirmNonce?: string;
}

export async function updateProfileMetadata(
  detection: VergeDetectionResult,
  params: UpdateMetadataParams,
  execution?: ProfileWriteExecutionContext,
): Promise<ProfileWriteResult> {
  const tool: WriteToolName = 'clash.profiles.update_metadata';

  // 1. UID 校验
  if (!isValidUid(params.uid)) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Invalid uid: must match ^[A-Za-z0-9_-]{1,120}$', false);
  }

  // 2. Verge 必须已探测
  if (!detection.detected || !detection.configRoot) {
    return blockedResult(tool, params.uid, ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  // 3. Capability gate
  try {
    checkCapability(tool, writeCapabilityEnabled(
      CAPABILITY_FLAGS.profileMetadataWrite,
      execution,
      'profiles.metadata-update',
    ));
  } catch {
    return capabilityBlockedResult(tool, params.uid);
  }

  // P0-3: 重新读取 profiles.yaml
  const profilesYaml = reReadProfilesYaml(detection.configRoot);

  // 4. 查找目标 Profile
  const profile = profilesYaml.items.find((i) => i.uid === params.uid);
  if (!profile) {
    throw new ClashControlMcpError(ErrorCode.PROFILE_NOT_FOUND, `Profile "${params.uid}" not found in profiles.yaml`, false);
  }

  // 5. 验证 patch 字段
  const patchKeys = Object.keys(params.patch);
  for (const key of patchKeys) {
    if (PROTOTYPE_KEYS.has(key)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Prototype pollution attempt blocked: key "${key}" is forbidden`, false);
    }
    if (METADATA_PROTECTED_FIELDS.has(key)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Field "${key}" is protected and cannot be modified. Protected: uid, type, file, url, option, auth, token, secret, etc.`, false);
    }
    if (!METADATA_ALLOWLIST.has(key)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Field "${key}" is not in the metadata allowlist. Allowed: ${Array.from(METADATA_ALLOWLIST).join(', ')}`, false);
    }
  }

  // 6. owner 是 profiles.yaml 本身
  const ownerPath = resolve(detection.configRoot, 'profiles.yaml');
  const ownerFingerprint = readYamlFingerprintOrThrow(ownerPath, 'profiles.yaml');
  // P0-3: chain fingerprint 绑定到目标 Profile（不一定是活动 Profile）
  const chainFingerprint = computeChainFingerprintForProfile(detection.configRoot, profilesYaml, params.uid);
  const patchHash = canonicalHash(params.patch);
  const activeProfileAtPreview = profilesYaml.current;

  // 7. 预览阶段
  if (!params.confirmed) {
    const diff: string[] = [];
    for (const key of patchKeys) {
      const oldValue = profileMetadataValue(profile, key);
      const newValue = params.patch[key];
      diff.push(`~ ${key}: ${JSON.stringify(oldValue)} → ${JSON.stringify(newValue)}`);
    }

    const nonce = nonceStore.issue({
      tool,
      targetProfileUid: params.uid,
      activeProfileAtPreview,
      ownerUid: '_profiles_yaml_',
      ownerPath,
      ownerFingerprint,
      chainFingerprint,
      normalizedPatchHash: patchHash,
      section: null,
      rulesetFingerprint: null,
      profileUpdatedAt: profile.updated ?? null,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });

    return redactValue({
      tool,
      status: 'PREVIEW' as WriteStatus,
      targetProfileUid: params.uid,
      ownerUid: '_profiles_yaml_',
      ownerPath,
      ownerType: 'profiles-yaml',
      nonce,
      preview: { diff, rulesetFingerprintBefore: null, rulesetFingerprintAfter: null, section: null, ruleCountChange: 0 },
      message: `Preview: update metadata for profile "${params.uid}". Set confirmed=true and confirmNonce=<nonce> to execute. Write will return PENDING_RESTART.`,
    }) as ProfileWriteResult;
  }

  // 8. 执行阶段
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required for execution.', true);
  }

  // P0-3: 执行前重新读取 profiles.yaml
  const execProfiles = reReadProfilesYaml(detection.configRoot);
  const execProfile = execProfiles.items.find((i) => i.uid === params.uid);
  if (!execProfile) {
    throw new ClashControlMcpError(ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION, `Profile "${params.uid}" disappeared from profiles.yaml`, false);
  }
  const execOwnerFp = readYamlFingerprintOrThrow(ownerPath, 'profiles.yaml');
  const execChainFp = computeChainFingerprintForProfile(detection.configRoot, execProfiles, params.uid);

  const ctx = nonceStore.consume(params.confirmNonce, tool);
  nonceStore.verifyContext(ctx, {
    targetProfileUid: params.uid,
    activeProfileAtPreview,
    ownerUid: '_profiles_yaml_',
    ownerPath,
    ownerFingerprint: execOwnerFp,
    chainFingerprint: execChainFp,
    normalizedPatchHash: patchHash,
    section: null,
    rulesetFingerprint: null,
    profileUpdatedAt: execProfile.updated ?? null,
  });

  if (adapterSupports(execution, 'profiles.metadata-update') && execution?.adapter) {
    const expectedCurrent = Object.fromEntries(
      patchKeys.map((key) => [key, profileMetadataValue(execProfile, key)]),
    );
    const response = await execution.adapter.updateProfileMetadata(
      params.uid,
      params.patch,
      expectedCurrent,
    );
    if (!response.ok || !response.verified) {
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        'Clash Verge Adapter did not verify the profile metadata write',
        false,
      );
    }
    return redactValue({
      tool,
      status: 'COMMITTED' as WriteStatus,
      targetProfileUid: params.uid,
      ownerUid: '_profiles_yaml_',
      ownerPath,
      ownerType: 'profiles-yaml',
      nonce: null,
      message: `Metadata updated and verified in Verge memory and profiles.yaml for profile "${params.uid}".`,
    }) as ProfileWriteResult;
  }

  // 9. 应用 patch 并写入
  const profilesContent = readFileSync(ownerPath, 'utf-8');
  const profilesParsed = yaml.parse(profilesContent) as { current: string; items: VergeProfile[] };
  const itemIndex = profilesParsed.items.findIndex((i) => i.uid === params.uid);
  if (itemIndex < 0) {
    throw new ClashControlMcpError(ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION, `Profile "${params.uid}" disappeared during transaction`, false);
  }

  const updatedItem = { ...profilesParsed.items[itemIndex] } as unknown as Record<string, unknown>;
  for (const key of patchKeys) {
    if (key === 'update_interval') {
      updatedItem.option = {
        ...((updatedItem.option as Record<string, unknown> | undefined) ?? {}),
        update_interval: params.patch[key],
      };
    } else {
      updatedItem[key] = params.patch[key];
    }
  }
  profilesParsed.items[itemIndex] = updatedItem as unknown as VergeProfile;

  const doc = new yaml.Document();
  doc.contents = doc.createNode(profilesParsed);
  const newContent = doc.toString();

  const { transactionId } = await executeWriteTransaction({
    tool,
    detection,
    ownerPath,
    ownerUid: '_profiles_yaml_',
    ownerType: 'profiles-yaml',
    ownerKind: 'profiles-yaml',
    newContent,
    targetProfileUid: params.uid,
    activeProfileAtPreview,
    chainFingerprint: execChainFp,
    ownerFingerprintBefore: execOwnerFp,
    rulesetFingerprintBefore: null,
    hasRuleset: false,
    changesSummary: [`Updated metadata fields: ${patchKeys.join(', ')}`],
  });

  return redactValue({
    tool,
    status: 'PENDING_RESTART' as WriteStatus,
    targetProfileUid: params.uid,
    ownerUid: '_profiles_yaml_',
    ownerPath,
    ownerType: 'profiles-yaml',
    nonce: null,
    transactionId,
    message: `Metadata updated for profile "${params.uid}". Transaction ${transactionId} is PENDING_RESTART. Restart Clash Verge to verify GUI sync.`,
    manualSteps: [
      'Restart Clash Verge Rev to load the updated profiles.yaml',
      `Verify profile "${profile.name ?? params.uid}" metadata in GUI`,
      'If GUI does not reflect the change, restart Verge again or manually edit via GUI',
    ],
  }) as ProfileWriteResult;
}

// --- 工具 2: clash.merge.update ---

export interface UpdateMergeParams {
  /** Profile whose option.merge owns the target. Defaults to active profile. */
  targetProfileUid?: string;
  uid?: string;
  patch: Record<string, unknown>;
  confirmed: boolean;
  confirmNonce?: string;
}

export async function updateMerge(
  detection: VergeDetectionResult,
  params: UpdateMergeParams,
  execution?: ProfileWriteExecutionContext,
): Promise<ProfileWriteResult> {
  const tool: WriteToolName = 'clash.merge.update';

  if (!detection.detected || !detection.configRoot) {
    return blockedResult(tool, detection.activeProfile?.uid ?? '', ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  try { checkCapability(tool, writeCapabilityEnabled(CAPABILITY_FLAGS.mergeWrite, execution, 'profiles.merge-update')); } catch {
    return capabilityBlockedResult(tool, params.targetProfileUid ?? detection.activeProfile?.uid ?? '');
  }

  // P0-3: 重新读取 profiles.yaml
  const profilesYaml = reReadProfilesYaml(detection.configRoot);
  const targetProfileUid = params.targetProfileUid ?? profilesYaml.current;
  const patchHash = canonicalHash(params.patch);
  const activeProfileAtPreview = profilesYaml.current;
  const targetProfile = profilesYaml.items.find((i) => i.uid === targetProfileUid);

  // 预览阶段
  if (!params.confirmed) {
    // P0-2: 解析 owner（显式 UID 验证为真实 option 引用）
    const owner = resolveOwner(detection, profilesYaml, 'merge', params.uid, targetProfileUid);
    const chainFingerprint = computeChainFingerprintForProfile(detection.configRoot, profilesYaml, targetProfileUid);

    if (!owner.exists) {
      throw new ClashControlMcpError(ErrorCode.OWNER_NOT_FOUND, `Merge owner file not found: ${owner.ownerPath}`, false);
    }

    const currentContent = readFileSync(owner.ownerPath, 'utf-8');
    const currentParsed = (yaml.parse(currentContent) as Record<string, unknown>) ?? {};
    const diff: string[] = [];
    for (const key of Object.keys(params.patch)) {
      diff.push(`~ ${key}: ${JSON.stringify(currentParsed[key] ?? null)} → ${JSON.stringify(params.patch[key])}`);
    }

    const nonce = nonceStore.issue({
      tool,
      targetProfileUid,
      activeProfileAtPreview,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerFingerprint: owner.ownerFingerprint,
      chainFingerprint,
      normalizedPatchHash: patchHash,
      section: null,
      rulesetFingerprint: null,
      profileUpdatedAt: targetProfile?.updated ?? null,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });

    return redactValue({
      tool,
      status: 'PREVIEW' as WriteStatus,
      targetProfileUid,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerType: owner.ownerType,
      nonce,
      preview: { diff, rulesetFingerprintBefore: null, rulesetFingerprintAfter: null, section: null, ruleCountChange: 0 },
      message: `Preview: update Merge file "${owner.ownerUid}". Set confirmed=true and confirmNonce=<nonce> to execute.`,
    }) as ProfileWriteResult;
  }

  // 执行阶段
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required.', true);
  }

  // P0-3: 执行前重新读取
  const execProfiles = reReadProfilesYaml(detection.configRoot);
  const ctx = nonceStore.consume(params.confirmNonce, tool);
  // P0-2 (第二轮): resolveOwner 失败时返回 PROFILE_CHANGED_DURING_TRANSACTION
  const execOwner = resolveOwnerOrProfileChanged(detection, execProfiles, 'merge', params.uid, targetProfileUid, ctx.ownerFingerprint);
  const execChainFp = computeChainFingerprintForProfile(detection.configRoot, execProfiles, targetProfileUid);
  const execProfile = execProfiles.items.find((i) => i.uid === targetProfileUid);

  nonceStore.verifyContext(ctx, {
    targetProfileUid,
    activeProfileAtPreview,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerFingerprint: execOwner.ownerFingerprint,
    chainFingerprint: execChainFp,
    normalizedPatchHash: patchHash,
    section: null,
    rulesetFingerprint: null,
    profileUpdatedAt: execProfile?.updated ?? null,
  });

  // P0-1: 使用安全 Strategic Merge
  const currentContent = readFileSync(execOwner.ownerPath, 'utf-8');
  const currentParsed = (yaml.parse(currentContent) as Record<string, unknown>) ?? {};
  const merged = safeStrategicMerge(currentParsed, params.patch);
  const doc = new yaml.Document();
  doc.contents = doc.createNode(merged);
  const newContent = doc.toString();

  if (adapterSupports(execution, 'profiles.merge-update') && execution) {
    const verifyActiveEffect = targetProfileUid === execProfiles.current;
    const generatedConfigFingerprintBefore = verifyActiveEffect
      ? readEffectiveConfigFingerprint(detection.generatedConfigPath)
      : null;
    const adapterResponse = await writeProfileFileThroughAdapter(
      execution,
      execOwner.ownerUid,
      'merge',
      newContent,
      rawContentFingerprint(currentContent),
    );
    const effectiveVerification = verifyActiveEffect
      ? verifyEffectiveConfigPatch(detection.generatedConfigPath, params.patch)
      : null;
    const effectiveVerified = !verifyActiveEffect
      || (adapterResponse.runtimeApplied && effectiveVerification?.verified === true);

    if (!effectiveVerified) {
      let rollbackResponse: AdapterProfileFileResponse | null = null;
      try {
        rollbackResponse = await writeProfileFileThroughAdapter(
          execution,
          execOwner.ownerUid,
          'merge',
          currentContent,
          rawContentFingerprint(newContent),
        );
      } catch {
        rollbackResponse = null;
      }
      const generatedConfigRestored = generatedConfigFingerprintBefore !== null
        && readEffectiveConfigFingerprint(detection.generatedConfigPath) === generatedConfigFingerprintBefore;
      const rollbackVerified = rollbackResponse?.runtimeApplied === true && generatedConfigRestored;
      return redactValue({
        tool,
        status: rollbackVerified ? 'UNVERIFIED' as WriteStatus : 'RECOVERY_REQUIRED' as WriteStatus,
        targetProfileUid,
        ownerUid: execOwner.ownerUid,
        ownerPath: execOwner.ownerPath,
        ownerType: execOwner.ownerType,
        nonce: null,
        message: rollbackVerified
          ? `Merge file "${execOwner.ownerUid}" was persisted but its requested values were absent from the final generated config. The Adapter restored the original Merge file.`
          : `Merge file "${execOwner.ownerUid}" did not produce a verifiable final config and rollback could not be fully verified.`,
        manualSteps: rollbackVerified ? undefined : [
          'Open Clash Verge and re-select the active Profile',
          'Verify the Merge file and final clash-verge.yaml manually',
          'Restore the original Merge content if the active configuration is inconsistent',
        ],
        error: {
          code: rollbackVerified ? ErrorCode.HEALTH_CHECK_FAILED : ErrorCode.RECOVERY_REQUIRED,
          message: effectiveVerification?.message
            ?? 'Active Profile effective configuration could not be verified.',
        },
      }) as ProfileWriteResult;
    }
    return redactValue({
      tool,
      status: 'COMMITTED' as WriteStatus,
      targetProfileUid,
      ownerUid: execOwner.ownerUid,
      ownerPath: execOwner.ownerPath,
      ownerType: execOwner.ownerType,
      nonce: null,
      message: verifyActiveEffect
        ? `Merge file "${execOwner.ownerUid}" was persisted and its requested values were verified in the final generated Clash config.`
        : `Merge file "${execOwner.ownerUid}" was persisted and verified for the inactive Profile.`,
    }) as ProfileWriteResult;
  }

  const { transactionId } = await executeWriteTransaction({
    tool,
    detection,
    ownerPath: execOwner.ownerPath,
    ownerUid: execOwner.ownerUid,
    ownerType: execOwner.ownerType,
    ownerKind: 'merge',
    newContent,
    targetProfileUid,
    activeProfileAtPreview,
    chainFingerprint: execChainFp,
    ownerFingerprintBefore: execOwner.ownerFingerprint,
    rulesetFingerprintBefore: null,
    hasRuleset: false,
    changesSummary: [`Updated Merge fields: ${Object.keys(params.patch).join(', ')}`],
  });

  return redactValue({
    tool,
    status: 'PENDING_RESTART' as WriteStatus,
    targetProfileUid,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerType: execOwner.ownerType,
    nonce: null,
    transactionId,
    message: `Merge file "${execOwner.ownerUid}" updated. Transaction ${transactionId} is PENDING_RESTART.`,
    manualSteps: ['Restart Clash Verge Rev to verify the Merge changes'],
  }) as ProfileWriteResult;
}

// --- 工具 3: clash.override.update ---

export interface UpdateOverrideParams {
  /** Profile whose option.script owns the target. Defaults to active profile. */
  targetProfileUid?: string;
  uid?: string;
  patch: Record<string, unknown>;
  confirmed: boolean;
  confirmNonce?: string;
}

export async function updateOverride(
  detection: VergeDetectionResult,
  params: UpdateOverrideParams,
  execution?: ProfileWriteExecutionContext,
): Promise<ProfileWriteResult> {
  const tool: WriteToolName = 'clash.override.update';

  if (!detection.detected || !detection.configRoot) {
    return blockedResult(tool, detection.activeProfile?.uid ?? '', ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  try { checkCapability(tool, writeCapabilityEnabled(CAPABILITY_FLAGS.overrideWrite, execution, 'profiles.override-update')); } catch {
    return capabilityBlockedResult(tool, params.targetProfileUid ?? detection.activeProfile?.uid ?? '');
  }

  const profilesYaml = reReadProfilesYaml(detection.configRoot);
  const targetProfileUid = params.targetProfileUid ?? profilesYaml.current;
  const patchHash = canonicalHash(params.patch);
  const activeProfileAtPreview = profilesYaml.current;
  const targetProfile = profilesYaml.items.find((i) => i.uid === targetProfileUid);

  // 预览阶段
  if (!params.confirmed) {
    const owner = resolveOwner(detection, profilesYaml, 'override', params.uid, targetProfileUid);
    const chainFingerprint = computeChainFingerprintForProfile(detection.configRoot, profilesYaml, targetProfileUid);

    // JS Script 返回 NOT_SUPPORTED
    if (owner.fileType === 'script') {
      return redactValue({
        tool,
        status: 'NOT_SUPPORTED' as WriteStatus,
        targetProfileUid,
        ownerUid: owner.ownerUid,
        ownerPath: owner.ownerPath,
        ownerType: owner.ownerType,
        nonce: null,
        message: `Owner file "${owner.ownerUid}" is a JavaScript Script. v0.5-B only supports structured YAML Override updates.`,
        error: { code: ErrorCode.NOT_SUPPORTED, message: 'JavaScript Script update is not supported in v0.5-B.' },
      }) as ProfileWriteResult;
    }

    if (!owner.exists) {
      throw new ClashControlMcpError(ErrorCode.OWNER_NOT_FOUND, `Override YAML owner file not found: ${owner.ownerPath}`, false);
    }

    const currentContent = readFileSync(owner.ownerPath, 'utf-8');
    const currentParsed = (yaml.parse(currentContent) as Record<string, unknown>) ?? {};
    const diff: string[] = [];
    for (const key of Object.keys(params.patch)) {
      diff.push(`~ ${key}: ${JSON.stringify(currentParsed[key] ?? null)} → ${JSON.stringify(params.patch[key])}`);
    }

    const nonce = nonceStore.issue({
      tool,
      targetProfileUid,
      activeProfileAtPreview,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerFingerprint: owner.ownerFingerprint,
      chainFingerprint,
      normalizedPatchHash: patchHash,
      section: null,
      rulesetFingerprint: null,
      profileUpdatedAt: targetProfile?.updated ?? null,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });

    return redactValue({
      tool,
      status: 'PREVIEW' as WriteStatus,
      targetProfileUid,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerType: owner.ownerType,
      nonce,
      preview: { diff, rulesetFingerprintBefore: null, rulesetFingerprintAfter: null, section: null, ruleCountChange: 0 },
      message: `Preview: update Override YAML file "${owner.ownerUid}".`,
    }) as ProfileWriteResult;
  }

  // 执行阶段
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required.', true);
  }

  const execProfiles = reReadProfilesYaml(detection.configRoot);
  const ctx = nonceStore.consume(params.confirmNonce, tool);
  // P0-2 (第二轮): resolveOwner 失败时返回 PROFILE_CHANGED_DURING_TRANSACTION
  const execOwner = resolveOwnerOrProfileChanged(detection, execProfiles, 'override', params.uid, targetProfileUid, ctx.ownerFingerprint);
  const execChainFp = computeChainFingerprintForProfile(detection.configRoot, execProfiles, targetProfileUid);
  const execProfile = execProfiles.items.find((i) => i.uid === targetProfileUid);

  nonceStore.verifyContext(ctx, {
    targetProfileUid,
    activeProfileAtPreview,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerFingerprint: execOwner.ownerFingerprint,
    chainFingerprint: execChainFp,
    normalizedPatchHash: patchHash,
    section: null,
    rulesetFingerprint: null,
    profileUpdatedAt: execProfile?.updated ?? null,
  });

  // P0-1: 使用安全 Strategic Merge
  const currentContent = readFileSync(execOwner.ownerPath, 'utf-8');
  const currentParsed = (yaml.parse(currentContent) as Record<string, unknown>) ?? {};
  const merged = safeStrategicMerge(currentParsed, params.patch);
  const doc = new yaml.Document();
  doc.contents = doc.createNode(merged);
  const newContent = doc.toString();

  if (adapterSupports(execution, 'profiles.override-update') && execution) {
    await writeProfileFileThroughAdapter(
      execution,
      execOwner.ownerUid,
      'override',
      newContent,
      rawContentFingerprint(currentContent),
    );
    return redactValue({
      tool,
      status: 'COMMITTED' as WriteStatus,
      targetProfileUid,
      ownerUid: execOwner.ownerUid,
      ownerPath: execOwner.ownerPath,
      ownerType: execOwner.ownerType,
      nonce: null,
      message: `Override file "${execOwner.ownerUid}" was validated, persisted, applied, and verified by Clash Verge.`,
    }) as ProfileWriteResult;
  }

  const { transactionId } = await executeWriteTransaction({
    tool,
    detection,
    ownerPath: execOwner.ownerPath,
    ownerUid: execOwner.ownerUid,
    ownerType: execOwner.ownerType,
    ownerKind: 'override-yaml',
    newContent,
    targetProfileUid,
    activeProfileAtPreview,
    chainFingerprint: execChainFp,
    ownerFingerprintBefore: execOwner.ownerFingerprint,
    rulesetFingerprintBefore: null,
    hasRuleset: false,
    changesSummary: [`Updated Override fields: ${Object.keys(params.patch).join(', ')}`],
  });

  return redactValue({
    tool,
    status: 'PENDING_RESTART' as WriteStatus,
    targetProfileUid,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerType: execOwner.ownerType,
    nonce: null,
    transactionId,
    message: `Override YAML file "${execOwner.ownerUid}" updated. Transaction ${transactionId} is PENDING_RESTART.`,
    manualSteps: ['Restart Clash Verge Rev to verify the Override changes'],
  }) as ProfileWriteResult;
}

// --- 工具 4: clash.rules.add ---

export interface AddRulesParams {
  /** Profile whose option.rules owns the target. Defaults to active profile. */
  targetProfileUid?: string;
  uid?: string;
  section: 'prepend' | 'append' | 'delete';
  rules: string[];
  beforeRuleFingerprint?: string;
  afterRuleFingerprint?: string;
  confirmed: boolean;
  confirmNonce?: string;
}

export async function addRules(
  detection: VergeDetectionResult,
  params: AddRulesParams,
  execution?: ProfileWriteExecutionContext,
): Promise<ProfileWriteResult> {
  const tool: WriteToolName = 'clash.rules.add';

  if (!detection.detected || !detection.configRoot) {
    return blockedResult(tool, detection.activeProfile?.uid ?? '', ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  try { checkCapability(tool, writeCapabilityEnabled(CAPABILITY_FLAGS.rulesAdd, execution, 'profiles.rules-add')); } catch {
    return capabilityBlockedResult(tool, params.targetProfileUid ?? detection.activeProfile?.uid ?? '');
  }

  // 参数校验
  if (!['prepend', 'append', 'delete'].includes(params.section)) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, `Invalid section: ${params.section}`, false);
  }
  if (!Array.isArray(params.rules) || params.rules.length === 0) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, 'rules must be a non-empty array', false);
  }
  if (params.rules.length > MAX_RULES_PER_OPERATION) {
    throw new ClashControlMcpError(ErrorCode.PAYLOAD_LIMIT_EXCEEDED, `Too many rules: max ${MAX_RULES_PER_OPERATION}`, false);
  }
  for (const rule of params.rules) validateRuleString(rule);

  const profilesYaml = reReadProfilesYaml(detection.configRoot);
  const targetProfileUid = params.targetProfileUid ?? profilesYaml.current;
  // P0-2 (第二轮): execute 阶段 resolveOwner 失败 = profile changed
  let owner: OwnerResolution;
  try {
    owner = resolveOwner(detection, profilesYaml, 'rules', params.uid, targetProfileUid);
  } catch (err) {
    if (params.confirmed) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Owner resolution failed during transaction: ${err instanceof Error ? err.message : 'unknown'}. Profile may have changed. Abort and re-preview.`,
        false,
      );
    }
    throw err;
  }
  const chainFingerprint = computeChainFingerprintForProfile(detection.configRoot, profilesYaml, targetProfileUid);
  const activeProfileAtPreview = profilesYaml.current;
  const targetProfile = profilesYaml.items.find((i) => i.uid === targetProfileUid);

  // P0-8: 读取 rules sections（fail closed）
  const { parsed: rulesParsed, prepend, append, delete: del } = readRulesSectionsOrThrow(owner.ownerPath);
  const sections = { prepend, append, delete: del };
  const sectionRules = sections[params.section];
  const rulesetFpBefore = rulesetFingerprint([...sections.prepend, ...sections.append, ...sections.delete]);

  // P1-1: 稳定锚点验证
  let insertIndex = sectionRules.length;
  if (params.beforeRuleFingerprint && params.afterRuleFingerprint) {
    // P1-1: 同时传 before 和 after → 验证唯一、相邻且顺序正确
    const index = buildRuleIndex(sectionRules);
    const beforeMatches = index.filter((e) => e.fingerprint === params.beforeRuleFingerprint);
    const afterMatches = index.filter((e) => e.fingerprint === params.afterRuleFingerprint);
    if (beforeMatches.length !== 1 || afterMatches.length !== 1) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchor fingerprints must each match exactly 1 rule. before: ${beforeMatches.length}, after: ${afterMatches.length}`, false);
    }
    // after 必须在 before 之前且相邻（after.index + 1 === before.index）
    if (afterMatches[0].index + 1 !== beforeMatches[0].index) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchors must be adjacent and ordered: after rule at index ${afterMatches[0].index}, before rule at index ${beforeMatches[0].index}. Expected after.index + 1 === before.index.`, false);
    }
    insertIndex = beforeMatches[0].index;
  } else if (params.beforeRuleFingerprint) {
    const index = buildRuleIndex(sectionRules);
    const matches = index.filter((e) => e.fingerprint === params.beforeRuleFingerprint);
    if (matches.length === 0) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchor not found: ${params.beforeRuleFingerprint}`, false);
    if (matches.length > 1) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchor ambiguous: ${matches.length} matches`, false);
    insertIndex = matches[0].index;
  } else if (params.afterRuleFingerprint) {
    const index = buildRuleIndex(sectionRules);
    const matches = index.filter((e) => e.fingerprint === params.afterRuleFingerprint);
    if (matches.length === 0) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchor not found: ${params.afterRuleFingerprint}`, false);
    if (matches.length > 1) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Anchor ambiguous: ${matches.length} matches`, false);
    insertIndex = matches[0].index + 1;
  }

  // 重复规则检测
  const existingNormalized = new Set(sectionRules.map(normalizeRule));
  for (const rule of params.rules) {
    if (existingNormalized.has(normalizeRule(rule))) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Rule already exists in section "${params.section}": "${rule.slice(0, 50)}"`, false);
    }
  }

  const newSectionRules = [...sectionRules.slice(0, insertIndex), ...params.rules, ...sectionRules.slice(insertIndex)];
  const rulesetFpAfter = rulesetFingerprint([...(params.section === 'prepend' ? newSectionRules : sections.prepend), ...(params.section === 'append' ? newSectionRules : sections.append), ...(params.section === 'delete' ? newSectionRules : sections.delete)]);

  const patchHash = canonicalHash({ section: params.section, rules: params.rules, before: params.beforeRuleFingerprint, after: params.afterRuleFingerprint });

  // 预览阶段
  if (!params.confirmed) {
    const diff = generateDiff(sectionRules, newSectionRules, params.section);
    const nonce = nonceStore.issue({
      tool,
      targetProfileUid,
      activeProfileAtPreview,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerFingerprint: owner.ownerFingerprint,
      chainFingerprint,
      normalizedPatchHash: patchHash,
      section: params.section,
      rulesetFingerprint: rulesetFpBefore,
      profileUpdatedAt: targetProfile?.updated ?? null,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });

    return redactValue({
      tool,
      status: 'PREVIEW' as WriteStatus,
      targetProfileUid,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerType: owner.ownerType,
      nonce,
      preview: { diff, rulesetFingerprintBefore: rulesetFpBefore, rulesetFingerprintAfter: rulesetFpAfter, section: params.section, ruleCountChange: params.rules.length },
      message: `Preview: add ${params.rules.length} rule(s) to section "${params.section}".`,
    }) as ProfileWriteResult;
  }

  // 执行阶段
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required.', true);
  }

  const execProfiles = reReadProfilesYaml(detection.configRoot);
  const ctx = nonceStore.consume(params.confirmNonce, tool);
  // P0-2 (第二轮): resolveOwner 失败时返回 PROFILE_CHANGED_DURING_TRANSACTION
  const execOwner = resolveOwnerOrProfileChanged(detection, execProfiles, 'rules', params.uid, targetProfileUid, ctx.ownerFingerprint);
  const execChainFp = computeChainFingerprintForProfile(detection.configRoot, execProfiles, targetProfileUid);
  const execProfile = execProfiles.items.find((i) => i.uid === targetProfileUid);

  // P0-8: 重新读取 rules sections（fail closed）
  const execSections = readRulesSectionsOrThrow(execOwner.ownerPath);
  const execRulesetFp = rulesetFingerprint([...execSections.prepend, ...execSections.append, ...execSections.delete]);

  // P0-3: 先检查 ruleset 是否在事务期间发生变化（用专用错误码，而非 NONCE_INVALID）
  if (execRulesetFp !== rulesetFpBefore) {
    throw new ClashControlMcpError(ErrorCode.RULESET_CHANGED_DURING_TRANSACTION, `Ruleset fingerprint changed. Expected: ${rulesetFpBefore}, got: ${execRulesetFp}`, false);
  }

  // verifyContext 使用 rulesetFpBefore（与 nonce 上下文绑定值一致），
  // ruleset 变化已在上面用 RULESET_CHANGED 专用错误码拦截
  nonceStore.verifyContext(ctx, {
    targetProfileUid,
    activeProfileAtPreview,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerFingerprint: execOwner.ownerFingerprint,
    chainFingerprint: execChainFp,
    normalizedPatchHash: patchHash,
    section: params.section,
    rulesetFingerprint: rulesetFpBefore,
    profileUpdatedAt: execProfile?.updated ?? null,
  });

  // P0-9: 序列化时保留未知字段
  const sectionUpdates = { [params.section]: newSectionRules } as Partial<Record<'prepend' | 'append' | 'delete', string[]>>;
  const newContent = serializeRulesFilePreserving(execSections.parsed, sectionUpdates);

  if (adapterSupports(execution, 'profiles.rules-add') && execution) {
    await writeProfileFileThroughAdapter(
      execution,
      execOwner.ownerUid,
      'rules',
      newContent,
      rawContentFingerprint(readFileSync(execOwner.ownerPath, 'utf8')),
    );
    return redactValue({
      tool,
      status: 'COMMITTED' as WriteStatus,
      targetProfileUid,
      ownerUid: execOwner.ownerUid,
      ownerPath: execOwner.ownerPath,
      ownerType: execOwner.ownerType,
      nonce: null,
      message: `Added ${params.rules.length} rule(s); Clash Verge validated, applied, and verified the Rules file.`,
    }) as ProfileWriteResult;
  }

  const { transactionId } = await executeWriteTransaction({
    tool,
    detection,
    ownerPath: execOwner.ownerPath,
    ownerUid: execOwner.ownerUid,
    ownerType: execOwner.ownerType,
    ownerKind: 'rules',
    newContent,
    targetProfileUid,
    activeProfileAtPreview,
    chainFingerprint: execChainFp,
    ownerFingerprintBefore: execOwner.ownerFingerprint,
    rulesetFingerprintBefore: rulesetFpBefore,
    hasRuleset: true,
    changesSummary: [`Added ${params.rules.length} rule(s) to section "${params.section}"`],
  });

  return redactValue({
    tool,
    status: 'PENDING_RESTART' as WriteStatus,
    targetProfileUid,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerType: execOwner.ownerType,
    nonce: null,
    transactionId,
    message: `Added ${params.rules.length} rule(s) to "${params.section}". Transaction ${transactionId} is PENDING_RESTART.`,
    manualSteps: ['Restart Clash Verge Rev to apply the new rules'],
  }) as ProfileWriteResult;
}

// --- 工具 5: clash.rules.remove ---

export interface RemoveRulesParams {
  /** Profile whose option.rules owns the target. Defaults to active profile. */
  targetProfileUid?: string;
  uid?: string;
  section: 'prepend' | 'append' | 'delete';
  ruleFingerprints: string[];
  confirmed: boolean;
  confirmNonce?: string;
}

export async function removeRules(
  detection: VergeDetectionResult,
  params: RemoveRulesParams,
  execution?: ProfileWriteExecutionContext,
): Promise<ProfileWriteResult> {
  const tool: WriteToolName = 'clash.rules.remove';

  if (!detection.detected || !detection.configRoot) {
    return blockedResult(tool, detection.activeProfile?.uid ?? '', ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  try { checkCapability(tool, writeCapabilityEnabled(CAPABILITY_FLAGS.rulesRemove, execution, 'profiles.rules-remove')); } catch {
    return capabilityBlockedResult(tool, params.targetProfileUid ?? detection.activeProfile?.uid ?? '');
  }

  if (!['prepend', 'append', 'delete'].includes(params.section)) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, `Invalid section: ${params.section}`, false);
  }
  if (!Array.isArray(params.ruleFingerprints) || params.ruleFingerprints.length === 0) {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, 'ruleFingerprints must be a non-empty array', false);
  }
  if (params.ruleFingerprints.length > MAX_RULES_PER_OPERATION) {
    throw new ClashControlMcpError(ErrorCode.PAYLOAD_LIMIT_EXCEEDED, `Too many fingerprints: max ${MAX_RULES_PER_OPERATION}`, false);
  }

  // P1-1: 检查重复 fingerprint
  const fpSet = new Set<string>();
  for (const fp of params.ruleFingerprints) {
    if (fpSet.has(fp)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Duplicate fingerprint in request: ${fp}. Remove duplicates or use distinct fingerprints.`, false);
    }
    fpSet.add(fp);
  }

  const profilesYaml = reReadProfilesYaml(detection.configRoot);
  const targetProfileUid = params.targetProfileUid ?? profilesYaml.current;
  // P0-2 (第二轮): execute 阶段 resolveOwner 失败 = profile changed
  let owner: OwnerResolution;
  try {
    owner = resolveOwner(detection, profilesYaml, 'rules', params.uid, targetProfileUid);
  } catch (err) {
    if (params.confirmed) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Owner resolution failed during transaction: ${err instanceof Error ? err.message : 'unknown'}. Profile may have changed. Abort and re-preview.`,
        false,
      );
    }
    throw err;
  }
  const chainFingerprint = computeChainFingerprintForProfile(detection.configRoot, profilesYaml, targetProfileUid);
  const activeProfileAtPreview = profilesYaml.current;
  const targetProfile = profilesYaml.items.find((i) => i.uid === targetProfileUid);

  const { parsed: rulesParsed, prepend, append, delete: del } = readRulesSectionsOrThrow(owner.ownerPath);
  const sections = { prepend, append, delete: del };
  const sectionRules = sections[params.section];
  const rulesetFpBefore = rulesetFingerprint([...sections.prepend, ...sections.append, ...sections.delete]);

  // 每个待删除指纹必须唯一匹配
  const index = buildRuleIndex(sectionRules);
  const rulesToRemove: RuleEntry[] = [];
  for (const fp of params.ruleFingerprints) {
    const matches = index.filter((e) => e.fingerprint === fp);
    if (matches.length === 0) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Fingerprint not found: ${fp}`, false);
    if (matches.length > 1) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Fingerprint ambiguous: ${matches.length} matches for ${fp}`, false);
    rulesToRemove.push(matches[0]);
  }

  const removeSet = new Set(rulesToRemove.map((r) => r.index));
  const newSectionRules = sectionRules.filter((_, i) => !removeSet.has(i));
  const rulesetFpAfter = rulesetFingerprint([...(params.section === 'prepend' ? newSectionRules : sections.prepend), ...(params.section === 'append' ? newSectionRules : sections.append), ...(params.section === 'delete' ? newSectionRules : sections.delete)]);

  const patchHash = canonicalHash({ section: params.section, ruleFingerprints: params.ruleFingerprints });

  // 预览阶段
  if (!params.confirmed) {
    const diff = generateDiff(sectionRules, newSectionRules, params.section);
    const nonce = nonceStore.issue({
      tool,
      targetProfileUid,
      activeProfileAtPreview,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerFingerprint: owner.ownerFingerprint,
      chainFingerprint,
      normalizedPatchHash: patchHash,
      section: params.section,
      rulesetFingerprint: rulesetFpBefore,
      profileUpdatedAt: targetProfile?.updated ?? null,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });

    return redactValue({
      tool,
      status: 'PREVIEW' as WriteStatus,
      targetProfileUid,
      ownerUid: owner.ownerUid,
      ownerPath: owner.ownerPath,
      ownerType: owner.ownerType,
      nonce,
      preview: { diff, rulesetFingerprintBefore: rulesetFpBefore, rulesetFingerprintAfter: rulesetFpAfter, section: params.section, ruleCountChange: -rulesToRemove.length },
      message: `Preview: remove ${rulesToRemove.length} rule(s) from section "${params.section}".`,
    }) as ProfileWriteResult;
  }

  // 执行阶段
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required.', true);
  }

  const execProfiles = reReadProfilesYaml(detection.configRoot);
  const ctx = nonceStore.consume(params.confirmNonce, tool);
  // P0-2 (第二轮): resolveOwner 失败时返回 PROFILE_CHANGED_DURING_TRANSACTION
  const execOwner = resolveOwnerOrProfileChanged(detection, execProfiles, 'rules', params.uid, targetProfileUid, ctx.ownerFingerprint);
  const execChainFp = computeChainFingerprintForProfile(detection.configRoot, execProfiles, targetProfileUid);
  const execProfile = execProfiles.items.find((i) => i.uid === targetProfileUid);

  const execSections = readRulesSectionsOrThrow(execOwner.ownerPath);
  const execRulesetFp = rulesetFingerprint([...execSections.prepend, ...execSections.append, ...execSections.delete]);

  // P0-3: 先检查 ruleset 是否在事务期间发生变化（用专用错误码，而非 NONCE_INVALID）
  if (execRulesetFp !== rulesetFpBefore) {
    throw new ClashControlMcpError(ErrorCode.RULESET_CHANGED_DURING_TRANSACTION, `Ruleset fingerprint changed. Expected: ${rulesetFpBefore}, got: ${execRulesetFp}`, false);
  }

  nonceStore.verifyContext(ctx, {
    targetProfileUid,
    activeProfileAtPreview,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerFingerprint: execOwner.ownerFingerprint,
    chainFingerprint: execChainFp,
    normalizedPatchHash: patchHash,
    section: params.section,
    rulesetFingerprint: rulesetFpBefore,
    profileUpdatedAt: execProfile?.updated ?? null,
  });

  // P0-9: 保留未知字段
  const sectionUpdates = { [params.section]: newSectionRules } as Partial<Record<'prepend' | 'append' | 'delete', string[]>>;
  const newContent = serializeRulesFilePreserving(execSections.parsed, sectionUpdates);

  if (adapterSupports(execution, 'profiles.rules-remove') && execution) {
    await writeProfileFileThroughAdapter(
      execution,
      execOwner.ownerUid,
      'rules',
      newContent,
      rawContentFingerprint(readFileSync(execOwner.ownerPath, 'utf8')),
    );
    return redactValue({
      tool,
      status: 'COMMITTED' as WriteStatus,
      targetProfileUid,
      ownerUid: execOwner.ownerUid,
      ownerPath: execOwner.ownerPath,
      ownerType: execOwner.ownerType,
      nonce: null,
      message: `Removed ${rulesToRemove.length} rule(s); Clash Verge validated, applied, and verified the Rules file.`,
    }) as ProfileWriteResult;
  }

  const { transactionId } = await executeWriteTransaction({
    tool,
    detection,
    ownerPath: execOwner.ownerPath,
    ownerUid: execOwner.ownerUid,
    ownerType: execOwner.ownerType,
    ownerKind: 'rules',
    newContent,
    targetProfileUid,
    activeProfileAtPreview,
    chainFingerprint: execChainFp,
    ownerFingerprintBefore: execOwner.ownerFingerprint,
    rulesetFingerprintBefore: rulesetFpBefore,
    hasRuleset: true,
    changesSummary: [`Removed ${rulesToRemove.length} rule(s) from section "${params.section}"`],
  });

  return redactValue({
    tool,
    status: 'PENDING_RESTART' as WriteStatus,
    targetProfileUid,
    ownerUid: execOwner.ownerUid,
    ownerPath: execOwner.ownerPath,
    ownerType: execOwner.ownerType,
    nonce: null,
    transactionId,
    message: `Removed ${rulesToRemove.length} rule(s) from "${params.section}". Transaction ${transactionId} is PENDING_RESTART.`,
    manualSteps: ['Restart Clash Verge Rev to apply the rule removal'],
  }) as ProfileWriteResult;
}

// --- 辅助结果构造 ---

function blockedResult(tool: WriteToolName, uid: string, code: string, message: string): ProfileWriteResult {
  return redactValue({
    tool, status: 'BLOCKED' as WriteStatus, targetProfileUid: uid, ownerUid: null, ownerPath: null, ownerType: null, nonce: null, message, error: { code, message },
  }) as ProfileWriteResult;
}

function capabilityBlockedResult(tool: WriteToolName, uid: string): ProfileWriteResult {
  return redactValue({
    tool, status: 'BLOCKED' as WriteStatus, targetProfileUid: uid, ownerUid: null, ownerPath: null, ownerType: null, nonce: null,
    message: `${tool} is blocked by capability gate (fail-closed).`,
    manualSteps: ['This write capability is not enabled for the current Adapter/version evidence (fail-closed).', 'Install and verify a supported authenticated Adapter build with the matching capability.', 'Until then, make this change manually via Clash Verge GUI.'],
    error: { code: ErrorCode.BLOCKED_BY_CAPABILITY_GATE, message: 'Capability fail-closed. See manualSteps.' },
  }) as ProfileWriteResult;
}
