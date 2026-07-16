/**
 * Tool: clash.profiles.refresh
 *
 * Per v2.3.1 §6 v0.5-A:
 *   - 只适用于远程订阅 Profile（有真实订阅源）
 *   - 本地 Profile 必须明确返回 NOT_APPLICABLE（无需 confirmed）
 *   - 必须轻确认、超时、限流、并发锁
 *   - 返回真实刷新结果，不得伪装 REFRESHED
 *   - 区分 Profile/Subscription refresh 与 Mihomo Provider refresh
 *   - 所有订阅 URL/Token/Secret 默认脱敏
 *
 * Capability fail-closed:
 *   截至 v0.5-A，没有经过验证的 Clash Verge 外部刷新机制
 *   （Tauri 内部 patch_clash_config 不视为已验证外部 IPC，见 §4.5）。
 *   因此 profileRefreshSupported = false，远程 Profile 刷新返回 BLOCKED，
 *   并给出结构化人工操作指引。绝不返回 REFRESHED。
 *
 * 与 Mihomo Provider refresh 的区别：
 *   - clash.profiles.refresh: 刷新 Verge 订阅 Profile（profiles.yaml 中的远程条目），
 *     由 Clash Verge GUI 负责下载和重新编译 Profile。
 *   - clash.runtime.refresh_proxy_provider / clash.runtime.refresh_rule_provider:
 *     刷新 Mihomo 运行时的 Proxy/Rule Provider（v0.2-B 工具，走 Mihomo API）。
 *   两者不可混用。本工具不调用 Mihomo /providers/* 接口。
 */

import type { VergeDetectionResult, VergeProfile } from '../verge-detector.js';
import { ClashControlMcpError, ErrorCode, normalizeError } from '../errors.js';
import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import * as yaml from 'yaml';
import { redactValue } from '../redaction.js';
import { configFingerprint } from '../rule-fingerprint.js';
import { isValidUid } from './profile-chain.js';
import type { VergeAdapterClient } from '../verge-adapter-client.js';

// --- 常量 ---

/** 单次刷新请求超时（毫秒）。即使存在未来验证过的刷新机制也适用。 */
const REFRESH_TIMEOUT_MS = 30_000;
/** 工具总硬上限（毫秒），不可配置超过此值。 */
const REFRESH_HARD_CAP_MS = 60_000;
/** 同一 UID 两次刷新之间的最小间隔（毫秒），用于限流。 */
const REFRESH_MIN_INTERVAL_MS = 60_000;

/**
 * 是否启用真实刷新尝试。v0.5-A 默认 false（capability fail-closed）。
 * 仅在桌面冒烟测试验证了 Verge 外部刷新机制后才可置 true。
 */
// --- 类型定义 ---

export interface ProfileRefreshParams {
  uid: string;
  confirmed: boolean;
  /** 可选超时覆盖（毫秒），会被夹在 [1000, REFRESH_HARD_CAP_MS] 内。 */
  timeoutMs?: number;
}

export type ProfileRefreshStatus =
  | 'REFRESHED'      // 真实刷新成功并已验证指纹变化（v0.5-A 永不返回此状态）
  | 'NOT_APPLICABLE' // 本地 Profile，不适用
  | 'BLOCKED'        // 远程 Profile 可刷新，但当前能力 fail-closed
  | 'FAILED'         // 刷新尝试失败
  | 'TIMEOUT'        // 刷新超时
  | 'RATE_LIMITED'   // 限流拒绝
  | 'BUSY';          // 并发锁拒绝

export interface ProfileRefreshResult {
  uid: string;
  profileType: string;
  status: ProfileRefreshStatus;
  /** 该 Profile 是否理论可刷新（远程 + 有 URL）。 */
  refreshable: boolean;
  beforeFingerprint: string | null;
  afterFingerprint: string | null;
  changed: boolean;
  lastUpdated: number | null;
  /** 区分：subscription refresh（本工具） vs mihomo provider refresh（v0.2-B）。 */
  refreshKind: 'subscription' | 'mihomo_proxy_provider' | 'mihomo_rule_provider';
  /** 当 BLOCKED 时提供结构化人工操作步骤。 */
  manualSteps?: string[];
  /** 限流信息：下次最早可刷新时间（毫秒时间戳）。 */
  retryAfterMs?: number;
  error?: { code: string; message: string };
}

// --- 并发锁与限流 ---

/**
 * 每UID进程内互斥锁。同一 UID 并发刷新返回 BUSY，不排队、不合并。
 * Per v2.3.1 §11.1: Provider 刷新每 provider 锁；订阅刷新同粒度。
 */
class ProfileRefreshLock {
  private readonly busy = new Set<string>();

  tryAcquire(uid: string): boolean {
    if (this.busy.has(uid)) return false;
    this.busy.add(uid);
    return true;
  }

  release(uid: string): void {
    this.busy.delete(uid);
  }

  isLocked(uid: string): boolean {
    return this.busy.has(uid);
  }

  /** Reset all locks (test-only). */
  reset(): void {
    this.busy.clear();
  }
}

/**
 * 每 UID 限流：记录上次刷新时间，强制最小间隔。
 * 防止短时间内重复触发订阅源请求。
 */
class ProfileRefreshRateLimiter {
  private readonly lastRefresh = new Map<string, number>();

  /** 返回 0 表示可刷新；>0 表示还需等待的毫秒数。 */
  check(uid: string, now: number = Date.now()): number {
    const last = this.lastRefresh.get(uid);
    if (last === undefined) return 0;
    const elapsed = now - last;
    if (elapsed >= REFRESH_MIN_INTERVAL_MS) return 0;
    return REFRESH_MIN_INTERVAL_MS - elapsed;
  }

  /** 记录一次刷新尝试（无论成功失败，避免失败时反复打订阅源）。 */
  record(uid: string, now: number = Date.now()): void {
    this.lastRefresh.set(uid, now);
  }

  /** 清除记录（仅供测试使用）。 */
  reset(uid?: string): void {
    if (uid) this.lastRefresh.delete(uid);
    else this.lastRefresh.clear();
  }
}

// 进程级单例（v0.5-A 不需要跨进程锁，因为不存在真实写入）
const refreshLock = new ProfileRefreshLock();
const rateLimiter = new ProfileRefreshRateLimiter();

/** 仅供测试导出。 */
export const __test__ = {
  refreshLock,
  rateLimiter,
  resetAll(): void {
    refreshLock.reset();
    rateLimiter.reset();
  },
};

// --- 主函数 ---

export async function refreshProfile(
  detection: VergeDetectionResult,
  params: ProfileRefreshParams,
  adapter: VergeAdapterClient | null = null,
): Promise<ProfileRefreshResult> {
  const { uid } = params;

  // 1. UID 校验（fail closed，防止目录穿越/注入）
  if (!uid || typeof uid !== 'string') {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      'uid is required',
      false,
    );
  }
  if (!isValidUid(uid)) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      'Invalid uid: must match ^[A-Za-z0-9_-]{1,120}$',
      false,
    );
  }

  // 2. Verge 必须已探测
  if (!detection.detected || !detection.profilesYaml || !detection.configRoot) {
    return blockedResult(uid, 'unknown', null, null, ErrorCode.VERGE_NOT_DETECTED, 'Verge not detected');
  }

  // 3. 查找 Profile
  const profile = detection.profilesYaml.items.find((item) => item.uid === uid);
  if (!profile) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_NOT_FOUND,
      `Profile "${uid}" not found`,
      false,
    );
  }

  // 4. 本地 Profile：无需 confirmed，立即返回 NOT_APPLICABLE
  //    Per v0.5-A: "本地 Profile 必须明确返回 NOT_APPLICABLE，不得伪装刷新成功"
  const isRemote = profile.type === 'remote' && !!profile.url;
  if (!isRemote) {
    return redactValue({
      uid,
      profileType: profile.type,
      status: 'NOT_APPLICABLE' as ProfileRefreshStatus,
      refreshable: false,
      beforeFingerprint: readProfileFingerprint(detection.configRoot, profile),
      afterFingerprint: readProfileFingerprint(detection.configRoot, profile),
      changed: false,
      lastUpdated: profile.updated ?? null,
      refreshKind: 'subscription' as const,
      error: {
        code: ErrorCode.OPERATION_NOT_ALLOWED,
        message: `Profile "${uid}" is type "${profile.type}" (local). Only remote subscription profiles can be refreshed.`,
      },
    }) as ProfileRefreshResult;
  }

  // 5. 远程 Profile：轻确认
  if (params.confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Profile refresh requires light confirmation. Set "confirmed": true to proceed.',
      true,
    );
  }

  // Capability fail-closed 必须是确定性结果。没有真实刷新能力时，不执行
  // 限流、加锁或超时骨架，也不记录一次并未发生的刷新尝试。
  if (!adapter) {
    const before = readProfileFingerprint(detection.configRoot, profile);
    return redactValue({
      uid,
      profileType: profile.type,
      status: 'BLOCKED' as ProfileRefreshStatus,
      refreshable: true,
      beforeFingerprint: before,
      afterFingerprint: before,
      changed: false,
      lastUpdated: profile.updated ?? null,
      refreshKind: 'subscription' as const,
      manualSteps: [
        'Open Clash Verge Rev GUI',
        'Go to Profiles page',
        `Click the refresh button on profile "${profile.name ?? uid}"`,
        'After refresh completes, inspect that profile and compare its fingerprint',
      ],
      error: {
        code: ErrorCode.OPERATION_NOT_ALLOWED,
        message:
          'Profile is refreshable, but an authenticated compatible Clash Verge Adapter is not available.',
      },
    }) as ProfileRefreshResult;
  }

  // 6. 限流检查（在锁之前，避免无谓加锁）
  const waitMs = rateLimiter.check(uid);
  if (waitMs > 0) {
    return redactValue({
      uid,
      profileType: profile.type,
      status: 'RATE_LIMITED' as ProfileRefreshStatus,
      refreshable: true,
      beforeFingerprint: readProfileFingerprint(detection.configRoot, profile),
      afterFingerprint: readProfileFingerprint(detection.configRoot, profile),
      changed: false,
      lastUpdated: profile.updated ?? null,
      refreshKind: 'subscription' as const,
      retryAfterMs: waitMs,
      error: {
        code: ErrorCode.OPERATION_NOT_ALLOWED,
        message: `Profile "${uid}" was refreshed recently. Retry after ${Math.ceil(waitMs / 1000)}s.`,
      },
    }) as ProfileRefreshResult;
  }

  // 7. 并发锁
  if (!refreshLock.tryAcquire(uid)) {
    return redactValue({
      uid,
      profileType: profile.type,
      status: 'BUSY' as ProfileRefreshStatus,
      refreshable: true,
      beforeFingerprint: readProfileFingerprint(detection.configRoot, profile),
      afterFingerprint: readProfileFingerprint(detection.configRoot, profile),
      changed: false,
      lastUpdated: profile.updated ?? null,
      refreshKind: 'subscription' as const,
      error: {
        code: ErrorCode.TRANSACTION_BUSY,
        message: `Profile "${uid}" is currently being refreshed. Wait for the current operation to complete.`,
      },
    }) as ProfileRefreshResult;
  }

  try {
    const timeoutMs = clampTimeout(params.timeoutMs);
    try {
      const before = readProfileFingerprint(detection.configRoot, profile);
      const operation = await adapter.refreshProfile(uid, timeoutMs);
      rateLimiter.record(uid);
      const after = readProfileFingerprint(detection.configRoot, profile);
      if (!operation.ok) {
        return redactValue({
          uid, profileType: profile.type, status: 'FAILED' as ProfileRefreshStatus,
          refreshable: true, beforeFingerprint: before, afterFingerprint: after,
          changed: before !== after, lastUpdated: profile.updated ?? null,
          refreshKind: 'subscription' as const,
          error: { code: ErrorCode.INTERNAL_ERROR, message: 'Clash Verge Adapter rejected the refresh operation.' },
        }) as ProfileRefreshResult;
      }
      return redactValue({
        uid,
        profileType: profile.type,
        status: 'REFRESHED' as ProfileRefreshStatus,
        refreshable: true,
        beforeFingerprint: before,
        afterFingerprint: after,
        changed: before !== after,
        lastUpdated: profile.updated ?? null,
        refreshKind: 'subscription' as const,
      }) as ProfileRefreshResult;
    } catch (err) {
      if (err instanceof ClashControlMcpError && err.code === ErrorCode.CONTROLLER_TIMEOUT) {
        return redactValue({
          uid,
          profileType: profile.type,
          status: 'TIMEOUT' as ProfileRefreshStatus,
          refreshable: true,
          beforeFingerprint: null,
          afterFingerprint: null,
          changed: false,
          lastUpdated: profile.updated ?? null,
          refreshKind: 'subscription' as const,
          error: {
            code: ErrorCode.CONTROLLER_TIMEOUT,
            message: `Profile refresh timed out after ${timeoutMs}ms`,
          },
        }) as ProfileRefreshResult;
      }
      return redactValue({
        uid,
        profileType: profile.type,
        status: 'FAILED' as ProfileRefreshStatus,
        refreshable: true,
        beforeFingerprint: null,
        afterFingerprint: null,
        changed: false,
        lastUpdated: profile.updated ?? null,
        refreshKind: 'subscription' as const,
        error: {
          code: ErrorCode.INTERNAL_ERROR,
          message: normalizeError(err),
        },
      }) as ProfileRefreshResult;
    }
  } finally {
    refreshLock.release(uid);
  }
}

// --- 辅助函数 ---

function clampTimeout(timeoutMs: number | undefined): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return REFRESH_TIMEOUT_MS;
  }
  return Math.min(Math.max(Math.trunc(timeoutMs), 1000), REFRESH_HARD_CAP_MS);
}

/**
 * 读取 Profile 文件指纹。失败返回 null。
 * 注意：Profile 文件路径由 verge-detector 已校验（activeProfilePath），
 * 但此处只读取，不写入，安全。
 */
function readProfileFingerprint(configRoot: string, profile: VergeProfile): string | null {
  const profilePath = resolve(configRoot, 'profiles', profile.file);
  // 防御性：file 字段不得包含路径穿越
  if (profile.file.includes('/') || profile.file.includes('\\') || profile.file.includes('..')) {
    return null;
  }
  if (!existsSync(profilePath)) return null;
  try {
    const content = readFileSync(profilePath, 'utf-8');
    const parsed = yaml.parse(content);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return configFingerprint(parsed);
    }
    return null;
  } catch {
    return null;
  }
}

function blockedResult(
  uid: string,
  profileType: string,
  beforeFp: string | null,
  lastUpdated: number | null,
  code: string,
  message: string,
): ProfileRefreshResult {
  return redactValue({
    uid,
    profileType,
    status: 'BLOCKED' as ProfileRefreshStatus,
    refreshable: false,
    beforeFingerprint: beforeFp,
    afterFingerprint: beforeFp,
    changed: false,
    lastUpdated,
    refreshKind: 'subscription' as const,
    error: { code, message },
  }) as ProfileRefreshResult;
}
