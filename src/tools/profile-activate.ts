import { randomBytes } from 'node:crypto';
import { ClashControlMcpError, ErrorCode } from '../errors.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type { VergeAdapterClient } from '../verge-adapter-client.js';
import { isValidUid } from './profile-chain.js';

const NONCE_TTL_MS = 60_000;

const CROSS_PROFILE_ACTIVATION_ENABLED = true;

export interface ProfileActivationHealthResult {
  ok: boolean;
  controllerVersion?: string | null;
  proxyDelayMs?: number | null;
  error?: string;
}

export type ProfileActivationHealthCheck = () => Promise<ProfileActivationHealthResult>;

interface ActivationNonce {
  uid: string;
  activeProfileAtPreview: string | null;
  targetIdentity: string;
  /** v0.5-D.3: 租约模式下记录是否为同 Profile 重激活 */
  isSelfReactivation: boolean;
  expiresAt: number;
}

const nonces = new Map<string, ActivationNonce>();

function profileIdentity(profile: { uid: string; type?: string; file?: string; updated?: number }): string {
  return JSON.stringify({ uid: profile.uid, type: profile.type ?? null, file: profile.file ?? null, updated: profile.updated ?? null });
}

export interface ProfileActivateParams {
  uid: string;
  confirmed: boolean;
  confirmNonce?: string;
  timeoutMs?: number;
  /** v0.5-D.3: rollback 超时（毫秒），默认 30 秒 */
  rollbackAfterMs?: number;
}

/**
 * v0.5-C/D: Profile 激活（租约模式）
 *
 * 流程：
 * 1. Preview: 获取当前 Profile，生成 nonce
 * 2. Confirm:
 *    a. 验证 nonce + drift 检测
 *    b. 调用 adapter.activateProfile() 创建租约 (PENDING_COMMIT)
 *    c. 验证目标 UID 为当前活动 UID
 *    d. 同 Profile 重激活：直接 commit
 *    e. 异 Profile 切换：fail-closed（未验收），返回 PENDING_COMMIT 等待人工 commit
 */
export async function activateProfile(
  detection: VergeDetectionResult,
  adapter: VergeAdapterClient | null,
  params: ProfileActivateParams,
  verifyAfterSwitch?: ProfileActivationHealthCheck,
): Promise<Record<string, unknown>> {
  if (!isValidUid(params.uid)) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Invalid profile UID', false);
  }
  const target = detection.profilesYaml?.items.find((item) => item.uid === params.uid);
  if (!target) {
    throw new ClashControlMcpError(ErrorCode.PROFILE_NOT_FOUND, `Profile "${params.uid}" not found`, false);
  }
  if (!adapter) {
    return {
      status: 'BLOCKED',
      uid: params.uid,
      error: { code: 'ADAPTER_NOT_AVAILABLE', message: 'Authenticated Clash Verge Adapter is not available.' },
    };
  }

  // === Preview ===
  if (!params.confirmed) {
    const live = await adapter.listProfiles();
    const activeAtPreview = live.profiles?.current ?? null;
    const liveTarget = live.profiles?.items?.find((item) => item.uid === params.uid);
    if (!liveTarget) {
      throw new ClashControlMcpError(ErrorCode.PROFILE_NOT_FOUND, `Profile "${params.uid}" is not present in Clash Verge memory`, true);
    }
    const isSelfReactivation = params.uid === activeAtPreview;
    const nonce = `pa_${Date.now().toString(36)}_${randomBytes(12).toString('hex')}`;
    nonces.set(nonce, {
      uid: params.uid,
      activeProfileAtPreview: activeAtPreview,
      targetIdentity: profileIdentity(liveTarget),
      isSelfReactivation,
      expiresAt: Date.now() + NONCE_TTL_MS,
    });
    return {
      status: 'PREVIEW',
      uid: params.uid,
      targetName: target.name ?? null,
      targetType: target.type,
      activeProfileAtPreview: activeAtPreview,
      networkMayChange: !isSelfReactivation,
      isSelfReactivation,
      crossProfileActivationEnabled: CROSS_PROFILE_ACTIVATION_ENABLED,
      nonce,
      expiresAt: Date.now() + NONCE_TTL_MS,
      message: isSelfReactivation
        ? 'Self-reactivation (same profile). Safe smoke test.'
        : CROSS_PROFILE_ACTIVATION_ENABLED
          ? 'Strong confirmation required. Network may change. Lease will auto-rollback on failure.'
          : 'Cross-profile activation is fail-closed until lease rollback verification is complete.',
    };
  }

  // === Confirm ===
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'confirmNonce is required', true);
  }
  const context = nonces.get(params.confirmNonce);
  nonces.delete(params.confirmNonce);
  if (!context || context.expiresAt < Date.now() || context.uid !== params.uid) {
    throw new ClashControlMcpError(ErrorCode.APPROVAL_REQUIRED, 'Invalid or expired activation nonce', true);
  }

  // Drift 检测
  const live = await adapter.listProfiles();
  const currentBefore = live.profiles?.current ?? null;
  if (currentBefore !== context.activeProfileAtPreview) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      `Active Profile changed after preview (${context.activeProfileAtPreview ?? 'none'} -> ${currentBefore ?? 'none'})`,
      true,
    );
  }
  const liveTarget = live.profiles?.items?.find((item) => item.uid === params.uid);
  if (!liveTarget || profileIdentity(liveTarget) !== context.targetIdentity) {
    throw new ClashControlMcpError(
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
      'Target Profile changed after preview',
      true,
    );
  }

  // A cross-profile switch is permitted only when the caller supplies a real
  // post-switch Controller + proxy connectivity check. Without it, do not
  // create a lease or touch the network.
  if (!context.isSelfReactivation
    && (!CROSS_PROFILE_ACTIVATION_ENABLED || !verifyAfterSwitch)) {
    return {
      status: 'BLOCKED',
      uid: params.uid,
      reason: !CROSS_PROFILE_ACTIVATION_ENABLED
        ? 'CROSS_PROFILE_ACTIVATION_NOT_VERIFIED'
        : 'POST_SWITCH_HEALTH_CHECK_REQUIRED',
      message: 'Cross-profile activation requires a real post-switch Controller and proxy connectivity check.',
      previousProfileUid: currentBefore,
      targetProfileUid: params.uid,
    };
  }

  // v0.5-D.3: 租约模式激活
  const rollbackAfterMs = params.rollbackAfterMs ?? 30_000;
  const lease = await adapter.activateProfile(params.uid, rollbackAfterMs, params.timeoutMs);

  if (!lease.ok) {
    return {
      status: 'FAILED',
      uid: params.uid,
      previousProfileUid: currentBefore,
      error: { code: 'ACTIVATION_LEASE_FAILED', message: lease.error ?? 'Adapter did not create activation lease.' },
    };
  }

  // 验证目标 UID 是否为当前活动 UID
  const after = await adapter.listProfiles();
  const currentAfter = after.profiles?.current ?? null;
  const switchVerified = currentAfter === params.uid;

  if (!switchVerified) {
    // 切换未成功，尝试 rollback 租约
    try {
      await adapter.rollbackOperation(lease.operationId);
    } catch {
      // rollback 失败，租约会在超时后自动回滚
    }
    return {
      status: 'FAILED',
      uid: params.uid,
      operationId: lease.operationId,
      previousProfileUid: lease.previousProfileUid,
      currentProfileUid: currentAfter,
      verified: false,
      error: { code: 'ACTIVATION_NOT_VERIFIED', message: 'Adapter did not report the target Profile as active. Lease rolled back.' },
    };
  }

  // Same-profile reactivation does not change the active network and can be
  // committed immediately.
  if (context.isSelfReactivation) {
    // 同 Profile 重激活，无需健康验证，直接 commit
    try {
      await adapter.commitOperation(lease.operationId);
      return {
        status: 'ACTIVATED',
        uid: params.uid,
        operationId: lease.operationId,
        previousProfileUid: lease.previousProfileUid,
        currentProfileUid: currentAfter,
        verified: true,
        committed: true,
        message: 'Self-reactivation committed (no network change).',
      };
    } catch (err) {
      // commit 失败，租约会在超时后自动回滚
      return {
        status: 'FAILED',
        uid: params.uid,
        operationId: lease.operationId,
        previousProfileUid: lease.previousProfileUid,
        currentProfileUid: currentAfter,
        verified: true,
        committed: false,
        error: { code: 'COMMIT_FAILED', message: `Commit failed: ${err instanceof Error ? err.message : 'unknown'}. Lease will auto-rollback.` },
      };
    }
  }

  // Cross-profile activation: prove both Controller reachability and real
  // proxy connectivity inside the lease window. Commit only after that proof;
  // otherwise roll back immediately instead of waiting for lease expiry.
  let health: ProfileActivationHealthResult;
  try {
    health = await verifyAfterSwitch!();
  } catch (error) {
    health = {
      ok: false,
      error: error instanceof Error ? error.message : 'post-switch health check failed',
    };
  }

  if (!health.ok) {
    try {
      const rolledBack = await adapter.rollbackOperation(lease.operationId);
      const restored = await adapter.listProfiles();
      const rollbackVerified = rolledBack.ok
        && restored.profiles?.current === lease.previousProfileUid;
      return {
        status: rollbackVerified ? 'ROLLED_BACK' : 'ROLLBACK_FAILED',
        uid: params.uid,
        operationId: lease.operationId,
        previousProfileUid: lease.previousProfileUid,
        targetProfileUid: lease.targetProfileUid,
        currentProfileUid: restored.profiles?.current ?? null,
        verified: false,
        committed: false,
        rollbackAttempted: true,
        rollbackVerified,
        health,
        error: {
          code: 'POST_SWITCH_HEALTH_CHECK_FAILED',
          message: health.error ?? 'Controller or proxy connectivity verification failed.',
        },
      };
    } catch (error) {
      return {
        status: 'ROLLBACK_FAILED',
        uid: params.uid,
        operationId: lease.operationId,
        previousProfileUid: lease.previousProfileUid,
        targetProfileUid: lease.targetProfileUid,
        currentProfileUid: currentAfter,
        verified: false,
        committed: false,
        rollbackAttempted: true,
        rollbackVerified: false,
        health,
        error: {
          code: 'ROLLBACK_FAILED',
          message: error instanceof Error ? error.message : 'Profile rollback failed.',
        },
      };
    }
  }

  try {
    const committed = await adapter.commitOperation(lease.operationId);
    const finalState = await adapter.listProfiles();
    const commitVerified = committed.ok
      && finalState.profiles?.current === params.uid;
    if (!commitVerified) throw new Error('Adapter did not verify the committed target Profile');
    return {
      status: 'ACTIVATED',
      uid: params.uid,
      operationId: lease.operationId,
      previousProfileUid: lease.previousProfileUid,
      currentProfileUid: finalState.profiles?.current ?? null,
      verified: true,
      committed: true,
      health,
      message: 'Profile activation passed Controller and proxy connectivity checks and was committed.',
    };
  } catch (error) {
    try {
      await adapter.rollbackOperation(lease.operationId);
    } catch {
      // The armed lease remains the final fallback if immediate rollback fails.
    }
    return {
      status: 'FAILED',
      uid: params.uid,
      operationId: lease.operationId,
      previousProfileUid: lease.previousProfileUid,
      currentProfileUid: currentAfter,
      verified: true,
      committed: false,
      rollbackAttempted: true,
      error: {
        code: 'COMMIT_FAILED',
        message: error instanceof Error ? error.message : 'Profile activation commit failed.',
      },
    };
  }
}

/**
 * v0.5-D.3: Commit 激活租约（健康验证通过后调用）
 */
export async function commitActivation(
  adapter: VergeAdapterClient | null,
  operationId: string,
): Promise<Record<string, unknown>> {
  if (!adapter) {
    return {
      status: 'BLOCKED',
      operationId,
      error: { code: 'ADAPTER_NOT_AVAILABLE', message: 'Authenticated Clash Verge Adapter is not available.' },
    };
  }
  if (!operationId || typeof operationId !== 'string') {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'operationId is required', false);
  }

  const result = await adapter.commitOperation(operationId);
  return {
    status: result.ok ? 'COMMITTED' : 'FAILED',
    operationId,
    state: result.state,
    error: result.ok ? undefined : { code: 'COMMIT_FAILED', message: result.error ?? 'Commit failed.' },
  };
}

/**
 * v0.5-D.3: Rollback 激活租约（恢复到 previousProfileUid）
 */
export async function rollbackActivation(
  adapter: VergeAdapterClient | null,
  operationId: string,
): Promise<Record<string, unknown>> {
  if (!adapter) {
    return {
      status: 'BLOCKED',
      operationId,
      error: { code: 'ADAPTER_NOT_AVAILABLE', message: 'Authenticated Clash Verge Adapter is not available.' },
    };
  }
  if (!operationId || typeof operationId !== 'string') {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'operationId is required', false);
  }

  const result = await adapter.rollbackOperation(operationId);
  return {
    status: result.ok ? 'ROLLED_BACK' : 'FAILED',
    operationId,
    state: result.state,
    error: result.ok ? undefined : { code: 'ROLLBACK_FAILED', message: result.error ?? 'Rollback failed.' },
  };
}

export const __test__ = {
  reset(): void { nonces.clear(); },
};
