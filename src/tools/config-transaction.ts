/**
 * Tools: clash.config.apply_transaction, clash.config.rollback
 *
 * v0.3-B (整改后): Transaction execution with full safety gates.
 *
 * Per v2.3.1 §10.1: Transaction model:
 *   PREPARING -> VALIDATING -> SNAPSHOTTING -> APPLYING -> RELOADING
 *     ├─ auto reload available -> HEALTH_CHECKING -> COMMITTED
 *     └─ auto reload unavailable -> PENDING_RESTART
 *
 * Per 整改任务单:
 *   P0-1: High-risk writes use owner-specific strong-confirmation tools;
 *          medium-risk workspace writes require the authenticated Adapter
 *   P0-2: Capability gate - fail closed when externalReloadSupported=false
 *   P0-3: Health failure -> restore -> reload -> re-verify -> health check
 *   P0-5: RECOVERY_REQUIRED global safety state
 *   P0-6: Fingerprint re-verification inside the lock
 *   P1-3: rollback verified:false -> ROLLBACK_FAILED, not ROLLED_BACK
 */

import * as yaml from 'yaml';
import { readFileSync, realpathSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { ErrorCode, ClashControlMcpError, normalizeError } from '../errors.js';
import { ConfigLock } from '../config-lock.js';
import { SnapshotManager } from '../snapshot.js';
import { TransactionStore } from '../transaction-store.js';
import { runHealthChecks, type HealthCheckResult } from '../health-check.js';
import { getWorkspaceManager } from './config-workspace.js';
import { validateWorkspace } from '../config-validate.js';
import { configFingerprint } from '../rule-fingerprint.js';
import { redactValue } from '../redaction.js';
import { atomicWriteFile } from '../atomic-write.js';
import type { VergeAdapterClient } from '../verge-adapter-client.js';
import type { Workspace } from '../workspace.js';
import { rawContentFingerprint } from './profile-chain.js';
import {
  readEffectiveConfigFingerprint,
  verifyEffectiveConfigPatch,
  type EffectiveConfigVerification,
} from '../effective-config-verifier.js';

// Singleton instances - lock is initialized per-configRoot in applyTransaction
const configLocks = new Map<string, ConfigLock>();
const snapshotManagers = new Map<string, SnapshotManager>();
let lastConfigLock: ConfigLock | null = null;
let lastSnapshotManager: SnapshotManager | null = null;

function getConfigLockForRoot(configRoot: string): ConfigLock {
  const root = resolve(configRoot);
  let lock = configLocks.get(root);
  if (!lock) {
    lock = new ConfigLock(root);
    configLocks.set(root, lock);
  }
  lastConfigLock = lock;
  return lock;
}

function getSnapshotManagerForStore(store: TransactionStore): SnapshotManager {
  const directory = store.snapshotDirectory;
  let manager = snapshotManagers.get(directory);
  if (!manager) {
    manager = new SnapshotManager(directory);
    snapshotManagers.set(directory, manager);
  }
  lastSnapshotManager = manager;
  return manager;
}

// --- Types ---

export type TransactionState =
  | 'COMMITTED'
  | 'ROLLED_BACK'
  | 'ROLLBACK_FAILED'
  | 'PENDING_RESTART'
  | 'RECOVERY_REQUIRED'
  | 'BLOCKED';

export interface ApplyTransactionParams {
  workspaceId: string;
  confirmed: boolean;
}

export interface ConfigTransactionExecutionContext {
  adapter: VergeAdapterClient | null;
  adapterCapabilities: string[];
}

export interface ApplyTransactionResult {
  transactionId: string;
  state: TransactionState;
  workspaceId: string;
  targetFile: string;
  changesApplied: number;
  snapshotId: string;
  reloadAttempted: boolean;
  reloadSucceeded: boolean;
  healthCheck?: HealthCheckResult;
  error?: { code: string; message: string };
}

export interface RollbackParams {
  transactionId: string;
  confirmed: boolean;
}

export interface RollbackResult {
  transactionId: string;
  state: TransactionState;
  restored: boolean;
  verified: boolean;
  error?: { code: string; message: string };
}

export interface ResumeTransactionResult {
  transactionId: string;
  state: 'COMMITTED' | 'PENDING_RESTART' | 'RECOVERY_REQUIRED';
  verified: boolean;
  healthCheck?: HealthCheckResult;
  error?: { code: string; message: string };
}

// --- apply_transaction ---

/**
 * Apply a validated workspace's changes to the persistent config file.
 *
 * Safety gates (per 整改任务单):
 * 1. P0-2: Capability gate - check externalReloadSupported etc.
 * 2. P0-5: RECOVERY_REQUIRED check
 * 3. P0-1: High risk stays on owner-specific tools; medium risk requires Adapter
 * 4. P0-6: Fingerprint re-verification inside the lock
 * 5. P0-8: Atomic file write
 * 6. P0-3: Health failure -> restore -> reload -> re-verify
 */
export async function applyTransaction(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: ApplyTransactionParams,
  execution?: ConfigTransactionExecutionContext,
): Promise<ApplyTransactionResult> {
  const { workspaceId, confirmed } = params;

  // Validate input
  if (!workspaceId) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'workspaceId is required', false);
  }

  // Light confirmation
  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Config modification requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  // P0-5: Check RECOVERY_REQUIRED state
  if (detection.configRoot) {
    const txStore = new TransactionStore(detection.configRoot);
    if (txStore.isInRecovery()) {
      throw new ClashControlMcpError(
        ErrorCode.RECOVERY_REQUIRED,
        'System is in RECOVERY_REQUIRED state. All write operations are suspended until recovery is completed.',
        false
      );
    }
  }

  // P0-2: Capability gate - fail closed when reload not verified
  // Per §4.5: GUI state sync must be verified before allowing persistent writes
  // Per 整改 P0-2: externalReloadSupported, guiStateSyncVerified must be true
  //
  // CURRENT REALITY: These capabilities are all false because we have NOT done
  // real desktop smoke test to verify Verge's reload mechanism.
  // Therefore, apply_transaction must FAIL CLOSED in production.
  // Tests bypass this gate by using a mock detection with overridden capabilities.
  const adapterWorkspaceApply = execution?.adapter !== null
    && execution?.adapter !== undefined
    && execution.adapterCapabilities.includes('config.workspace-apply');
  if (!adapterWorkspaceApply && !isPersistentWriteAllowed(detection)) {
    return failClosedResult(workspaceId, detection);
  }

  const wsManager = getWorkspaceManager();
  const ws = wsManager.get(workspaceId);

  // Workspace must be validated
  if (ws.state !== 'VALIDATED') {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Workspace must be in VALIDATED state before applying. Current state: ${ws.state}`,
      false
    );
  }

  // P0-1: High-risk owners require their dedicated strong-confirmation tools.
  // Medium-risk generic workspace changes are allowed only through the
  // authenticated Adapter, which can verify Verge persistence and GUI refresh.
  const riskAssessment = assessTransactionRisk(ws);
  if (riskAssessment.level === 'high') {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Generic workspace apply cannot execute high-risk owners. This transaction has risk level "${riskAssessment.level}" ` +
      `(${riskAssessment.highRiskChanges} high, ${riskAssessment.mediumRiskChanges} medium). ` +
      'Use the owner-specific Verge Settings tool so strong confirmation and system verification are enforced.',
      false
    );
  }
  if (riskAssessment.level === 'medium' && !adapterWorkspaceApply) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      'Medium-risk workspace changes require the authenticated Clash Verge Adapter capability "config.workspace-apply". ' +
      'Without it, use an owner-specific tool or keep the change in preview mode.',
      false
    );
  }

  const transactionId = `tx_${Date.now()}_${randomBytes(8).toString('hex')}`;

  // Acquire global config write lock (with configRoot for cross-process file lock)
  const lock = getConfigLockForRoot(detection.configRoot!);
  return lock.withLock(transactionId, async () => {
    // P0-6: Fingerprint re-verification INSIDE the lock
    const reValidation = validateWorkspace(ws, {
      currentActiveProfileUid: detection.activeProfile?.uid ?? null,
      currentProfilePath: detection.activeProfilePath,
      currentGeneratedConfigPath: detection.generatedConfigPath,
    });
    if (!reValidation.valid) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Fingerprint verification failed during apply (inside lock): ${reValidation.checks.filter((c) => c.status === 'failed').map((c) => c.name).join(', ')}`,
        true
      );
    }

    if (hasUnsupportedYamlFeatures(ws.originalContent)) {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        'The target YAML contains comments, anchors, aliases, tags, or merge keys that cannot yet be preserved safely.',
        false
      );
    }

    if (adapterWorkspaceApply && execution?.adapter) {
      return applyWorkspaceThroughAdapter(client, detection, ws, execution.adapter, transactionId);
    }

    // Initialize persistent transaction store
    const txStore = new TransactionStore(detection.configRoot!);
    const snapshotManager = getSnapshotManagerForStore(txStore);
    // SNAPSHOTTING
    const snapshot = snapshotManager.create(transactionId, ws.targetFile);
    const expectedConfigHash = TransactionStore.contentHash(yaml.stringify(ws.modifiedConfig));

    // Save persistent record
    const persistentRecord = {
      transactionId,
      state: 'PENDING_RESTART' as const,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      nextAction: 'restart_verge',
      activeProfileAtStart: detection.activeProfile?.uid ?? null,
      targetFile: ws.targetFile,
      targetOwner: ws.targetOwner,
      profileFingerprint: ws.profileFingerprint,
      targetFingerprint: ws.targetFingerprint,
      generatedConfigFingerprint: ws.generatedConfigFingerprint,
      rulesetFingerprint: ws.rulesetFingerprint,
      expectedConfigHash,
      snapshotId: snapshot.snapshotId,
      snapshotPath: snapshot.snapshotPath,
      snapshotHash: snapshot.originalHash,
      snapshotFileExisted: snapshot.fileExisted,
      changesSummary: ws.changes.map((c) => c.result),
    };
    txStore.save(persistentRecord);

    let reloadAttempted = false;
    let reloadSucceeded = false;
    let healthResult: HealthCheckResult | undefined;

    try {
      // APPLYING - P0-8: Atomic file write
      const yamlContent = yaml.stringify(ws.modifiedConfig);
      await atomicWriteFile(ws.targetFile, yamlContent);

      // RELOADING
      reloadAttempted = true;
      try {
        await client.reloadConfig(ws.targetFile);
        reloadSucceeded = true;
      } catch {
        reloadSucceeded = false;
      }

      if (!reloadSucceeded) {
        // PENDING_RESTART - file written, reload failed
        txStore.update(transactionId, 'PENDING_RESTART', 'restart_verge');

        const result: ApplyTransactionResult = {
          transactionId,
          state: 'PENDING_RESTART',
          workspaceId,
          targetFile: ws.targetFile,
          changesApplied: ws.changes.length,
          snapshotId: snapshot.snapshotId,
          reloadAttempted,
          reloadSucceeded: false,
          error: {
            code: ErrorCode.PENDING_RESTART,
            message: 'Config file was written but Mihomo reload failed. Restart Verge to apply changes, or call clash.config.rollback to revert.',
          },
        };

        wsManager.remove(workspaceId);
        return redactValue(result) as ApplyTransactionResult;
      }

      // HEALTH_CHECKING
      healthResult = await runHealthChecks(client, {
        timeoutMs: 10_000,
        configFilePath: ws.targetFile,
        expectedConfigHash,
        requireNetworkChecks: !isTestBypass(detection),
      });

      if (healthResult.healthy) {
        // COMMITTED
        txStore.update(transactionId, 'COMMITTED', 'completed');
        snapshotManager.cleanup(snapshot);
        txStore.delete(transactionId);
        wsManager.remove(workspaceId);

        return redactValue({
          transactionId,
          state: 'COMMITTED' as TransactionState,
          workspaceId,
          targetFile: ws.targetFile,
          changesApplied: ws.changes.length,
          snapshotId: snapshot.snapshotId,
          reloadAttempted,
          reloadSucceeded,
          healthCheck: healthResult,
        }) as ApplyTransactionResult;
      }

      // P0-3: Health check failed -> proper rollback with reload + re-verify
      // ROLLING_BACK
      try {
        // Restore original file
        await snapshotManager.restore(snapshot);

        // P0-3: Re-load the restored config
        try {
          await client.reloadConfig(ws.targetFile);
        } catch {
          // Reload during rollback also failed - this is serious
        }

        // P0-3: Re-verify fingerprints after rollback
        let rollbackFingerprintsOk = false;
        try {
          const restoredContent = readFileSync(ws.targetFile, 'utf-8');
          const restoredConfig = yaml.parse(restoredContent);
          const restoredFp = configFingerprint(restoredConfig);
          rollbackFingerprintsOk = restoredFp === ws.targetFingerprint;
        } catch {
          rollbackFingerprintsOk = false;
        }

        // P0-3: Run health checks on rolled-back config
        const rollbackHealth = await runHealthChecks(client, {
          timeoutMs: 10_000,
          configFilePath: ws.targetFile,
          expectedConfigHash: snapshot.originalHash,
          requireNetworkChecks: !isTestBypass(detection),
        });

        if (rollbackHealth.healthy && rollbackFingerprintsOk) {
          // ROLLED_BACK - rollback succeeded and verified
          txStore.update(transactionId, 'ROLLED_BACK', 'completed');
          snapshotManager.cleanup(snapshot);
          txStore.delete(transactionId);
          wsManager.remove(workspaceId);

          return redactValue({
            transactionId,
            state: 'ROLLED_BACK' as TransactionState,
            workspaceId,
            targetFile: ws.targetFile,
            changesApplied: ws.changes.length,
            snapshotId: snapshot.snapshotId,
            reloadAttempted,
            reloadSucceeded,
            healthCheck: rollbackHealth,
            error: {
              code: ErrorCode.HEALTH_CHECK_FAILED,
              message: `Health check failed after apply: ${healthResult.summary}. Config was rolled back and verified healthy.`,
            },
          }) as ApplyTransactionResult;
        }

        // P1-3: Rollback could not be verified -> ROLLBACK_FAILED
        // Do NOT clean up snapshot or transaction record
        txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');

        return redactValue({
          transactionId,
          state: 'RECOVERY_REQUIRED' as TransactionState,
          workspaceId,
          targetFile: ws.targetFile,
          changesApplied: ws.changes.length,
          snapshotId: snapshot.snapshotId,
          reloadAttempted,
          reloadSucceeded,
          healthCheck: rollbackHealth,
          error: {
            code: ErrorCode.RECOVERY_REQUIRED,
            message: `Health check failed and rollback could not be verified (fingerprints ok: ${rollbackFingerprintsOk}, health: ${rollbackHealth.summary}). Snapshot preserved. Manual intervention required.`,
          },
        }) as ApplyTransactionResult;
      } catch (rollbackErr) {
        // ROLLBACK_FAILED - restore itself threw
        txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');

        return redactValue({
          transactionId,
          state: 'RECOVERY_REQUIRED' as TransactionState,
          workspaceId,
          targetFile: ws.targetFile,
          changesApplied: ws.changes.length,
          snapshotId: snapshot.snapshotId,
          reloadAttempted,
          reloadSucceeded,
          healthCheck: healthResult,
          error: {
            code: ErrorCode.RECOVERY_REQUIRED,
            message: `Health check failed and rollback also failed: ${normalizeError(rollbackErr)}. Snapshot preserved. Manual intervention required.`,
          },
        }) as ApplyTransactionResult;
      }
    } catch (writeErr) {
      // Any unexpected failure after snapshot creation must preserve recovery
      // assets unless restoration is positively verified.
      let restored = false;
      try {
        if (snapshot.fileExisted) {
          await snapshotManager.restore(snapshot);
          const restoredConfig = yaml.parse(readFileSync(snapshot.targetFile, 'utf8'));
          restored = configFingerprint(restoredConfig) === ws.targetFingerprint;
        }
      } catch {
        restored = false;
      }
      if (restored) {
        snapshotManager.cleanup(snapshot);
        txStore.delete(transactionId);
      } else {
        try { txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required'); } catch { /* preserve files */ }
      }
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        `Config write failed: ${normalizeError(writeErr)}`,
        false
      );
    }
  });
}

function resolveWorkspaceOwnerUid(detection: VergeDetectionResult, workspace: Workspace): string {
  if (!detection.configRoot || !detection.profilesYaml) {
    throw new ClashControlMcpError(
      ErrorCode.OWNER_NOT_FOUND,
      'Cannot resolve the workspace owner without profiles.yaml',
      false,
    );
  }
  const target = realpathSync.native(resolve(workspace.targetFile));
  const owner = detection.profilesYaml.items.find((item) => {
    try {
      return realpathSync.native(resolve(detection.configRoot!, 'profiles', item.file)) === target;
    } catch {
      return false;
    }
  });
  if (!owner) {
    throw new ClashControlMcpError(
      ErrorCode.OWNER_NOT_FOUND,
      'Workspace target is not owned by a current Clash Verge profile item',
      false,
    );
  }
  return owner.uid;
}

function buildWorkspaceEffectivePatch(workspace: Workspace): Record<string, unknown> {
  const patch = Object.create(null) as Record<string, unknown>;
  for (const applied of workspace.changes) {
    const change = applied.change;
    if (change.type === 'set' && change.key) {
      patch[change.key] = workspace.modifiedConfig[change.key];
    } else if (change.type === 'merge_section' && change.section) {
      patch[change.section] = workspace.modifiedConfig[change.section];
    } else if (change.type === 'rule_add' || change.type === 'rule_remove') {
      patch.rules = workspace.modifiedConfig.rules;
    }
  }
  return patch;
}

function withEffectiveConfigCheck(
  health: HealthCheckResult,
  verification: EffectiveConfigVerification,
  runtimeApplied: boolean,
  checkName: string,
): HealthCheckResult {
  const verified = runtimeApplied && verification.verified;
  const message = runtimeApplied
    ? verification.message
    : 'Clash Verge Adapter did not report that the active Profile was applied to runtime.';
  const checks = [
    ...health.checks,
    {
      name: checkName,
      layer: 'config' as const,
      status: verified ? 'healthy' as const : 'unhealthy' as const,
      message,
    },
  ];
  if (verified) return { ...health, checks };
  return {
    healthy: false,
    state: 'UNHEALTHY',
    checks,
    summary: `${health.summary}; ${message}`,
  };
}

async function applyWorkspaceThroughAdapter(
  client: MihomoClient,
  detection: VergeDetectionResult,
  workspace: Workspace,
  adapter: VergeAdapterClient,
  transactionId: string,
): Promise<ApplyTransactionResult> {
  const ownerUid = resolveWorkspaceOwnerUid(detection, workspace);
  const yamlContent = yaml.stringify(workspace.modifiedConfig);
  const expectedConfigHash = TransactionStore.contentHash(yamlContent);
  const txStore = new TransactionStore(detection.configRoot!);
  const snapshotManager = getSnapshotManagerForStore(txStore);
  const snapshot = snapshotManager.create(transactionId, workspace.targetFile);
  const generatedConfigFingerprintBefore = readEffectiveConfigFingerprint(detection.generatedConfigPath);
  const record = {
    transactionId,
    state: 'PREPARED' as const,
    createdAt: Date.now(),
    updatedAt: Date.now(),
    nextAction: 'adapter_apply',
    activeProfileAtStart: detection.activeProfile?.uid ?? null,
    targetFile: workspace.targetFile,
    targetOwner: workspace.targetOwner,
    profileFingerprint: workspace.profileFingerprint,
    targetFingerprint: workspace.targetFingerprint,
    generatedConfigFingerprint: workspace.generatedConfigFingerprint,
    rulesetFingerprint: workspace.rulesetFingerprint,
    expectedConfigHash,
    snapshotId: snapshot.snapshotId,
    snapshotPath: snapshot.snapshotPath,
    snapshotHash: snapshot.originalHash,
    snapshotFileExisted: snapshot.fileExisted,
    changesSummary: workspace.changes.map((change) => change.result),
    transactionKind: 'profile-owner' as const,
    targetProfileUid: detection.activeProfile?.uid,
    activeProfileAtPreview: workspace.activeProfileUid ?? undefined,
    ownerUid,
  };
  txStore.save(record);

  try {
    const response = await adapter.updateProfileFile(
      ownerUid,
      'workspace',
      yamlContent,
      rawContentFingerprint(workspace.originalContent),
    );
    if (!response.ok || !response.verified || response.persistedFingerprint !== rawContentFingerprint(yamlContent)) {
      throw new Error('Adapter did not verify workspace persistence');
    }

    let health = await runHealthChecks(client, {
      timeoutMs: 10_000,
      configFilePath: workspace.targetFile,
      expectedConfigHash,
      requireNetworkChecks: !isTestBypass(detection),
      vergeGuiSyncVerified: response.guiRefreshEmitted === true,
    });
    health = withEffectiveConfigCheck(
      health,
      verifyEffectiveConfigPatch(detection.generatedConfigPath, buildWorkspaceEffectivePatch(workspace)),
      response.runtimeApplied,
      'generated_config_effect',
    );
    if (health.healthy) {
      txStore.update(transactionId, 'COMMITTED', 'completed');
      snapshotManager.cleanup(snapshot);
      txStore.delete(transactionId);
      getWorkspaceManager().remove(workspace.workspaceId);
      return redactValue({
        transactionId,
        state: 'COMMITTED' as TransactionState,
        workspaceId: workspace.workspaceId,
        targetFile: workspace.targetFile,
        changesApplied: workspace.changes.length,
        snapshotId: snapshot.snapshotId,
        reloadAttempted: response.runtimeApplied,
        reloadSucceeded: response.runtimeApplied,
        healthCheck: health,
      }) as ApplyTransactionResult;
    }

    const rollback = await adapter.updateProfileFile(
      ownerUid,
      'workspace',
      workspace.originalContent,
      rawContentFingerprint(yamlContent),
    );
    let rollbackHealth = await runHealthChecks(client, {
      timeoutMs: 10_000,
      configFilePath: workspace.targetFile,
      expectedConfigHash: snapshot.originalHash,
      requireNetworkChecks: !isTestBypass(detection),
      vergeGuiSyncVerified: rollback.guiRefreshEmitted === true,
    });
    const generatedConfigRestored = generatedConfigFingerprintBefore !== null
      && readEffectiveConfigFingerprint(detection.generatedConfigPath) === generatedConfigFingerprintBefore;
    rollbackHealth = withEffectiveConfigCheck(
      rollbackHealth,
      {
        verified: generatedConfigRestored,
        mismatches: generatedConfigRestored ? [] : ['$'],
        message: generatedConfigRestored
          ? 'Final generated Clash config returned to its pre-transaction fingerprint.'
          : 'Final generated Clash config rollback could not be verified.',
      },
      rollback.runtimeApplied,
      'generated_config_rollback',
    );
    if (rollback.ok && rollback.verified && rollbackHealth.healthy) {
      txStore.update(transactionId, 'ROLLED_BACK', 'completed');
      snapshotManager.cleanup(snapshot);
      txStore.delete(transactionId);
      getWorkspaceManager().remove(workspace.workspaceId);
      return redactValue({
        transactionId,
        state: 'ROLLED_BACK' as TransactionState,
        workspaceId: workspace.workspaceId,
        targetFile: workspace.targetFile,
        changesApplied: workspace.changes.length,
        snapshotId: snapshot.snapshotId,
        reloadAttempted: true,
        reloadSucceeded: true,
        healthCheck: rollbackHealth,
        error: {
          code: ErrorCode.HEALTH_CHECK_FAILED,
          message: `Health check failed after apply: ${health.summary}. The Adapter restored and verified the original state.`,
        },
      }) as ApplyTransactionResult;
    }
    txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
    return redactValue({
      transactionId,
      state: 'RECOVERY_REQUIRED' as TransactionState,
      workspaceId: workspace.workspaceId,
      targetFile: workspace.targetFile,
      changesApplied: workspace.changes.length,
      snapshotId: snapshot.snapshotId,
      reloadAttempted: true,
      reloadSucceeded: false,
      healthCheck: rollbackHealth,
      error: {
        code: ErrorCode.RECOVERY_REQUIRED,
        message: 'Adapter rollback could not be verified. Recovery snapshot was preserved.',
      },
    }) as ApplyTransactionResult;
  } catch (error) {
    let originalStillPresent = false;
    try {
      originalStillPresent = rawContentFingerprint(readFileSync(workspace.targetFile, 'utf8'))
        === rawContentFingerprint(workspace.originalContent);
    } catch {
      originalStillPresent = false;
    }
    if (originalStillPresent) {
      snapshotManager.cleanup(snapshot);
      txStore.delete(transactionId);
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        `Adapter rejected the workspace transaction and the original file remains intact: ${normalizeError(error)}`,
        false,
      );
    }
    txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
    return redactValue({
      transactionId,
      state: 'RECOVERY_REQUIRED' as TransactionState,
      workspaceId: workspace.workspaceId,
      targetFile: workspace.targetFile,
      changesApplied: workspace.changes.length,
      snapshotId: snapshot.snapshotId,
      reloadAttempted: true,
      reloadSucceeded: false,
      error: {
        code: ErrorCode.RECOVERY_REQUIRED,
        message: `Workspace transaction failed after persistence may have changed: ${normalizeError(error)}. Recovery snapshot was preserved.`,
      },
    }) as ApplyTransactionResult;
  }
}

// --- rollback ---

/**
 * Rollback a previously applied transaction.
 *
 * Per P1-3: only return ROLLED_BACK when verified.
 * Per P0-5: enter RECOVERY_REQUIRED when rollback fails.
 */
export async function rollbackTransaction(
  client: MihomoClient,
  params: RollbackParams & { configRoot?: string }
): Promise<RollbackResult> {
  const { transactionId, confirmed } = params;

  if (!transactionId) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'transactionId is required', false);
  }

  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Rollback requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  // Load from persistent store
  const txStore = params.configRoot ? new TransactionStore(params.configRoot) : null;
  const persistentRecord = txStore?.load(transactionId);

  if (!persistentRecord) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Transaction "${transactionId}" not found in persistent store. It may have already been completed or was never created.`,
      false
    );
  }

  // Reconstruct snapshot from persistent record
  const snapshot = {
    snapshotId: persistentRecord.snapshotId,
    transactionId,
    createdAt: persistentRecord.createdAt,
    targetFile: persistentRecord.targetFile,
    snapshotPath: persistentRecord.snapshotPath,
    originalContent: '', // Will be read from snapshot file
    originalHash: persistentRecord.snapshotHash,
    fileExisted: persistentRecord.snapshotFileExisted,
  };

  // Read snapshot content
  try {
    snapshot.originalContent = readFileSync(snapshot.snapshotPath, 'utf-8');
  } catch {
    try { txStore?.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required'); } catch { /* already unsafe */ }
    return redactValue({
      transactionId,
      state: 'RECOVERY_REQUIRED' as TransactionState,
      restored: false,
      verified: false,
      error: {
        code: ErrorCode.RECOVERY_REQUIRED,
        message: 'Snapshot file not found or unreadable. Manual recovery required.',
      },
    }) as RollbackResult;
  }

  const lock = getConfigLockForRoot(params.configRoot ?? '/tmp/clash-control-fallback');
  const snapshotManager = getSnapshotManagerForStore(txStore!);
  return lock.withRecoveryLock(`rollback_${transactionId}`, async () => {
    try {
      // Verify snapshot integrity before restore (P1-2)
      if (!snapshotManager.verifyIntegrity(snapshot)) {
        txStore!.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
        return redactValue({
          transactionId,
          state: 'RECOVERY_REQUIRED' as TransactionState,
          restored: false,
          verified: false,
          error: {
            code: ErrorCode.RECOVERY_REQUIRED,
            message: 'Snapshot integrity verification failed. Manual recovery required.',
          },
        }) as RollbackResult;
      }

      // Restore the original file content (P0-8: atomic write)
      await atomicWriteFile(snapshot.targetFile, snapshot.originalContent);

      // P0-7: Profile owner transactions must NEVER call Mihomo reload.
      // The targetFile is a profile owner file (merge/override/rules/profiles.yaml),
      // NOT the generated clash-verge.yaml. Mihomo reload is irrelevant and harmful.
      if (persistentRecord.transactionKind === 'profile-owner') {
        // Verify by hash only (no Mihomo reload, no health check)
        let verified = false;
        try {
          const restoredContent = readFileSync(snapshot.targetFile, 'utf-8');
          const restoredHash = TransactionStore.contentHash(restoredContent);
          verified = restoredHash === snapshot.originalHash;
        } catch {
          verified = false;
        }

        if (verified) {
          snapshotManager.cleanup(snapshot);
          txStore!.delete(transactionId);
          return redactValue({
            transactionId,
            state: 'ROLLED_BACK' as TransactionState,
            restored: true,
            verified: true,
          }) as RollbackResult;
        }

        // P0-6: Not verified -> do NOT clean up snapshot
        txStore!.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
        return redactValue({
          transactionId,
          state: 'RECOVERY_REQUIRED' as TransactionState,
          restored: true,
          verified: false,
          error: {
            code: ErrorCode.RECOVERY_REQUIRED,
            message: 'Profile owner file was restored but hash verification failed. Snapshot preserved. Manual intervention required.',
          },
        }) as RollbackResult;
      }

      // --- Non-profile-owner: existing Mihomo reload path ---

      // Attempt to reload Mihomo with the restored config
      let reloadOk = false;
      try {
        await client.reloadConfig(snapshot.targetFile);
        reloadOk = true;
      } catch {
        reloadOk = false;
      }

      // Verify fingerprints
      let verified = false;
      if (reloadOk) {
        try {
          const restoredContent = readFileSync(snapshot.targetFile, 'utf-8');
          const restoredConfig = yaml.parse(restoredContent);
          const restoredFp = configFingerprint(restoredConfig);
          verified = restoredFp === persistentRecord.targetFingerprint;
        } catch {
          verified = false;
        }

        // Run health checks
        if (verified) {
          const health = await runHealthChecks(client, {
            timeoutMs: 10_000,
            configFilePath: snapshot.targetFile,
            expectedConfigHash: snapshot.originalHash,
            requireNetworkChecks: false,
          });
          verified = health.healthy;
        }
      }

      // P1-3: Only return ROLLED_BACK when fully verified
      if (verified) {
        snapshotManager.cleanup(snapshot);
        txStore!.delete(transactionId);
        return redactValue({
          transactionId,
          state: 'ROLLED_BACK' as TransactionState,
          restored: true,
          verified: true,
        }) as RollbackResult;
      }

      // P1-3: Not verified -> ROLLBACK_FAILED, do NOT clean up
      txStore!.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');

      return redactValue({
        transactionId,
        state: 'RECOVERY_REQUIRED' as TransactionState,
        restored: true,
        verified: false,
        error: {
          code: ErrorCode.RECOVERY_REQUIRED,
          message: 'File was restored but verification failed. Snapshot and transaction record preserved. Manual intervention required.',
        },
      }) as RollbackResult;
    } catch (err) {
      txStore!.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
      return redactValue({
        transactionId,
        state: 'RECOVERY_REQUIRED' as TransactionState,
        restored: false,
        verified: false,
        error: {
          code: ErrorCode.RECOVERY_REQUIRED,
          message: `Rollback failed: ${normalizeError(err)}. Manual recovery required.`,
        },
      }) as RollbackResult;
    }
  });
}

/** Resume a durable PENDING_RESTART transaction after Verge was restarted. */
export async function resumeTransaction(
  client: MihomoClient,
  detection: VergeDetectionResult,
  transactionId: string
): Promise<ResumeTransactionResult> {
  if (!detection.configRoot) throw new ClashControlMcpError(ErrorCode.VERGE_NOT_DETECTED, 'Config root unavailable', false);
  const store = new TransactionStore(detection.configRoot);
  // P0-3 (第二轮): store.load() validates snapshot integrity via assertRecord.
  // If the snapshot is damaged/corrupted, load() throws RECOVERY_REQUIRED.
  // Catch this and return a structured RECOVERY_REQUIRED result instead of
  // propagating the throw, so the caller gets a clear recovery directive.
  let record;
  try {
    record = store.load(transactionId);
  } catch (err) {
    if (err instanceof ClashControlMcpError && err.code === ErrorCode.RECOVERY_REQUIRED) {
      return {
        transactionId, state: 'RECOVERY_REQUIRED' as const, verified: false,
        error: { code: ErrorCode.RECOVERY_REQUIRED, message: 'Transaction manifest or snapshot is corrupt (integrity check failed). Manual recovery required.' },
      };
    }
    throw err;
  }
  if (!record) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Pending transaction not found', false);
  }

  // P0-3 (第二轮): PREPARED 恢复状态机
  // PREPARED 状态意味着写入可能已发生但清单未推进，或写入未发生。
  // 根据目标文件 hash 分类恢复：
  //   - target hash = snapshotHash (原始) → 写入未发生或已恢复，验证后可清理
  //   - target hash = expectedConfigHash (期望) → 写入可能完成，转为 PENDING_RESTART，不得自动 COMMITTED
  //   - 两者都不匹配 → RECOVERY_REQUIRED
  //   - snapshot 损坏/缺失 → RECOVERY_REQUIRED
  if (record.state === 'PREPARED') {
    const lock = getConfigLockForRoot(detection.configRoot);
    return lock.withRecoveryLock(`resume_prepared_${transactionId}`, async () => {
      // 验证 snapshot 完整性
      if (!store.verifySnapshotIntegrity(record)) {
        try { store.update(transactionId, 'RECOVERY_REQUIRED', 'prepared_snapshot_damaged'); } catch { /* best effort */ }
        return {
          transactionId, state: 'RECOVERY_REQUIRED' as const, verified: false,
          error: { code: ErrorCode.RECOVERY_REQUIRED, message: 'PREPARED transaction snapshot is damaged or missing. Manual recovery required.' },
        };
      }

      // 读取目标文件当前 hash
      let currentHash = '';
      try { currentHash = TransactionStore.contentHash(readFileSync(record.targetFile)); } catch { /* handled below */ }

      if (currentHash === record.snapshotHash) {
        // target = original → 写入未发生或已恢复
        // 验证 snapshot 完整后安全清理
        const manager = getSnapshotManagerForStore(store);
        try {
          manager.cleanup({
            snapshotId: record.snapshotId,
            transactionId: record.transactionId,
            createdAt: record.createdAt,
            targetFile: record.targetFile,
            snapshotPath: record.snapshotPath,
            originalContent: '',
            originalHash: record.snapshotHash,
            fileExisted: record.snapshotFileExisted,
          });
          store.delete(transactionId);
        } catch { /* best effort cleanup */ }
        return {
          transactionId, state: 'RECOVERY_REQUIRED' as const, verified: false,
          error: {
            code: ErrorCode.RECOVERY_REQUIRED,
            message: 'PREPARED transaction recovered: target file is in original state (write did not occur or was restored). Snapshot and manifest cleaned up. Re-preview and re-execute if needed.',
          },
        };
      }

      if (currentHash === record.expectedConfigHash) {
        // target = expected → 写入可能完成但清单未推进
        // 转为 PENDING_RESTART，不得自动 COMMITTED
        try { store.update(transactionId, 'PENDING_RESTART', 'prepared_write_completed_manifest_not_advanced'); } catch { /* best effort */ }
        // Profile-owner 事务不自动 COMMITTED
        if (record.transactionKind === 'profile-owner') {
          return {
            transactionId, state: 'PENDING_RESTART' as const, verified: false,
            error: {
              code: ErrorCode.PENDING_RESTART,
              message: 'PREPARED transaction recovered: write appears to have completed but manifest was not advanced. Transitioned to PENDING_RESTART. Profile owner transactions require manual verification before COMMITTED.',
            },
          };
        }
        return {
          transactionId, state: 'PENDING_RESTART' as const, verified: false,
          error: {
            code: ErrorCode.PENDING_RESTART,
            message: 'PREPARED transaction recovered: write appears to have completed but manifest was not advanced. Transitioned to PENDING_RESTART. Manual verification required.',
          },
        };
      }

      // 两者都不匹配 → RECOVERY_REQUIRED
      try { store.update(transactionId, 'RECOVERY_REQUIRED', 'prepared_unknown_state'); } catch { /* best effort */ }
      return {
        transactionId, state: 'RECOVERY_REQUIRED' as const, verified: false,
        error: {
          code: ErrorCode.RECOVERY_REQUIRED,
          message: `PREPARED transaction in unknown state: target file hash (${currentHash.slice(0, 12)}...) matches neither original (${record.snapshotHash.slice(0, 12)}...) nor expected (${record.expectedConfigHash.slice(0, 12)}...). Manual recovery required.`,
        },
      };
    });
  }

  if (record.state !== 'PENDING_RESTART') {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Pending transaction not found', false);
  }
  const lock = getConfigLockForRoot(detection.configRoot);
  return lock.withRecoveryLock(`resume_${transactionId}`, async () => {
    const currentProfile = detection.activeProfile?.uid ?? null;
    if (currentProfile !== record.activeProfileAtStart) {
      store.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
      return {
        transactionId, state: 'RECOVERY_REQUIRED', verified: false,
        error: { code: ErrorCode.RECOVERY_REQUIRED, message: 'Active profile changed while the transaction was pending.' },
      };
    }
    let currentHash = '';
    try { currentHash = TransactionStore.contentHash(readFileSync(record.targetFile)); } catch { /* handled below */ }
    if (currentHash !== record.expectedConfigHash || !store.verifySnapshotIntegrity(record)) {
      store.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
      return {
        transactionId, state: 'RECOVERY_REQUIRED', verified: false,
        error: { code: ErrorCode.RECOVERY_REQUIRED, message: 'Pending transaction files failed integrity verification.' },
      };
    }

    // P0-1 (第二轮): Profile owner transactions must NEVER return COMMITTED just
    // because the owner file hash matches. File persistence ≠ GUI/generated config/
    // Mihomo runtime/OS state consistency. There is no GUI sync interface in the
    // current version, so we must:
    //   - keep snapshot and transaction manifest
    //   - return PENDING_RESTART with verified=false
    //   - NOT call Mihomo reload or health check (owner file is not a full Mihomo config)
    //   - provide clear manual verification steps
    // Only a future dedicated Profile five-state verifier can transition to COMMITTED.
    if (record.transactionKind === 'profile-owner') {
      return {
        transactionId,
        state: 'PENDING_RESTART' as const,
        verified: false,
        error: {
          code: ErrorCode.PENDING_RESTART,
          message:
            'Profile owner file persistence verified, but GUI/generated config/Mihomo runtime/OS state ' +
            'cannot be automatically verified in this version. Restart Clash Verge, then manually confirm: ' +
            '(1) GUI displays the updated profile/merge/override/rules; ' +
            '(2) generated clash-verge.yaml reflects the change; ' +
            '(3) Mihomo runtime rules/config match expectations; ' +
            '(4) system proxy/TUN/DNS/ports are correct. ' +
            'Snapshot and transaction manifest are retained until manual verification completes.',
        },
      };
    }

    const health = await runHealthChecks(client, {
      timeoutMs: 10_000,
      configFilePath: record.targetFile,
      expectedConfigHash: record.expectedConfigHash,
      requireNetworkChecks: !isTestBypass(detection),
    });
    if (!health.healthy) {
      return {
        transactionId, state: 'PENDING_RESTART', verified: false, healthCheck: health,
        error: { code: ErrorCode.PENDING_RESTART, message: 'Restart has not produced a verified healthy runtime.' },
      };
    }
    if (record.settingMetadata) {
      return {
        transactionId,
        state: 'PENDING_RESTART',
        verified: false,
        healthCheck: health,
        error: {
          code: ErrorCode.PENDING_RESTART,
          message: 'Setting transaction is healthy, but GUI and setting-specific observed state still require real desktop verification.',
        },
      };
    }
    const manager = getSnapshotManagerForStore(store);
    manager.cleanup({
      snapshotId: record.snapshotId,
      transactionId: record.transactionId,
      createdAt: record.createdAt,
      targetFile: record.targetFile,
      snapshotPath: record.snapshotPath,
      originalContent: '',
      originalHash: record.snapshotHash,
      fileExisted: record.snapshotFileExisted,
    });
    store.delete(transactionId);
    return { transactionId, state: 'COMMITTED', verified: true, healthCheck: health };
  });
}

// --- Helpers ---

/**
 * P0-2: Capability gate.
 *
 * Per §4.5: persistent writes require:
 * - persistentWriteSupported: true
 * - externalReloadSupported: true
 * - guiStateSyncVerified: true
 * - writeFeaturesEnabled: true
 *
 * CURRENT REALITY: All are false because we haven't done real desktop smoke test.
 * Tests bypass this by setting detection._testBypassCapabilityGate = true.
 */
function isPersistentWriteAllowed(detection: VergeDetectionResult): boolean {
  // Test bypass: when detection has a special flag, skip the gate
  const testBypass = (detection as unknown as { _testBypassCapabilityGate?: boolean })._testBypassCapabilityGate;
  if (testBypass === true) return true;

  // Production gate: all capabilities must be true
  // These are currently all false in capabilities.ts
  // This means apply_transaction will FAIL CLOSED in production
  // until real desktop smoke test verifies the reload mechanism
  return false;
}

function isTestBypass(detection: VergeDetectionResult): boolean {
  return (detection as unknown as { _testBypassCapabilityGate?: boolean })._testBypassCapabilityGate === true;
}

function failClosedResult(workspaceId: string, _detection: VergeDetectionResult): ApplyTransactionResult {
  return {
    transactionId: '',
    state: 'BLOCKED',
    workspaceId,
    targetFile: '',
    changesApplied: 0,
    snapshotId: '',
    reloadAttempted: false,
    reloadSucceeded: false,
    error: {
      code: ErrorCode.OPERATION_NOT_ALLOWED,
      message:
        'Persistent write is not available. The Verge reload mechanism has not been verified via desktop smoke test. ' +
        'Required capabilities: externalReloadSupported, guiStateSyncVerified, writeFeaturesEnabled are all false. ' +
        'Manual steps: 1) Modify the config file manually. 2) Restart Verge. 3) Verify the config is applied correctly.',
    },
  };
}

/**
 * P0-1: Assess risk level of the transaction.
 * v0.3 only allows low-risk changes.
 */
function assessTransactionRisk(ws: { changes: Array<{ change: { type: string; key?: string; section?: string } }> }): {
  level: 'low' | 'medium' | 'high';
  highRiskChanges: number;
  mediumRiskChanges: number;
  lowRiskChanges: number;
} {
  const HIGH_RISK_KEYS = new Set([
    'allow-lan', 'bind-address', 'external-controller', 'secret',
    'mixed-port', 'port', 'socks-port', 'redir-port', 'tproxy-port',
    'authentication', 'proxy-providers', 'rule-providers',
  ]);
  const MEDIUM_RISK_KEYS = new Set([
    'ipv6', 'tun', 'dns', 'sniffer', 'sniffing', 'proxy-groups',
  ]);

  let high = 0, medium = 0, low = 0;
  const ruleRemovalCount = ws.changes.filter((entry) => entry.change.type === 'rule_remove').length;

  for (const applied of ws.changes) {
    const change = applied.change;
    let risk: 'low' | 'medium' | 'high' = 'low';

    if (change.type === 'rule_remove' && ruleRemovalCount > 10) {
      risk = 'high';
    } else if (change.type === 'set' && change.key) {
      if (HIGH_RISK_KEYS.has(change.key)) risk = 'high';
      else if (MEDIUM_RISK_KEYS.has(change.key)) risk = 'medium';
    } else if (change.type === 'merge_section' && change.section) {
      if (change.section === 'tun') risk = 'high';
      else if (MEDIUM_RISK_KEYS.has(change.section)) risk = 'medium';
    }

    if (risk === 'high') high++;
    else if (risk === 'medium') medium++;
    else low++;
  }

  return {
    level: high > 0 ? 'high' : medium > 0 ? 'medium' : 'low',
    highRiskChanges: high,
    mediumRiskChanges: medium,
    lowRiskChanges: low,
  };
}

function hasUnsupportedYamlFeatures(content: string): boolean {
  return /(^|\s)#/m.test(content) || /(^|\s)[&*][A-Za-z0-9_-]+/m.test(content) || /(^|\s)<<\s*:/m.test(content) || /(^|\s)![A-Za-z0-9_-]+/m.test(content);
}

// --- Exports for testing ---

export function getConfigLock(): ConfigLock {
  return lastConfigLock ?? new ConfigLock();
}

export function getSnapshotManager(): SnapshotManager {
  if (!lastSnapshotManager) throw new Error('Snapshot manager has not been initialized');
  return lastSnapshotManager;
}
