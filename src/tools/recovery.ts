/** Read-only recovery state inspection. */

import type { VergeDetectionResult } from '../verge-detector.js';
import { TransactionStore, type PendingTransactionInfo } from '../transaction-store.js';
import { ErrorCode, ClashControlMcpError } from '../errors.js';

export interface RecoveryStatusResult {
  mode: 'NORMAL' | 'PENDING_RESTART' | 'RECOVERY_REQUIRED';
  writeSuspended: boolean;
  pendingTransactions: PendingTransactionInfo[];
  resumableTransactionIds: string[];
  rollbackTransactionIds: string[];
  manualRepairRequired: boolean;
}

/**
 * Report durable recovery state without mutating manifests or snapshots.
 * The result deliberately exposes only transaction IDs and state metadata;
 * target paths, snapshot paths and configuration contents remain private.
 */
export function getRecoveryStatus(detection: VergeDetectionResult): RecoveryStatusResult {
  if (!detection.detected || !detection.configRoot) {
    throw new ClashControlMcpError(
      ErrorCode.VERGE_NOT_DETECTED,
      'Clash Verge configuration root is unavailable',
      false,
    );
  }

  const store = new TransactionStore(detection.configRoot, false);
  const pendingTransactions = store.getPendingTransactions();
  const manualRepairRequired = store.isInRecovery();
  const mode = manualRepairRequired
    ? 'RECOVERY_REQUIRED'
    : pendingTransactions.some((transaction) => transaction.state === 'PENDING_RESTART')
      ? 'PENDING_RESTART'
      : 'NORMAL';

  return {
    mode,
    writeSuspended: manualRepairRequired,
    pendingTransactions,
    resumableTransactionIds: pendingTransactions
      .filter((transaction) => transaction.resumeAvailable)
      .map((transaction) => transaction.transactionId),
    rollbackTransactionIds: pendingTransactions
      .filter((transaction) => transaction.state !== 'RECOVERY_REQUIRED' || !transaction.transactionId.startsWith('tx_corrupt_'))
      .map((transaction) => transaction.transactionId),
    manualRepairRequired,
  };
}
