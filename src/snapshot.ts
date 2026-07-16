/**
 * Snapshot Manager - File backup and restore for config transactions.
 *
 * Per v2.3.1 §10.1:
 *   SNAPSHOTTING -> APPLYING
 *   Failure: -> ROLLING_BACK -> RELOADING -> ROLLED_BACK
 *
 * Per v2.3.1 §10.2:
 *   apply_transaction must complete snapshot, write, reload, health check,
 *   rollback and re-verification locally, not relying on Agent's next call.
 *
 * Per v0.3-B 整改 P1-2:
 *   - Snapshot must have integrity hash, verified before restore.
 *   - Minimum permissions (0600) on snapshot files.
 *   - Do NOT clean up if restore is unverified.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, rmSync, copyFileSync, chmodSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { ErrorCode, ClashControlMcpError } from './errors.js';
import { atomicWriteFile } from './atomic-write.js';

export interface Snapshot {
  snapshotId: string;
  transactionId: string;
  createdAt: number;
  targetFile: string;
  snapshotPath: string;
  originalContent: string;
  originalHash: string;
  fileExisted: boolean;
}

export class SnapshotManager {
  private readonly snapshotDir: string;

  constructor(snapshotDirectory: string) {
    this.snapshotDir = resolve(snapshotDirectory);
    mkdirSync(this.snapshotDir, { recursive: true, mode: 0o700 });
    chmodSync(this.snapshotDir, 0o700);
  }

  /**
   * Create a snapshot of the target file before applying changes.
   * Copies the file content to a temp location with integrity hash.
   */
  create(transactionId: string, targetFile: string): Snapshot {
    const now = Date.now();
    const snapshotId = `snap_${now}_${randomBytes(8).toString('hex')}`;
    const snapshotPath = join(this.snapshotDir, `${snapshotId}.bak`);

    let originalContent = '';
    let fileExisted = false;

    if (existsSync(targetFile)) {
      originalContent = readFileSync(targetFile, 'utf-8');
      fileExisted = true;
      copyFileSync(targetFile, snapshotPath);
    } else {
      writeFileSync(snapshotPath, '', 'utf-8');
    }

    // Set minimum permissions on snapshot file (0600 - owner read/write only)
    chmodSync(snapshotPath, 0o600);

    const originalHash = createHash('sha256').update(originalContent).digest('hex');

    const snapshot: Snapshot = {
      snapshotId,
      transactionId,
      createdAt: now,
      targetFile,
      snapshotPath,
      originalContent,
      originalHash,
      fileExisted,
    };

    return snapshot;
  }

  /**
   * Verify snapshot integrity by comparing stored hash with actual file hash.
   * Per P1-2: must verify before restore.
   */
  verifyIntegrity(snapshot: Snapshot): boolean {
    if (!existsSync(snapshot.snapshotPath)) return false;
    try {
      const content = readFileSync(snapshot.snapshotPath, 'utf-8');
      const actualHash = createHash('sha256').update(content).digest('hex');
      return actualHash === snapshot.originalHash;
    } catch {
      return false;
    }
  }

  /**
   * Restore a file from a snapshot.
   * Used during rollback when a transaction fails.
   *
   * Per §10.2: rollback must complete locally.
   * Per P1-2: verify integrity before restore.
   * Per P1-3: do NOT clean up if restore is unverified.
   */
  async restore(snapshot: Snapshot): Promise<void> {
    // Verify integrity before restoring
    if (!this.verifyIntegrity(snapshot)) {
      throw new ClashControlMcpError(
        ErrorCode.ROLLBACK_FAILED,
        'Snapshot integrity verification failed - cannot safely restore',
        false
      );
    }

    if (snapshot.fileExisted) {
      await atomicWriteFile(snapshot.targetFile, snapshot.originalContent);
    } else {
      // Original file didn't exist - remove the file we created
      if (existsSync(snapshot.targetFile)) {
        rmSync(snapshot.targetFile);
      }
    }
  }

  /**
   * Delete a snapshot after it's no longer needed.
   * Per P1-3: only call after successful verification, never on unverified restore.
   */
  cleanup(snapshot: Snapshot): void {
    if (existsSync(snapshot.snapshotPath)) {
      rmSync(snapshot.snapshotPath, { force: true });
    }
  }

  /**
   * Get the snapshot directory path (for testing).
   */
  get snapshotDirectory(): string {
    return this.snapshotDir;
  }
}
