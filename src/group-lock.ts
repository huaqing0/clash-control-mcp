/**
 * Group Lock - Per-group in-process mutex for proxy switching.
 *
 * Per v2.3.1 §11.1:
 *   | 节点切换 | 每 group 锁 |
 *
 * Per v2.3.1 §11.2: activity during a transaction returns TRANSACTION_BUSY.
 * For v0.2, only in-process mutex is needed (no cross-process file lock yet;
 * that's v0.3+ when config transactions are introduced).
 *
 * Locking is per-group: switching group A does not block switching group B.
 * Delay tests do NOT hold any lock (per §11.1: 延迟测试 无全局锁).
 *
 * If a second switch request arrives for the same group while one is in
 * progress, it immediately returns TRANSACTION_BUSY (no queue, no merge).
 */

import { ErrorCode, ClashControlMcpError } from './errors.js';

export class GroupLock {
  private readonly busy = new Map<string, string>();

  /**
   * Try to acquire a lock for the given group.
   * Returns immediately if the group is already locked (TRANSACTION_BUSY).
   * Does NOT queue or wait.
   */
  acquire(groupName: string): string {
    if (this.busy.has(groupName)) {
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_BUSY,
        `Proxy group "${groupName}" is currently being switched. Wait for the current operation to complete.`,
        true
      );
    }
    const txId = `tx_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    this.busy.set(groupName, txId);
    return txId;
  }

  /**
   * Release the lock for the given group.
   * Safe to call even if not locked (no-op).
   */
  release(groupName: string): void {
    this.busy.delete(groupName);
  }

  /**
   * Check if a group is currently locked.
   */
  isLocked(groupName: string): boolean {
    return this.busy.has(groupName);
  }

  /**
   * Execute a function while holding the group lock.
   * Automatically releases on success or error.
   */
  async withLock<T>(groupName: string, fn: () => Promise<T>): Promise<T> {
    const txId = this.acquire(groupName);
    try {
      return await fn();
    } finally {
      this.release(groupName);
    }
  }

  /**
   * Get the number of currently locked groups (for testing/diagnostics).
   */
  get lockedCount(): number {
    return this.busy.size;
  }

  /**
   * Get list of locked group names (for testing/diagnostics).
   */
  get lockedGroupNames(): string[] {
    return Array.from(this.busy.keys());
  }
}
