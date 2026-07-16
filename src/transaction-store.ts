/** Durable, fail-closed transaction manifest store. */
import {
  chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync,
  readFileSync, readdirSync, realpathSync, renameSync, unlinkSync, writeSync,
} from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { ErrorCode, ClashControlMcpError } from './errors.js';

export type PersistentTransactionState =
  | 'PREPARED' | 'PENDING_RESTART' | 'COMMITTED' | 'ROLLED_BACK'
  | 'ROLLBACK_FAILED' | 'RECOVERY_REQUIRED';

export interface PersistentTransactionRecord {
  transactionId: string;
  state: PersistentTransactionState;
  createdAt: number;
  updatedAt: number;
  nextAction: string;
  activeProfileAtStart: string | null;
  targetFile: string;
  targetOwner: string;
  profileFingerprint: string;
  targetFingerprint: string;
  generatedConfigFingerprint: string;
  rulesetFingerprint: string;
  expectedConfigHash: string;
  snapshotId: string;
  snapshotPath: string;
  snapshotHash: string;
  snapshotFileExisted: boolean;
  changesSummary: string[];
  settingMetadata?: {
    setting: string;
    desiredState: unknown;
    runtimeKey: string;
    category: 'non_system' | 'system';
  };
  /** v0.5-B P0-7: Transaction kind — distinguishes Mihomo config, Verge settings, and Profile owner transactions. */
  transactionKind?: 'mihomo-config' | 'verge-settings' | 'profile-owner';
  /** v0.5-B P1-4: Target Profile UID (the profile being modified), distinct from activeProfileAtStart. */
  targetProfileUid?: string;
  /** v0.5-B P0-3: Active Profile UID at preview time, for drift detection. */
  activeProfileAtPreview?: string;
  /** v0.5-B P1-4: Owner UID for Profile owner transactions. */
  ownerUid?: string;
  /** v0.5-B P1-4: Owner kind for Profile owner transactions. */
  ownerKind?: 'merge' | 'override-yaml' | 'override-script' | 'rules' | 'profiles-yaml';
  /** v0.5-B P1-4: True if rulesetFingerprint is meaningful (Rules transactions only). */
  hasRuleset?: boolean;
}

export interface PendingTransactionInfo {
  transactionId: string;
  state: PersistentTransactionState;
  nextAction: string;
  resumeAvailable: boolean;
  resumeRecommended: boolean;
}

const TRANSACTION_ID = /^tx_[A-Za-z0-9_-]{1,120}$/;
const HASH = /^[a-f0-9]{64}$/;
const STATES = new Set<PersistentTransactionState>([
  'PREPARED', 'PENDING_RESTART', 'COMMITTED', 'ROLLED_BACK', 'ROLLBACK_FAILED', 'RECOVERY_REQUIRED',
]);

export class TransactionStore {
  private readonly configRoot: string;
  private readonly controlDir: string;
  private readonly storeDir: string;
  readonly snapshotDirectory: string;

  constructor(configRoot: string, create = true) {
    this.configRoot = resolve(configRoot);
    this.controlDir = join(this.configRoot, '.clash-control-mcp');
    this.storeDir = join(this.controlDir, 'transactions');
    this.snapshotDirectory = join(this.controlDir, 'snapshots');
    if (create) {
      for (const directory of [this.controlDir, this.storeDir, this.snapshotDirectory]) {
        mkdirSync(directory, { recursive: true, mode: 0o700 });
        chmodSync(directory, 0o700);
      }
    }
  }

  save(record: PersistentTransactionRecord): void {
    this.assertRecord(record);
    const filePath = this.recordPath(record.transactionId);
    const tempPath = `${filePath}.tmp.${randomBytes(8).toString('hex')}`;
    const bytes = Buffer.from(JSON.stringify(record, null, 2), 'utf8');
    let fd: number | null = null;
    try {
      fd = openSync(tempPath, 'wx', 0o600);
      let offset = 0;
      while (offset < bytes.length) offset += writeSync(fd, bytes, offset, bytes.length - offset);
      fsyncSync(fd);
      closeSync(fd);
      fd = null;
      // Complete all permission work before publishing the manifest. After the
      // rename succeeds there must be no required fallible step that can make
      // save() throw while a durable final-path manifest already exists.
      chmodSync(tempPath, 0o600);
      renameSync(tempPath, filePath);
    } catch (error) {
      if (fd !== null) try { closeSync(fd); } catch { /* best effort */ }
      if (existsSync(tempPath)) try { unlinkSync(tempPath); } catch { /* best effort */ }
      throw error;
    }
  }

  update(transactionId: string, state: PersistentTransactionState, nextAction?: string): void {
    const record = this.load(transactionId);
    if (!record) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Transaction not found', false);
    record.state = state;
    record.updatedAt = Date.now();
    if (nextAction) record.nextAction = nextAction;
    this.save(record);
  }

  load(transactionId: string): PersistentTransactionRecord | null {
    this.assertTransactionId(transactionId);
    const filePath = this.recordPath(transactionId);
    if (!existsSync(filePath)) return null;
    try {
      const record = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
      this.assertRecord(record);
      return record;
    } catch {
      throw new ClashControlMcpError(ErrorCode.RECOVERY_REQUIRED, 'Transaction manifest is corrupt or unsafe', false);
    }
  }

  delete(transactionId: string): void {
    this.assertTransactionId(transactionId);
    const filePath = this.recordPath(transactionId);
    if (existsSync(filePath)) unlinkSync(filePath);
  }

  scanPending(): PersistentTransactionRecord[] {
    if (!existsSync(this.storeDir)) return [];
    const records: PersistentTransactionRecord[] = [];
    for (const file of readdirSync(this.storeDir).filter((name) => name.endsWith('.json'))) {
      try {
        const record = JSON.parse(readFileSync(join(this.storeDir, file), 'utf8')) as unknown;
        this.assertRecord(record);
        if (this.isBlockingState(record.state)) records.push(record);
      } catch {
        // Corruption is represented by getPendingTransactions/isInRecovery.
      }
    }
    return records;
  }

  getPendingTransactions(): PendingTransactionInfo[] {
    const pending = this.scanPending().map((record) => ({
      transactionId: record.transactionId,
      state: record.state,
      nextAction: record.nextAction,
      resumeAvailable: record.state === 'PENDING_RESTART',
      resumeRecommended: record.state === 'PENDING_RESTART',
    }));
    for (const file of this.corruptManifestFiles()) {
      pending.push({
        transactionId: `tx_corrupt_${createHash('sha256').update(file).digest('hex').slice(0, 12)}`,
        state: 'RECOVERY_REQUIRED',
        nextAction: 'repair_or_remove_corrupt_transaction_manifest',
        resumeAvailable: false,
        resumeRecommended: false,
      });
    }
    return pending;
  }

  isInRecovery(): boolean {
    return this.corruptManifestFiles().length > 0 || this.scanPending().some((record) =>
      record.state === 'ROLLBACK_FAILED' || record.state === 'RECOVERY_REQUIRED'
    );
  }

  verifySnapshotIntegrity(record: PersistentTransactionRecord): boolean {
    try {
      const content = readFileSync(record.snapshotPath);
      return TransactionStore.contentHash(content) === record.snapshotHash;
    } catch {
      return false;
    }
  }

  static contentHash(content: string | Buffer): string {
    return createHash('sha256').update(content).digest('hex');
  }

  private corruptManifestFiles(): string[] {
    if (!existsSync(this.storeDir)) return [];
    return readdirSync(this.storeDir).filter((name) => name.endsWith('.json')).filter((file) => {
      try {
        this.assertRecord(JSON.parse(readFileSync(join(this.storeDir, file), 'utf8')) as unknown);
        return false;
      } catch {
        return true;
      }
    });
  }

  private isBlockingState(state: PersistentTransactionState): boolean {
    return state === 'PREPARED' || state === 'PENDING_RESTART' || state === 'ROLLBACK_FAILED' || state === 'RECOVERY_REQUIRED';
  }

  private assertRecord(value: unknown): asserts value is PersistentTransactionRecord {
    if (!value || typeof value !== 'object') throw new Error('invalid manifest');
    const record = value as Partial<PersistentTransactionRecord>;
    this.assertTransactionId(record.transactionId);
    if (!record.state || !STATES.has(record.state)) throw new Error('invalid state');
    if (typeof record.createdAt !== 'number' || typeof record.updatedAt !== 'number') throw new Error('invalid timestamps');
    if (typeof record.nextAction !== 'string' || typeof record.targetOwner !== 'string') throw new Error('invalid metadata');
    if (typeof record.targetFile !== 'string' || !this.isWithin(this.configRoot, record.targetFile)) throw new Error('unsafe target');
    if (typeof record.snapshotPath !== 'string' || !this.isWithin(this.snapshotDirectory, record.snapshotPath)) throw new Error('unsafe snapshot');
    if (typeof record.snapshotId !== 'string' || !record.snapshotId.startsWith('snap_')) throw new Error('invalid snapshot id');
    if (!record.snapshotHash || !HASH.test(record.snapshotHash)) throw new Error('invalid snapshot hash');
    if (!record.expectedConfigHash || !HASH.test(record.expectedConfigHash)) throw new Error('invalid config hash');
    if (typeof record.snapshotFileExisted !== 'boolean' || !Array.isArray(record.changesSummary)) throw new Error('invalid snapshot metadata');
    if (record.settingMetadata !== undefined) {
      const metadata = record.settingMetadata;
      if (!metadata || typeof metadata !== 'object' || typeof metadata.setting !== 'string' ||
          typeof metadata.runtimeKey !== 'string' ||
          (metadata.category !== 'non_system' && metadata.category !== 'system')) {
        throw new Error('invalid setting metadata');
      }
    }
    if (!existsSync(record.snapshotPath) || TransactionStore.contentHash(readFileSync(record.snapshotPath)) !== record.snapshotHash) {
      throw new Error('snapshot integrity mismatch');
    }
  }

  private assertTransactionId(id: unknown): asserts id is string {
    if (typeof id !== 'string' || !TRANSACTION_ID.test(id)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Invalid transaction ID', false);
    }
  }

  private recordPath(transactionId: string): string {
    this.assertTransactionId(transactionId);
    return join(this.storeDir, `${transactionId}.json`);
  }

  private isWithin(root: string, candidate: string): boolean {
    const resolvedRoot = resolve(root);
    const resolvedCandidate = resolve(candidate);
    const canonicalRoot = existsSync(resolvedRoot) ? realpathSync(resolvedRoot) : resolvedRoot;
    const canonicalCandidate = existsSync(resolvedCandidate) ? realpathSync(resolvedCandidate) : resolvedCandidate;
    const rel = relative(canonicalRoot, canonicalCandidate);
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
  }
}
