import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { TransactionStore, type PersistentTransactionRecord } from '../src/transaction-store.js';
import { ConfigLock } from '../src/config-lock.js';
import { atomicWriteFile } from '../src/atomic-write.js';
import { runHealthChecks } from '../src/health-check.js';
import { buildCapabilities } from '../src/capabilities.js';
import { createWorkspace, previewChange, validateChange, getWorkspaceManager } from '../src/tools/config-workspace.js';
import { applyTransaction } from '../src/tools/config-transaction.js';
import { getRecoveryStatus } from '../src/tools/recovery.js';
import type { MihomoClient } from '../src/mihomo-client.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'ccm-tx-safety-'));
  roots.push(root);
  return root;
}

function validRecord(store: TransactionStore, root: string, state: PersistentTransactionRecord['state']): PersistentTransactionRecord {
  const targetFile = join(root, 'profiles', 'merge.yaml');
  mkdirSync(join(root, 'profiles'), { recursive: true });
  writeFileSync(targetFile, 'mode: rule\n');
  const snapshotPath = join(store.snapshotDirectory, 'snap_test.bak');
  writeFileSync(snapshotPath, 'mode: rule\n', { mode: 0o600 });
  const hash = TransactionStore.contentHash('mode: rule\n');
  return {
    transactionId: `tx_${state.toLowerCase()}`,
    state,
    createdAt: Date.now(), updatedAt: Date.now(), nextAction: 'manual_recovery_required',
    activeProfileAtStart: 'profile', targetFile, targetOwner: 'verge_merge',
    profileFingerprint: '', targetFingerprint: '', generatedConfigFingerprint: '', rulesetFingerprint: '',
    expectedConfigHash: hash, snapshotId: 'snap_test', snapshotPath, snapshotHash: hash,
    snapshotFileExisted: true, changesSummary: [],
  };
}

describe('durable transaction safety regressions', () => {
  it('reports persisted pending transactions through capabilities', () => {
    const root = tempRoot();
    const store = new TransactionStore(root);
    store.save(validRecord(store, root, 'PENDING_RESTART'));
    const detection = {
      detected: true, configRoot: root, appVersion: '2.5.1', minimumSupportedVersion: '2.0.0',
      testedVersions: ['2.5.1'], compatibility: 'tested', profilesYaml: {}, privilegedServiceInstalled: false,
    } as unknown as VergeDetectionResult;
    const capabilities = buildCapabilities(detection, null, null, false);
    expect(capabilities.pendingTransactions).toHaveLength(1);
    expect(capabilities.pendingTransactions[0].state).toBe('PENDING_RESTART');
  });

  it('reports normal, pending restart, and recovery-required states without mutation', () => {
    const root = tempRoot();
    const detection = {
      detected: true,
      configRoot: root,
    } as unknown as VergeDetectionResult;
    const store = new TransactionStore(root);

    expect(getRecoveryStatus(detection)).toMatchObject({
      mode: 'NORMAL',
      writeSuspended: false,
      pendingTransactions: [],
      manualRepairRequired: false,
    });

    store.save(validRecord(store, root, 'PENDING_RESTART'));
    expect(getRecoveryStatus(detection)).toMatchObject({
      mode: 'PENDING_RESTART',
      writeSuspended: false,
      resumableTransactionIds: ['tx_pending_restart'],
      manualRepairRequired: false,
    });

    store.delete('tx_pending_restart');
    store.save(validRecord(store, root, 'RECOVERY_REQUIRED'));
    expect(getRecoveryStatus(detection)).toMatchObject({
      mode: 'RECOVERY_REQUIRED',
      writeSuspended: true,
      manualRepairRequired: true,
    });
  });

  it('treats corrupt manifests and ROLLBACK_FAILED as recovery-required', () => {
    const root = tempRoot();
    const store = new TransactionStore(root);
    store.save(validRecord(store, root, 'ROLLBACK_FAILED'));
    expect(store.isInRecovery()).toBe(true);
    writeFileSync(join(root, '.clash-control-mcp', 'transactions', 'corrupt.json'), '{broken');
    expect(store.isInRecovery()).toBe(true);
    expect(store.getPendingTransactions().some((entry) => entry.state === 'RECOVERY_REQUIRED')).toBe(true);
  });

  it('rejects unsafe transaction IDs and manifest paths', () => {
    const root = tempRoot();
    const store = new TransactionStore(root);
    expect(() => store.load('../../outside')).toThrow();
    const record = validRecord(store, root, 'PENDING_RESTART');
    record.targetFile = join(root, '..', 'outside.yaml');
    expect(() => store.save(record)).toThrow();
  });

  it('uses owner-only permissions for durable recovery assets', () => {
    const root = tempRoot();
    const store = new TransactionStore(root);
    const record = validRecord(store, root, 'PENDING_RESTART');
    store.save(record);
    expect(statSync(join(root, '.clash-control-mcp')).mode & 0o777).toBe(0o700);
    expect(statSync(record.snapshotPath).mode & 0o777).toBe(0o600);
    const manifest = join(root, '.clash-control-mcp', 'transactions', `${record.transactionId}.json`);
    expect(statSync(manifest).mode & 0o777).toBe(0o600);
  });

  it('does not remove an unreadable lock and isolates roots', () => {
    const first = tempRoot();
    const second = tempRoot();
    const lockA = new ConfigLock(first);
    const lockB = new ConfigLock(first);
    lockA.acquire('tx_first');
    expect(() => lockB.acquire('tx_second')).toThrow();
    lockA.release();

    const badLock = join(second, '.clash-control-mcp', 'config.lock');
    mkdirSync(join(second, '.clash-control-mcp'), { recursive: true });
    writeFileSync(badLock, '{broken');
    expect(() => new ConfigLock(second).acquire('tx_safe')).toThrow();
    expect(readFileSync(badLock, 'utf8')).toBe('{broken');
  });

  it('keeps the original file when atomic YAML validation fails', async () => {
    const root = tempRoot();
    const target = join(root, 'config.yaml');
    writeFileSync(target, 'mode: rule\n');
    await expect(atomicWriteFile(target, 'invalid: [yaml')).rejects.toThrow();
    expect(readFileSync(target, 'utf8')).toBe('mode: rule\n');
  });

  it('refuses lossy rewrites when YAML comments are present', async () => {
    const root = tempRoot();
    mkdirSync(join(root, 'profiles'), { recursive: true });
    const mergePath = join(root, 'profiles', 'merge.yaml');
    const profilePath = join(root, 'profiles', 'profile.yaml');
    const content = '# keep this comment\nmode: rule\nunified-delay: false\n';
    writeFileSync(mergePath, content);
    writeFileSync(profilePath, content);
    const detection = {
      detected: true, configRoot: root, activeProfile: { uid: 'profile', option: { merge: 'merge' } },
      activeProfilePath: profilePath, generatedConfigPath: null, _testBypassCapabilityGate: true,
    } as unknown as VergeDetectionResult;
    const workspace = createWorkspace(detection);
    previewChange({ workspaceId: workspace.workspaceId, changes: [{ type: 'set', key: 'unified-delay', value: true }] });
    validateChange(detection, { workspaceId: workspace.workspaceId });
    const client = {} as MihomoClient;
    await expect(applyTransaction(client, detection, { workspaceId: workspace.workspaceId, confirmed: true })).rejects.toThrow();
    expect(readFileSync(mergePath, 'utf8')).toBe(content);
  });

  it('cancels controller health requests at the total deadline', async () => {
    const client = {
      getVersion: ({ signal }: { signal?: AbortSignal }) => new Promise((_resolve, reject) => {
        signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      }),
    } as unknown as MihomoClient;
    const started = Date.now();
    const result = await runHealthChecks(client, { timeoutMs: 50 });
    expect(Date.now() - started).toBeLessThan(500);
    expect(result.healthy).toBe(false);
  });

  it('reloads twice and verifies after automatic rollback', async () => {
    const root = tempRoot();
    mkdirSync(join(root, 'profiles'), { recursive: true });
    const mergePath = join(root, 'profiles', 'merge.yaml');
    const profilePath = join(root, 'profiles', 'profile.yaml');
    const original = 'mode: rule\nunified-delay: false\nrules:\n  - MATCH,DIRECT\n';
    writeFileSync(mergePath, original);
    writeFileSync(profilePath, original);
    const detection = {
      detected: true, configRoot: root, activeProfile: { uid: 'profile', option: { merge: 'merge' } },
      activeProfilePath: profilePath, generatedConfigPath: null, _testBypassCapabilityGate: true,
    } as unknown as VergeDetectionResult;
    const workspace = createWorkspace(detection);
    previewChange({ workspaceId: workspace.workspaceId, changes: [{ type: 'set', key: 'unified-delay', value: true }] });
    validateChange(detection, { workspaceId: workspace.workspaceId });
    let reloads = 0;
    let healthRuns = 0;
    const portServer = createServer();
    await new Promise<void>((resolve) => portServer.listen(0, '127.0.0.1', resolve));
    const address = portServer.address();
    if (!address || typeof address === 'string') throw new Error('port probe server unavailable');
    const client = {
      reloadConfig: async () => { reloads++; },
      getVersion: async () => {
        healthRuns++;
        if (healthRuns === 1) throw new Error('post-apply unhealthy');
        return { version: 'mock' };
      },
      getProxies: async () => ({ proxies: { Proxy: { type: 'Selector' } } }),
      getConfigs: async () => ({ mode: 'rule', 'mixed-port': address.port }),
    } as unknown as MihomoClient;
    try {
      const result = await applyTransaction(client, detection, { workspaceId: workspace.workspaceId, confirmed: true });
      expect(result.state).toBe('ROLLED_BACK');
      expect(reloads).toBe(2);
      expect(readFileSync(mergePath, 'utf8')).toBe(original);
      expect(() => getWorkspaceManager().get(workspace.workspaceId)).toThrow();
    } finally {
      await new Promise<void>((resolve) => portServer.close(() => resolve()));
    }
  });
});
