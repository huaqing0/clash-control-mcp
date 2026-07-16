import { homedir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const stubs = vi.hoisted(() => ({
  assertClashVergeStopped: vi.fn(),
  findLatestOfficialBackupManifest: vi.fn(),
  launchClashVergeAndWait: vi.fn(),
  quitClashVergeGracefully: vi.fn(),
  readActiveProfileSnapshot: vi.fn(),
  recoverInterruptedAppTransactions: vi.fn(),
  resolveController: vi.fn(),
  restoreOfficialApp: vi.fn(),
  verifyControllerReadOnly: vi.fn(),
  verifyControllerNetworkReadOnly: vi.fn(),
  writePrivateJsonAtomic: vi.fn(),
  hashAppBundle: vi.fn(),
  listAcceptanceJournals: vi.fn(),
  readActiveAcceptanceJournal: vi.fn(),
  recoverAcceptanceJournal: vi.fn(),
  updateAcceptanceJournal: vi.fn(),
}));

vi.mock('../scripts/adapter-install-lib.mjs', () => ({
  BACKUPS_DIR: '/private/tmp/clash-control-runtime-tests/backups',
  CREDENTIALS_PATH: '/private/tmp/clash-control-runtime-tests/credentials.json',
  STAGING_DIR: '/private/tmp/clash-control-runtime-tests/staging',
  assertClashVergeStopped: stubs.assertClashVergeStopped,
  findLatestOfficialBackupManifest: stubs.findLatestOfficialBackupManifest,
  launchClashVergeAndWait: stubs.launchClashVergeAndWait,
  quitClashVergeGracefully: stubs.quitClashVergeGracefully,
  readActiveProfileSnapshot: stubs.readActiveProfileSnapshot,
  recoverInterruptedAppTransactions: stubs.recoverInterruptedAppTransactions,
  resolveController: stubs.resolveController,
  restoreOfficialApp: stubs.restoreOfficialApp,
  verifyControllerReadOnly: stubs.verifyControllerReadOnly,
  verifyControllerNetworkReadOnly: stubs.verifyControllerNetworkReadOnly,
  writePrivateJsonAtomic: stubs.writePrivateJsonAtomic,
}));

vi.mock('../scripts/adapter-app-transaction.mjs', () => ({
  hashAppBundle: stubs.hashAppBundle,
}));

vi.mock('../scripts/adapter-acceptance.mjs', () => ({
  listAcceptanceJournals: stubs.listAcceptanceJournals,
  readActiveAcceptanceJournal: stubs.readActiveAcceptanceJournal,
  recoverAcceptanceJournal: stubs.recoverAcceptanceJournal,
  updateAcceptanceJournal: stubs.updateAcceptanceJournal,
}));

import {
  ACCEPTANCE_ASSETS_ROOT,
  ACCEPTANCE_ROOT,
  FIXED_CLASH_VERGE_APP,
  acceptanceConstraints,
  allowedAcceptanceClientPaths,
  commitVerifiedAcceptanceLineage,
  findLinkedAcceptanceLineage,
  loadActiveAcceptance,
  loadVerifiedInstalledAcceptance,
  recoverAcceptanceEnvironment,
} from '../scripts/adapter-acceptance-runtime.mjs';

const BEFORE_HASH = '1'.repeat(64);
const AFTER_HASH = '2'.repeat(64);
const OPERATION_ID = 'accept-runtime-test-0001';
const JOURNAL_PATH = join(ACCEPTANCE_ROOT, 'active.acceptance.json');
const CODEX_PATH = join(homedir(), '.codex', 'config.toml');
const ZCODE_PATH = join(homedir(), '.zcode', 'cli', 'config.json');

function makeJournal(operationType: 'install' | 'upgrade' | 'uninstall' = 'upgrade') {
  return {
    operationId: OPERATION_ID,
    operationType,
    state: 'PENDING_RESTART',
    targetApp: FIXED_CLASH_VERGE_APP,
    backupRoot: join(ACCEPTANCE_ASSETS_ROOT, OPERATION_ID),
    app: {
      before: {
        exists: true,
        hash: BEFORE_HASH,
        backupPath: join(ACCEPTANCE_ASSETS_ROOT, OPERATION_ID, 'app-before', 'Clash Verge.app'),
      },
      after: { exists: true, hash: AFTER_HASH },
    },
    clients: [
      {
        name: 'codex',
        path: CODEX_PATH,
        before: { exists: false, hash: null, backupPath: null },
        after: { exists: true, hash: '3'.repeat(64) },
      },
    ],
    expectedRuntime: {
      protocolVersion: 'v1',
      vergeVersion: '2.5.1',
      adapterBuildId: 'qa-build-001',
      installationId: '12345678-1234-4234-8234-123456789abc',
      activeProfileUid: 'profile-local-001',
      activeProfileUidVerified: true,
      requiredCapabilities: ['profiles.activate', 'profiles.inspect'],
    },
  };
}

function makeRecord(operationType: 'install' | 'upgrade' | 'uninstall' = 'upgrade') {
  const journal = makeJournal(operationType);
  return {
    journalPath: JOURNAL_PATH,
    journal,
    constraints: acceptanceConstraints(journal),
  };
}

function makeLineage(
  record: ReturnType<typeof makeRecord>,
  overrides: Record<string, unknown> = {},
): { path: string; manifest: Record<string, any> } {
  const acceptanceLink = record.journal.operationType === 'uninstall'
    ? {
      uninstallAcceptanceJournalPath: record.journalPath,
      uninstallAcceptanceOperationId: record.journal.operationId,
    }
    : {
      acceptanceJournalPath: record.journalPath,
      acceptanceOperationId: record.journal.operationId,
    };
  return {
    path: '/private/tmp/clash-control-runtime-tests/backups/lineage/backup-manifest.json',
    manifest: {
      operation: 'install',
      ...acceptanceLink,
      selectedClients: ['codex'],
      adapterBuild: { hash: AFTER_HASH },
      currentAdapterHash: record.journal.app.before.hash,
      adapterHistory: [],
      ...overrides,
    },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  stubs.quitClashVergeGracefully.mockResolvedValue(true);
  stubs.launchClashVergeAndWait.mockResolvedValue(true);
  stubs.restoreOfficialApp.mockResolvedValue({ status: 'COMMITTED' });
  stubs.hashAppBundle.mockResolvedValue(BEFORE_HASH);
  stubs.readActiveProfileSnapshot.mockResolvedValue({
    verified: true,
    uid: 'profile-local-001',
  });
  stubs.recoverInterruptedAppTransactions.mockResolvedValue([]);
  stubs.resolveController.mockResolvedValue({
    controllerUrl: 'http://127.0.0.1:9097',
    controllerSecret: 'restored-controller-secret',
  });
  stubs.verifyControllerReadOnly.mockResolvedValue(true);
  stubs.verifyControllerNetworkReadOnly.mockResolvedValue(true);
  stubs.writePrivateJsonAtomic.mockResolvedValue(undefined);
  stubs.updateAcceptanceJournal.mockResolvedValue({ state: 'RECOVERY_REQUIRED' });
});

afterEach(() => {
  vi.useRealTimers();
  delete process.env.TRAE_MCP_CONFIG;
});

describe('acceptance runtime path and client bindings', () => {
  it('binds the backup root to the operation id and rejects a substituted root', () => {
    const journal = makeJournal();
    expect(acceptanceConstraints(journal).backupRoot).toBe(
      join(ACCEPTANCE_ASSETS_ROOT, OPERATION_ID),
    );

    expect(() => acceptanceConstraints({
      ...journal,
      backupRoot: join(ACCEPTANCE_ASSETS_ROOT, 'accept-attacker-operation'),
    })).toThrow(/backup root is not bound to its operationId/);
  });

  it('loads only name/path-bound clients even when the substituted path is globally allowed', async () => {
    expect(allowedAcceptanceClientPaths()).toContain(ZCODE_PATH);
    const journal = makeJournal();
    journal.clients[0] = { ...journal.clients[0], path: ZCODE_PATH };
    stubs.readActiveAcceptanceJournal.mockResolvedValue({
      journalPath: JOURNAL_PATH,
      journal,
    });

    await expect(loadActiveAcceptance()).rejects.toThrow(
      /unexpected codex client path/,
    );
  });

  it('accepts an absolute TRAE override and rejects a relative override', () => {
    process.env.TRAE_MCP_CONFIG = '/private/tmp/clash-control-runtime-tests/trae/mcp.json';
    expect(allowedAcceptanceClientPaths()).toContain(process.env.TRAE_MCP_CONFIG);

    process.env.TRAE_MCP_CONFIG = 'relative/trae/mcp.json';
    expect(() => allowedAcceptanceClientPaths()).toThrow(/canonical absolute/);
  });

  it('keeps a journal-recorded custom TRAE path bound after the environment override disappears', async () => {
    const customTraePath = '/private/tmp/clash-control-runtime-tests/custom-trae/mcp.json';
    const journal = makeJournal();
    journal.clients[0] = {
      ...journal.clients[0],
      name: 'trae',
      path: customTraePath,
    };
    delete process.env.TRAE_MCP_CONFIG;
    stubs.readActiveAcceptanceJournal.mockResolvedValue({
      journalPath: JOURNAL_PATH,
      journal,
    });

    const active = await loadActiveAcceptance();
    expect(active?.journal.clients[0].path).toBe(customTraePath);
    expect(active?.constraints.allowedClientPaths).toContain(customTraePath);
  });

  it('loads the exact VERIFIED custom TRAE binding after restart without the override', async () => {
    const customTraePath = '/private/tmp/clash-control-runtime-tests/custom-trae/mcp.json';
    const journal = makeJournal('upgrade');
    journal.state = 'VERIFIED';
    journal.clients[0] = { ...journal.clients[0], name: 'trae', path: customTraePath };
    const archivedPath = join(ACCEPTANCE_ROOT, `acceptance-${journal.operationId}.json`);
    stubs.listAcceptanceJournals.mockResolvedValue([{ journalPath: archivedPath, journal }]);
    delete process.env.TRAE_MCP_CONFIG;

    const record = await loadVerifiedInstalledAcceptance({
      acceptanceState: 'VERIFIED',
      acceptanceJournalPath: JOURNAL_PATH,
      acceptanceOperationId: journal.operationId,
      currentAdapterHash: journal.app.after.hash,
      selectedClients: ['trae'],
    });

    expect(record.journal.clients).toEqual([
      expect.objectContaining({ name: 'trae', path: customTraePath }),
    ]);
    expect(record.constraints.allowedClientPaths).toContain(customTraePath);
  });

  it('rejects a manifest whose recorded acceptance App hash no longer matches', async () => {
    const journal = makeJournal('install');
    journal.state = 'VERIFIED';
    stubs.listAcceptanceJournals.mockResolvedValue([{ journalPath: JOURNAL_PATH, journal }]);

    await expect(loadVerifiedInstalledAcceptance({
      acceptanceState: 'VERIFIED',
      acceptanceJournalPath: JOURNAL_PATH,
      acceptanceOperationId: journal.operationId,
      currentAdapterHash: 'f'.repeat(64),
      selectedClients: ['codex'],
    })).rejects.toThrow(/App hash/);
  });
});

describe('acceptance lineage binding and commit', () => {
  it('rejects a linked manifest with a different selected-client set', async () => {
    const record = makeRecord();
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(
      makeLineage(record, { selectedClients: ['zcode'] }),
    );

    await expect(findLinkedAcceptanceLineage(record, { required: true })).rejects.toThrow(
      /client set does not match/,
    );
  });

  it('queries lineage by the exact journal path and operation id', async () => {
    const record = makeRecord('uninstall');
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(makeLineage(record));

    await findLinkedAcceptanceLineage(record, { required: true });

    expect(stubs.findLatestOfficialBackupManifest).toHaveBeenCalledWith(
      '/private/tmp/clash-control-runtime-tests/backups',
      expect.objectContaining({
        includeRestored: true,
        linkedAcceptance: {
          journalField: 'uninstallAcceptanceJournalPath',
          operationField: 'uninstallAcceptanceOperationId',
          journalPath: record.journalPath,
          operationId: record.journal.operationId,
        },
      }),
    );
  });

  it('commits an upgrade exactly once and keeps its first commit timestamp on retry', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-07-13T02:00:00.000Z'));
    const record = makeRecord('upgrade');
    const lineage = makeLineage(record);
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);

    await commitVerifiedAcceptanceLineage(record);
    const firstHistory = structuredClone(lineage.manifest.adapterHistory);
    const firstVerifiedAt = lineage.manifest.acceptanceVerifiedAt;
    const firstUpgradeAt = lineage.manifest.lastUpgradeAt;

    vi.setSystemTime(new Date('2026-07-13T03:00:00.000Z'));
    await commitVerifiedAcceptanceLineage(record);

    expect(lineage.manifest.currentAdapterHash).toBe(AFTER_HASH);
    expect(lineage.manifest.adapterHistory).toEqual(firstHistory);
    expect(lineage.manifest.adapterHistory).toHaveLength(1);
    expect(lineage.manifest.lastUpgradeAt).toBe(firstUpgradeAt);
    expect(lineage.manifest.acceptanceVerifiedAt).toBe(firstVerifiedAt);
    expect(lineage.manifest.acceptanceState).toBe('VERIFIED');
    expect(stubs.writePrivateJsonAtomic).toHaveBeenCalledTimes(2);
  });

  it('advances lastUpgradeAt from a prior upgrade to the newly accepted upgrade', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-07-13T04:00:00.000Z'));
    const record = makeRecord('upgrade');
    const priorUpgrade = {
      upgradedAt: '2026-07-12T04:00:00.000Z',
      previousHash: '4'.repeat(64),
      adapterHash: BEFORE_HASH,
      acceptanceOperationId: 'accept-runtime-prior-0001',
    };
    const lineage = makeLineage(record, {
      adapterHistory: [priorUpgrade],
      lastUpgradeAt: priorUpgrade.upgradedAt,
    });
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);

    await commitVerifiedAcceptanceLineage(record);

    const current = lineage.manifest.adapterHistory.find(
      (item: { acceptanceOperationId?: string }) => item.acceptanceOperationId === OPERATION_ID,
    );
    expect(current?.upgradedAt).toBe('2026-07-13T04:00:00.000Z');
    expect(lineage.manifest.lastUpgradeAt).toBe(current?.upgradedAt);
  });

  it('commits an uninstall lineage without claiming that an Adapter remains installed', async () => {
    const record = makeRecord('uninstall');
    const lineage = makeLineage(record, {
      adapterBuild: { hash: BEFORE_HASH },
      currentAdapterHash: BEFORE_HASH,
      uninstallAcceptanceRecoveredAt: '2026-07-12T05:00:00.000Z',
    });
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);

    await commitVerifiedAcceptanceLineage(record);

    expect(lineage.manifest.restoration).toBe('completed');
    expect(lineage.manifest.uninstallAcceptanceState).toBe('VERIFIED');
    expect(lineage.manifest.uninstalledAdapterHash).toBe(BEFORE_HASH);
    expect(lineage.manifest.currentAdapterHash).toBeUndefined();
    expect(lineage.manifest.uninstallAcceptanceRecoveredAt).toBeUndefined();
  });
});

describe('acceptance lineage recovery', () => {
  it('reconciles every inner App transaction before starting outer recovery', async () => {
    const record = makeRecord('upgrade');
    const lineage = makeLineage(record);
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);
    stubs.recoverAcceptanceJournal.mockResolvedValue({ state: 'FAILED_RECOVERED' });

    await recoverAcceptanceEnvironment({
      record,
      controller: {
        controllerUrl: 'http://127.0.0.1:9097',
        controllerSecret: 'test-only-secret',
      },
    });

    expect(stubs.recoverInterruptedAppTransactions).toHaveBeenCalledTimes(3);
    const firstOuterRecoveryCall = stubs.recoverAcceptanceJournal.mock.invocationCallOrder[0];
    for (const order of stubs.recoverInterruptedAppTransactions.mock.invocationCallOrder) {
      expect(order).toBeLessThan(firstOuterRecoveryCall);
    }
  });

  it('verifies recovery with the Controller resolved from restored recorded client paths', async () => {
    const record = makeRecord('upgrade');
    const lineage = makeLineage(record);
    const restoredController = {
      controllerUrl: 'http://127.0.0.1:19097',
      controllerSecret: 'restored-controller-secret',
    };
    const staleController = {
      controllerUrl: 'http://127.0.0.1:29097',
      controllerSecret: 'stale-controller-secret',
    };
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);
    stubs.resolveController.mockResolvedValue(restoredController);
    stubs.recoverAcceptanceJournal.mockImplementation(async (options) => {
      const verified = await options.verifyRestored({
        targetApp: record.journal.targetApp,
        expectedAppHash: record.journal.app.before.hash,
        expectedRuntime: record.journal.expectedRuntime,
      });
      return { state: 'FAILED_RECOVERED', verified };
    });

    await recoverAcceptanceEnvironment({
      record,
      controller: staleController,
      resolveControllerAfterRestore: vi.fn().mockResolvedValue(staleController),
    });

    expect(stubs.resolveController).toHaveBeenCalledWith({ codex: CODEX_PATH });
    expect(stubs.verifyControllerReadOnly).toHaveBeenCalledWith(restoredController);
    expect(stubs.verifyControllerNetworkReadOnly).toHaveBeenCalledWith(restoredController);
  });

  it('never falls back to a Controller captured before restoration', async () => {
    const record = makeRecord('upgrade');
    const staleController = {
      controllerUrl: 'http://127.0.0.1:29097',
      controllerSecret: 'stale-controller-secret',
    };
    stubs.resolveController.mockResolvedValue(null);
    const resolveAfterRestore = vi.fn().mockResolvedValue(null);
    let verified = true;
    stubs.recoverAcceptanceJournal.mockImplementation(async (options) => {
      verified = await options.verifyRestored({
        targetApp: record.journal.targetApp,
        expectedAppHash: record.journal.app.before.hash,
        expectedRuntime: record.journal.expectedRuntime,
      });
      return { state: 'FAILED_RECOVERED', verified };
    });

    await recoverAcceptanceEnvironment({
      record,
      controller: staleController,
      resolveControllerAfterRestore: resolveAfterRestore,
    });

    expect(verified).toBe(false);
    expect(stubs.resolveController).toHaveBeenCalledWith({ codex: CODEX_PATH });
    expect(resolveAfterRestore).toHaveBeenCalledOnce();
    expect(stubs.verifyControllerReadOnly).not.toHaveBeenCalledWith(staleController);
  });

  it('runs post-restore Verge discovery even when no clients were recorded', async () => {
    const record = makeRecord('install');
    record.journal.clients = [];
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(
      makeLineage(record, { selectedClients: [] }),
    );
    stubs.recoverAcceptanceJournal.mockImplementation(async (options) => {
      await options.verifyRestored({
        targetApp: record.journal.targetApp,
        expectedAppHash: record.journal.app.before.hash,
        expectedRuntime: record.journal.expectedRuntime,
      });
      return { state: 'FAILED_RECOVERED' };
    });

    await recoverAcceptanceEnvironment({ record });

    expect(stubs.resolveController).toHaveBeenCalledWith({});
  });

  it('removes a committed upgrade entry and restores prior lineage idempotently', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-07-13T05:00:00.000Z'));
    const record = makeRecord('upgrade');
    const priorUpgrade = {
      upgradedAt: '2026-07-11T05:00:00.000Z',
      previousHash: '4'.repeat(64),
      adapterHash: BEFORE_HASH,
      acceptanceOperationId: 'accept-runtime-prior-0001',
    };
    const failedUpgrade = {
      upgradedAt: '2026-07-12T05:00:00.000Z',
      previousHash: BEFORE_HASH,
      adapterHash: AFTER_HASH,
      acceptanceOperationId: OPERATION_ID,
    };
    const lineage = makeLineage(record, {
      currentAdapterHash: AFTER_HASH,
      adapterHistory: [priorUpgrade, failedUpgrade],
      lastUpgradeAt: failedUpgrade.upgradedAt,
    });
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);
    stubs.recoverAcceptanceJournal.mockImplementation(async (options) => {
      await options.stopApp();
      await options.restoreApp({
        backupApp: record.journal.app.before.backupPath,
        targetApp: record.journal.targetApp,
        expectedAfterHash: record.journal.app.after.hash,
      });
      await options.startApp({ targetApp: record.journal.targetApp });
      const verified = await options.verifyRestored({
        targetApp: record.journal.targetApp,
        expectedAppHash: record.journal.app.before.hash,
        expectedRuntime: record.journal.expectedRuntime,
      });
      return { state: 'FAILED_RECOVERED', verified };
    });

    const controller = {
      controllerUrl: 'http://127.0.0.1:9097',
      controllerSecret: 'not-persisted-by-runtime-test',
    };
    await recoverAcceptanceEnvironment({ record, controller });
    const firstRecoveredAt = lineage.manifest.acceptanceRecoveredAt;

    vi.setSystemTime(new Date('2026-07-13T06:00:00.000Z'));
    await recoverAcceptanceEnvironment({ record, controller });

    expect(lineage.manifest.currentAdapterHash).toBe(BEFORE_HASH);
    expect(lineage.manifest.adapterHistory).toEqual([priorUpgrade]);
    expect(lineage.manifest.lastUpgradeAt).toBe(priorUpgrade.upgradedAt);
    expect(lineage.manifest.acceptanceState).toBe('FAILED_RECOVERED');
    expect(lineage.manifest.acceptanceRecoveredAt).toBe(firstRecoveredAt);
    expect(stubs.writePrivateJsonAtomic).toHaveBeenCalledTimes(2);
  });

  it('rolls back a partially committed uninstall lineage to the installed Adapter', async () => {
    const record = makeRecord('uninstall');
    const lineage = makeLineage(record, {
      adapterBuild: { hash: BEFORE_HASH },
      currentAdapterHash: undefined,
      restoration: 'completed',
      restoredAt: '2026-07-13T05:00:00.000Z',
      uninstallAcceptanceState: 'VERIFIED',
      uninstallAcceptanceVerifiedAt: '2026-07-13T05:00:00.000Z',
      uninstalledAdapterHash: BEFORE_HASH,
    });
    stubs.findLatestOfficialBackupManifest.mockResolvedValue(lineage);
    stubs.recoverAcceptanceJournal.mockImplementation(async (options) => {
      const verified = await options.verifyRestored({
        targetApp: record.journal.targetApp,
        expectedAppHash: record.journal.app.before.hash,
        expectedRuntime: record.journal.expectedRuntime,
      });
      return { state: 'FAILED_RECOVERED', verified };
    });

    await recoverAcceptanceEnvironment({
      record,
      controller: {
        controllerUrl: 'http://127.0.0.1:9097',
        controllerSecret: 'test-only-secret',
      },
    });

    expect(lineage.manifest.restoration).toBeUndefined();
    expect(lineage.manifest.currentAdapterHash).toBe(BEFORE_HASH);
    expect(lineage.manifest.uninstallAcceptanceState).toBe('FAILED_RECOVERED');
    expect(lineage.manifest.uninstalledAdapterHash).toBeUndefined();
  });

  it('fails closed before touching the App when the original Profile was unverifiable', async () => {
    const record = makeRecord('install');
    record.journal.expectedRuntime.activeProfileUid = null;
    record.journal.expectedRuntime.activeProfileUidVerified = false;

    await expect(recoverAcceptanceEnvironment({
      record,
      controller: {
        controllerUrl: 'http://127.0.0.1:9097',
        controllerSecret: 'test-only-secret',
      },
    })).rejects.toThrow(/pre-operation active Profile UID was not verified/);

    expect(stubs.updateAcceptanceJournal).toHaveBeenCalledWith(expect.objectContaining({
      journalPath: record.journalPath,
      expectedState: 'PENDING_RESTART',
      nextState: 'RECOVERY_REQUIRED',
      recoveryFailureStep: 'VERIFY_RESTORED',
    }));
    expect(stubs.recoverAcceptanceJournal).not.toHaveBeenCalled();
    expect(stubs.quitClashVergeGracefully).not.toHaveBeenCalled();
    expect(stubs.restoreOfficialApp).not.toHaveBeenCalled();
  });
});
