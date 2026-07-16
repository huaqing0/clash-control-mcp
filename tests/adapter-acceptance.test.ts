import { createHash } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { hashAppBundle } from '../scripts/adapter-app-transaction.mjs';
import {
  addAcceptanceClientSnapshot,
  createAcceptanceFileBackup,
  createAcceptanceJournal,
  listAcceptanceJournals,
  markAcceptancePendingRestart,
  markAcceptanceVerified,
  readAcceptanceJournal,
  recoverAcceptanceJournal,
  updateAcceptanceJournal,
} from '../scripts/adapter-acceptance.mjs';

const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function sha256(content: string | Buffer) {
  return createHash('sha256').update(content).digest('hex');
}

function makeRoot() {
  const root = mkdtempSync(join(tmpdir(), 'adapter-acceptance-'));
  roots.push(root);
  return root;
}

function ensurePrivateDir(path: string) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  chmodSync(path, 0o700);
}

function writePrivate(path: string, content: string | Buffer) {
  ensurePrivateDir(dirname(path));
  writeFileSync(path, content, { mode: 0o600 });
  chmodSync(path, 0o600);
}

function makeApp(path: string, marker: string) {
  mkdirSync(join(path, 'Contents', 'Resources'), { recursive: true, mode: 0o755 });
  chmodSync(join(path, 'Contents'), 0o755);
  chmodSync(join(path, 'Contents', 'Resources'), 0o755);
  writeFileSync(join(path, 'Contents', 'Resources', 'marker.txt'), marker, { mode: 0o600 });
  return path;
}

function fileAfter(content: string | null) {
  return content === null
    ? { exists: false, hash: null }
    : { exists: true, hash: sha256(content) };
}

const expectedRuntime = {
  protocolVersion: 'v1',
  vergeVersion: '2.5.1',
  adapterBuildId: 'qa-build-001',
  installationId: '12345678-1234-4234-8234-123456789abc',
  activeProfileUid: 'profile-local-001',
  activeProfileUidVerified: true,
  requiredCapabilities: ['profiles.activate', 'profiles.inspect'],
};

type FixtureOptions = {
  operationType?: 'install' | 'upgrade' | 'uninstall';
  credentialsBefore?: string | null;
  credentialsAfter?: string | null;
  clientBefore?: string | null;
  clientAfter?: string | null;
  includeClient?: boolean;
  operationId?: string;
};

async function buildFixture(options: FixtureOptions = {}) {
  const root = makeRoot();
  const journalRoot = join(root, 'journals');
  const backupRoot = join(root, 'backups');
  ensurePrivateDir(backupRoot);

  const targetApp = makeApp(join(root, 'Applications', 'Clash Verge.app'), 'before-app');
  const plannedApp = makeApp(join(root, 'planned', 'Clash Verge.app'), 'after-app');
  const backupApp = join(backupRoot, 'app-before', 'Clash Verge.app');
  ensurePrivateDir(dirname(backupApp));
  cpSync(targetApp, backupApp, { recursive: true });

  const credentialsPath = join(root, 'home', 'adapter', 'credentials.json');
  const clientPath = join(root, 'home', '.codex', 'config.toml');
  const credentialsBefore = options.credentialsBefore ?? null;
  const credentialsAfter = options.credentialsAfter ?? '{"token":"ultra-secret-after"}\n';
  const clientBefore = options.clientBefore ?? null;
  const clientAfter = options.clientAfter ?? 'managed = "after"\n';
  if (credentialsBefore !== null) writePrivate(credentialsPath, credentialsBefore);
  if (clientBefore !== null) writePrivate(clientPath, clientBefore);

  const credentialsSnapshot = await createAcceptanceFileBackup({
    sourcePath: credentialsPath,
    backupPath: join(backupRoot, 'credentials.before'),
    backupRoot,
  });
  const clientSnapshot = await createAcceptanceFileBackup({
    sourcePath: clientPath,
    backupPath: join(backupRoot, 'codex.before'),
    backupRoot,
  });
  const client = {
    name: 'codex',
    path: clientPath,
    before: clientSnapshot,
    after: fileAfter(clientAfter),
  };
  const input = {
    root: journalRoot,
    operationId: options.operationId ?? 'accept-test-operation-0001',
    operationType: options.operationType ?? 'install',
    targetApp,
    expectedTargetApp: targetApp,
    backupRoot,
    app: {
      before: { exists: true, hash: await hashAppBundle(targetApp), backupPath: backupApp },
      after: { exists: true, hash: await hashAppBundle(plannedApp) },
    },
    credentials: {
      path: credentialsPath,
      before: credentialsSnapshot,
      after: fileAfter(credentialsAfter),
    },
    clients: options.includeClient === false ? [] : [client],
    expectedRuntime,
    credentialsPath,
    allowedClientPaths: [clientPath],
  };

  const simulateAfter = () => {
    rmSync(targetApp, { recursive: true, force: true });
    cpSync(plannedApp, targetApp, { recursive: true });
    if (credentialsAfter === null) rmSync(credentialsPath, { force: true });
    else writePrivate(credentialsPath, credentialsAfter);
    if (clientAfter === null) rmSync(clientPath, { force: true });
    else writePrivate(clientPath, clientAfter);
  };

  return {
    root,
    journalRoot,
    backupRoot,
    targetApp,
    plannedApp,
    backupApp,
    credentialsPath,
    clientPath,
    credentialsBefore,
    credentialsAfter,
    clientBefore,
    clientAfter,
    client,
    input,
    simulateAfter,
  };
}

function constraints(fixture: Awaited<ReturnType<typeof buildFixture>>) {
  return {
    root: fixture.journalRoot,
    expectedTargetApp: fixture.targetApp,
    backupRoot: fixture.backupRoot,
    credentialsPath: fixture.credentialsPath,
    allowedClientPaths: [fixture.clientPath],
  };
}

function callbacks(fixture: Awaited<ReturnType<typeof buildFixture>>, failRestore = false) {
  return {
    stopApp: vi.fn(async () => true),
    restoreApp: vi.fn(async ({ backupApp, targetApp }: { backupApp: string; targetApp: string }) => {
      if (failRestore) throw new Error('injected restore failure');
      rmSync(targetApp, { recursive: true, force: true });
      cpSync(backupApp, targetApp, { recursive: true });
    }),
    startApp: vi.fn(async () => true),
    verifyRestored: vi.fn(async () => ({ ok: true })),
  };
}

describe('adapter acceptance journal', () => {
  it('persists a strict runtime contract without token or secret material', async () => {
    const fixture = await buildFixture({ includeClient: true });
    const created = await createAcceptanceJournal(fixture.input);
    const journal = await readAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
    });

    expect(journal.state).toBe('PREPARED');
    expect(journal.expectedRuntime).toEqual(expectedRuntime);
    const raw = readFileSync(created.journalPath, 'utf8');
    expect(raw).not.toContain('ultra-secret-after');
    expect(raw).not.toMatch(/"token"\s*:/);
    expect(raw).not.toMatch(/"secret"\s*:/);

    await expect(createAcceptanceJournal({
      ...fixture.input,
      operationId: 'accept-test-operation-0002',
    })).rejects.toThrow(/already active/);
  });

  it('supports PREPARED -> PENDING_RESTART -> VERIFIED and rejects invalid transitions', async () => {
    const fixture = await buildFixture();
    const created = await createAcceptanceJournal(fixture.input);
    await expect(updateAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      nextState: 'VERIFIED',
    })).rejects.toThrow(/invalid acceptance transition/);

    fixture.simulateAfter();
    expect((await markAcceptancePendingRestart({
      journalPath: created.journalPath,
      ...constraints(fixture),
    })).state).toBe('PENDING_RESTART');
    expect((await markAcceptanceVerified({
      journalPath: created.journalPath,
      ...constraints(fixture),
    })).state).toBe('VERIFIED');
    expect((await listAcceptanceJournals(constraints(fixture))).map(({ journal }) => journal.state)).toEqual(['VERIFIED']);
  });

  it('archives a verified operation and creates a second operation with its own backup root', async () => {
    const fixture = await buildFixture();
    const first = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: first.journalPath, ...constraints(fixture) });
    await markAcceptanceVerified({ journalPath: first.journalPath, ...constraints(fixture) });

    const secondBackupRoot = join(fixture.root, 'backups-second');
    ensurePrivateDir(secondBackupRoot);
    const secondBackupApp = join(secondBackupRoot, 'app-before', 'Clash Verge.app');
    ensurePrivateDir(dirname(secondBackupApp));
    cpSync(fixture.targetApp, secondBackupApp, { recursive: true });
    const credentialsBefore = await createAcceptanceFileBackup({
      sourcePath: fixture.credentialsPath,
      backupPath: join(secondBackupRoot, 'credentials.before'),
      backupRoot: secondBackupRoot,
    });
    const secondClientPath = join(fixture.root, 'home', '.codex-second', 'config.toml');
    writePrivate(secondClientPath, 'second-client-before\n');
    const clientBefore = await createAcceptanceFileBackup({
      sourcePath: secondClientPath,
      backupPath: join(secondBackupRoot, 'codex.before'),
      backupRoot: secondBackupRoot,
    });
    const currentAppHash = await hashAppBundle(fixture.targetApp);
    const second = await createAcceptanceJournal({
      ...fixture.input,
      operationId: 'accept-test-operation-0002',
      backupRoot: secondBackupRoot,
      app: {
        before: { exists: true, hash: currentAppHash, backupPath: secondBackupApp },
        after: { exists: true, hash: currentAppHash },
      },
      credentials: {
        path: fixture.credentialsPath,
        before: credentialsBefore,
        after: fileAfter(fixture.credentialsAfter),
      },
      clients: [{
        name: 'codex',
        path: secondClientPath,
        before: clientBefore,
        after: fileAfter(fixture.clientAfter),
      }],
      // Historical terminal journals may refer to a different, previously
      // authorized client path. They must not be rebound to this new operation.
      allowedClientPaths: [secondClientPath],
    });

    expect(second.journal.state).toBe('PREPARED');
    expect(existsSync(join(
      fixture.journalRoot,
      'acceptance-accept-test-operation-0001.json',
    ))).toBe(true);
  });

  it('adds a client rollback snapshot before its first write and rejects duplicates', async () => {
    const fixture = await buildFixture({ includeClient: false });
    const created = await createAcceptanceJournal(fixture.input);
    const updated = await addAcceptanceClientSnapshot({
      journalPath: created.journalPath,
      client: fixture.client,
      ...constraints(fixture),
    });
    expect(updated.clients).toEqual([fixture.client]);
    await expect(addAcceptanceClientSnapshot({
      journalPath: created.journalPath,
      client: fixture.client,
      ...constraints(fixture),
    })).rejects.toThrow(/duplicated/);

    fixture.simulateAfter();
    await expect(markAcceptancePendingRestart({
      journalPath: created.journalPath,
      ...constraints(fixture),
    })).resolves.toMatchObject({ state: 'PENDING_RESTART' });
  });

  it('rejects escaped backup/client paths and unknown schema fields', async () => {
    const fixture = await buildFixture();
    const escapedBackup = join(fixture.root, 'escaped-app.app');
    cpSync(fixture.backupApp, escapedBackup, { recursive: true });
    await expect(createAcceptanceJournal({
      ...fixture.input,
      app: {
        ...fixture.input.app,
        before: { ...fixture.input.app.before, backupPath: escapedBackup },
      },
    })).rejects.toThrow(/escapes/);

    const created = await createAcceptanceJournal(fixture.input);
    const parsed = JSON.parse(readFileSync(created.journalPath, 'utf8'));
    parsed.token = 'must-never-be-accepted';
    writePrivate(created.journalPath, `${JSON.stringify(parsed)}\n`);
    await expect(readAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
    })).rejects.toThrow(/unknown field: token/);
  });

  it('rejects symlinked parent directories instead of following them during creation', async () => {
    const fixture = await buildFixture();
    const realParent = join(fixture.root, 'real-parent');
    ensurePrivateDir(realParent);
    const linkedParent = join(fixture.root, 'linked-parent');
    symlinkSync(realParent, linkedParent);
    await expect(createAcceptanceJournal({
      ...fixture.input,
      root: join(linkedParent, 'journals'),
    })).rejects.toThrow(/contains a symlink/);
    expect(existsSync(join(realParent, 'journals'))).toBe(false);
  });

  it('rejects symlink, hardlink, broad mode and oversized journal files', async () => {
    const fixture = await buildFixture();
    const created = await createAcceptanceJournal(fixture.input);
    const read = () => readAcceptanceJournal({ journalPath: created.journalPath, ...constraints(fixture) });

    chmodSync(created.journalPath, 0o644);
    await expect(read()).rejects.toThrow(/mode must be 0600/);
    chmodSync(created.journalPath, 0o600);

    const hardlink = join(fixture.root, 'journal-hardlink');
    linkSync(created.journalPath, hardlink);
    await expect(read()).rejects.toThrow(/link count 1/);
    unlinkSync(hardlink);

    const real = join(fixture.root, 'real-journal');
    renameSync(created.journalPath, real);
    symlinkSync(real, created.journalPath);
    await expect(read()).rejects.toThrow(/symlink|ELOOP/i);
    unlinkSync(created.journalPath);
    renameSync(real, created.journalPath);

    writePrivate(created.journalPath, Buffer.alloc(129 * 1024));
    await expect(read()).rejects.toThrow(/too large/);
  });
});

describe('adapter acceptance recovery', () => {
  it('performs zero writes and no callbacks when any after-state CAS has drifted', async () => {
    const fixture = await buildFixture();
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });
    writePrivate(fixture.clientPath, 'external drift\n');
    const journalBefore = readFileSync(created.journalPath);
    const appBefore = await hashAppBundle(fixture.targetApp);
    const credentialsBefore = readFileSync(fixture.credentialsPath);
    const spies = callbacks(fixture);

    await expect(recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    })).rejects.toThrow(/CAS mismatch/);
    expect(spies.stopApp).not.toHaveBeenCalled();
    expect(spies.restoreApp).not.toHaveBeenCalled();
    expect(readFileSync(created.journalPath)).toEqual(journalBefore);
    expect(await hashAppBundle(fixture.targetApp)).toBe(appBefore);
    expect(readFileSync(fixture.credentialsPath)).toEqual(credentialsBefore);
  });

  it('rejects a symlinked client parent before deleting an unrelated target file', async () => {
    const fixture = await buildFixture({ credentialsBefore: null, clientBefore: null });
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });

    const victimDir = join(fixture.root, 'victim');
    ensurePrivateDir(victimDir);
    const victimFile = join(victimDir, 'config.toml');
    writePrivate(victimFile, fixture.clientAfter!);
    rmSync(dirname(fixture.clientPath), { recursive: true, force: true });
    symlinkSync(victimDir, dirname(fixture.clientPath));
    const spies = callbacks(fixture);

    await expect(recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    })).rejects.toThrow(/symlink/);
    expect(existsSync(victimFile)).toBe(true);
    expect(readFileSync(victimFile, 'utf8')).toBe(fixture.clientAfter);
    expect(spies.stopApp).not.toHaveBeenCalled();
  });

  it('recovers an install by deleting newly-created credentials and client config', async () => {
    const fixture = await buildFixture({ credentialsBefore: null, clientBefore: null });
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });
    const spies = callbacks(fixture);

    const recovered = await recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    });
    expect(recovered.state).toBe('FAILED_RECOVERED');
    expect(await hashAppBundle(fixture.targetApp)).toBe(fixture.input.app.before.hash);
    expect(existsSync(fixture.credentialsPath)).toBe(false);
    expect(existsSync(fixture.clientPath)).toBe(false);
    expect(spies.restoreApp).toHaveBeenCalledOnce();
    expect(spies.startApp).toHaveBeenCalledOnce();
    expect(spies.verifyRestored).toHaveBeenCalledOnce();
  });

  it('recovers an upgrade by restoring private credential and client backups', async () => {
    const fixture = await buildFixture({
      operationType: 'upgrade',
      credentialsBefore: '{"token":"old-private-token"}\n',
      credentialsAfter: '{"token":"rotated-private-token"}\n',
      clientBefore: 'managed = "old"\n',
      clientAfter: 'managed = "new"\n',
    });
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });

    const recovered = await recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...callbacks(fixture),
    });
    expect(recovered.state).toBe('FAILED_RECOVERED');
    expect(readFileSync(fixture.credentialsPath, 'utf8')).toBe(fixture.credentialsBefore);
    expect(readFileSync(fixture.clientPath, 'utf8')).toBe(fixture.clientBefore);
    expect(readFileSync(created.journalPath, 'utf8')).not.toContain('old-private-token');
    expect(readFileSync(created.journalPath, 'utf8')).not.toContain('rotated-private-token');
  });

  it('recovers a hard-killed PREPARED mix and skips resources already at before', async () => {
    const fixture = await buildFixture({
      operationType: 'upgrade',
      credentialsBefore: '{"token":"old"}\n',
      credentialsAfter: '{"token":"new"}\n',
      clientBefore: 'managed = "old"\n',
      clientAfter: 'managed = "new"\n',
    });
    const created = await createAcceptanceJournal(fixture.input);
    // Simulate SIGKILL after App + credentials, before the client write/state update.
    rmSync(fixture.targetApp, { recursive: true, force: true });
    cpSync(fixture.plannedApp, fixture.targetApp, { recursive: true });
    writePrivate(fixture.credentialsPath, fixture.credentialsAfter!);
    const spies = callbacks(fixture);

    const recovered = await recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    });
    expect(recovered.state).toBe('FAILED_RECOVERED');
    expect(readFileSync(fixture.credentialsPath, 'utf8')).toBe(fixture.credentialsBefore);
    expect(readFileSync(fixture.clientPath, 'utf8')).toBe(fixture.clientBefore);
    expect(spies.restoreApp).toHaveBeenCalledOnce();
  });

  it('resumes a hard-killed RECOVERING journal with a mixed resource set', async () => {
    const fixture = await buildFixture({
      operationType: 'upgrade',
      credentialsBefore: '{"token":"old"}\n',
      credentialsAfter: '{"token":"new"}\n',
      clientBefore: 'managed = "old"\n',
      clientAfter: 'managed = "new"\n',
    });
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });
    await updateAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      expectedState: 'PENDING_RESTART',
      nextState: 'RECOVERING',
    });

    // Simulate SIGKILL after App + credentials restore, before client restore.
    rmSync(fixture.targetApp, { recursive: true, force: true });
    cpSync(fixture.backupApp, fixture.targetApp, { recursive: true });
    writePrivate(fixture.credentialsPath, fixture.credentialsBefore!);
    const spies = callbacks(fixture);

    const recovered = await recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    });
    expect(recovered.state).toBe('FAILED_RECOVERED');
    expect(spies.restoreApp).not.toHaveBeenCalled();
    expect(readFileSync(fixture.credentialsPath, 'utf8')).toBe(fixture.credentialsBefore);
    expect(readFileSync(fixture.clientPath, 'utf8')).toBe(fixture.clientBefore);
  });

  it('does not overwrite a resource that drifts immediately before its restore', async () => {
    const fixture = await buildFixture({
      operationType: 'upgrade',
      credentialsBefore: '{"token":"old"}\n',
      credentialsAfter: '{"token":"new"}\n',
      clientBefore: 'managed = "old"\n',
      clientAfter: 'managed = "new"\n',
    });
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });
    const spies = callbacks(fixture);
    spies.restoreApp.mockImplementationOnce(async ({ backupApp, targetApp }) => {
      rmSync(targetApp, { recursive: true, force: true });
      cpSync(backupApp, targetApp, { recursive: true });
      writePrivate(fixture.credentialsPath, '{"token":"external-drift"}\n');
    });

    await expect(recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    })).rejects.toThrow(/credentials recovery CAS mismatch/);
    expect(readFileSync(fixture.credentialsPath, 'utf8')).toBe('{"token":"external-drift"}\n');
    const journal = await readAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
    });
    expect(journal.state).toBe('RECOVERY_REQUIRED');
    expect(journal.recoveryFailureStep).toBe('RESTORE_CREDENTIALS');
  });

  it('persists RECOVERY_REQUIRED with a fixed, non-secret step when a callback fails', async () => {
    const fixture = await buildFixture();
    const created = await createAcceptanceJournal(fixture.input);
    fixture.simulateAfter();
    await markAcceptancePendingRestart({ journalPath: created.journalPath, ...constraints(fixture) });
    const spies = callbacks(fixture, true);

    await expect(recoverAcceptanceJournal({
      journalPath: created.journalPath,
      ...constraints(fixture),
      ...spies,
    })).rejects.toThrow(/injected restore failure/);
    const journal = await readAcceptanceJournal({ journalPath: created.journalPath, ...constraints(fixture) });
    expect(journal.state).toBe('RECOVERY_REQUIRED');
    expect(journal.recoveryFailureStep).toBe('RESTORE_APP');
    expect(spies.startApp).not.toHaveBeenCalled();
    expect(readFileSync(created.journalPath, 'utf8')).not.toContain('injected restore failure');
  });
});
