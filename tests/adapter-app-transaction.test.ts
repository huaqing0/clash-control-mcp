import { afterEach, describe, expect, it } from 'vitest';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  hashAppBundle,
  createVerifiedAppBackup,
  inspectAdapterApp,
  installStagedApp,
  recoverInterruptedAppTransactions,
  restoreOfficialApp,
  stageAdapterApp,
  writePrivateJsonAtomic,
} from '../scripts/adapter-app-transaction.mjs';

const roots: string[] = [];
const makeRoot = () => {
  const root = mkdtempSync(join(tmpdir(), 'clash-adapter-app-'));
  roots.push(root);
  return root;
};

function makeApp(root: string, name: string, marker: string, adapter = true): string {
  const app = join(root, name);
  mkdirSync(join(app, 'Contents', 'MacOS'), { recursive: true });
  mkdirSync(join(app, 'Contents', 'Resources'), { recursive: true });
  mkdirSync(join(app, 'Contents', 'Resources', 'resources'), { recursive: true });
  writeFileSync(join(app, 'Contents', 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.clash-verge-rev.clash-verge-rev</string>
<key>CFBundleShortVersionString</key><string>2.5.1</string>
<key>CFBundleExecutable</key><string>clash-verge</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>\n`);
  for (const binary of ['clash-verge', 'verge-mihomo', 'verge-mihomo-alpha']) {
    copyFileSync('/usr/bin/true', join(app, 'Contents', 'MacOS', binary));
    chmodSync(join(app, 'Contents', 'MacOS', binary), 0o755);
  }
  writeFileSync(join(app, 'Contents', 'Resources', 'marker.txt'), marker);
  if (adapter) {
    writeFileSync(join(app, 'Contents', 'Resources', 'adapter-manifest.json'), JSON.stringify({
      adapterVersion: '0.5.1-test',
      adapterBuildId: 'test-build',
      adapterProtocolVersion: 'v1',
      upstreamVergeTag: 'v2.5.1',
      upstreamUpdaterPolicy: 'disabled',
      platform: 'macos',
      architectures: ['arm64', 'x86_64'],
    }));
  }
  execFileSync('/usr/bin/codesign', ['--force', '--deep', '--sign', '-', '--timestamp=none', app]);
  return app;
}

const qa = { allowUnsignedQa: true };

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe('Adapter App transaction', () => {
  it('hashes an .app tree deterministically and detects resource changes', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Adapter.app', 'v1');
    const first = await hashAppBundle(app);
    expect(await hashAppBundle(app)).toBe(first);
    writeFileSync(join(app, 'Contents', 'Resources', 'marker.txt'), 'v2');
    expect(await hashAppBundle(app)).not.toBe(first);
  });

  it('normalizes only a valid upstream DNS runtime artifact in the App hash', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const artifact = join(app, 'Contents', 'Resources', 'resources', '.original_dns.txt');
    const baseline = await hashAppBundle(app);

    writeFileSync(artifact, 'empty\n', { mode: 0o644 });
    expect(await hashAppBundle(app)).toBe(baseline);
    writeFileSync(artifact, '1.1.1.1\n2606:4700:4700::1111\n', { mode: 0o644 });
    expect(await hashAppBundle(app)).toBe(baseline);
    rmSync(artifact);
    expect(await hashAppBundle(app)).toBe(baseline);
  });

  it('rejects an invalid upstream DNS runtime artifact instead of normalizing it', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const artifact = join(app, 'Contents', 'Resources', 'resources', '.original_dns.txt');
    writeFileSync(artifact, 'not-an-ip\n', { mode: 0o644 });

    await expect(hashAppBundle(app)).rejects.toThrow(/invalid upstream DNS runtime artifact/);
  });

  it('stages and re-verifies a real .app copy', async () => {
    const root = makeRoot();
    const source = makeApp(root, 'Adapter.app', 'adapter');
    const staged = await stageAdapterApp(source, join(root, 'staging'), qa);
    expect(staged.stagedApp).not.toBe(source);
    expect(staged.inspection.valid).toBe(true);
    expect(await hashAppBundle(staged.stagedApp)).toBe(await hashAppBundle(source));
  });

  it('rejects a bundle without the required Adapter manifest', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const result = await inspectAdapterApp(app, qa);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toMatch(/manifest/i);
  });

  it('rejects an ad-hoc signed App as a production installation baseline', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const result = await inspectAdapterApp(app, { requireAdapterManifest: false });
    expect(result.signed).toBe(true);
    expect(result.notarized).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toMatch(/Gatekeeper|notarized/i);
  });

  it('accepts only the validated upstream DNS runtime artifact without weakening code verification', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const resources = join(app, 'Contents', 'Resources', 'resources');
    mkdirSync(resources, { recursive: true });
    writeFileSync(join(resources, '.original_dns.txt'), 'empty\n', { mode: 0o644 });

    const result = await inspectAdapterApp(app, {
      requireAdapterManifest: false,
      allowUnnotarizedQa: true,
      allowKnownUpstreamRuntimeArtifacts: true,
    });
    expect(result.valid, JSON.stringify(result)).toBe(true);
    expect(result.signed).toBe(true);
    expect(result.signatureNormalized).toBe(true);
    expect(result.knownRuntimeArtifacts).toEqual([
      'Contents/Resources/resources/.original_dns.txt',
    ]);
  });

  it('rejects an unexpected extra resource even when the known DNS artifact is present', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Official.app', 'official', false);
    const resources = join(app, 'Contents', 'Resources', 'resources');
    mkdirSync(resources, { recursive: true });
    writeFileSync(join(resources, '.original_dns.txt'), 'empty\n', { mode: 0o644 });
    writeFileSync(join(resources, '.unexpected'), 'not allowed\n', { mode: 0o644 });

    const result = await inspectAdapterApp(app, {
      requireAdapterManifest: false,
      allowUnnotarizedQa: true,
      allowKnownUpstreamRuntimeArtifacts: true,
    });
    expect(result.valid).toBe(false);
    expect(result.signed).toBe(false);
    expect(result.errors.join(' ')).toMatch(/validly signed/i);
  });

  it('rejects a manifest that overclaims executable architectures', async () => {
    const root = makeRoot();
    const app = makeApp(root, 'Adapter.app', 'adapter');
    const thinArch = process.arch === 'arm64' ? 'arm64e' : 'x86_64';
    const normalizedArch = process.arch === 'arm64' ? 'arm64' : 'x86_64';
    for (const binary of ['clash-verge', 'verge-mihomo', 'verge-mihomo-alpha']) {
      const path = join(app, 'Contents', 'MacOS', binary);
      const thin = `${path}.thin`;
      execFileSync('/usr/bin/lipo', [path, '-thin', thinArch, '-output', thin]);
      copyFileSync(thin, path);
      rmSync(thin, { force: true });
      chmodSync(path, 0o755);
    }
    const result = await inspectAdapterApp(app, qa);
    expect(result.valid).toBe(false);
    expect(result.architectures).toEqual([normalizedArch]);
    expect(result.errors.join(' ')).toMatch(/architectures do not exactly match/i);
  });

  it('installs staged App and keeps a verified official backup', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const source = makeApp(root, 'Adapter.app', 'adapter');
    const staged = await stageAdapterApp(source, join(root, 'staging'), qa);
    const result = await installStagedApp({ stagedApp: staged.stagedApp, targetApp: target, backupRoot: join(root, 'backups') });
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter');
    expect(readFileSync(join(result.backupApp, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('creates a durable verified outer App backup before mutation', async () => {
    const root = makeRoot();
    const source = makeApp(root, 'Official.app', 'official', false);
    const expectedHash = await hashAppBundle(source);
    const backupRoot = join(root, 'outer-backups');
    const backupApp = join(backupRoot, 'accept-op', 'Clash Verge.app');
    const snapshot = await createVerifiedAppBackup({ sourceApp: source, backupApp, backupRoot, expectedHash });
    expect(snapshot).toEqual({ exists: true, hash: expectedHash, backupPath: backupApp });
    expect(await hashAppBundle(backupApp)).toBe(expectedHash);
  });

  it('restores the original App if install fails after displacing it', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const source = makeApp(root, 'Adapter.app', 'adapter');
    const staged = await stageAdapterApp(source, join(root, 'staging'), qa);
    await expect(installStagedApp({
      stagedApp: staged.stagedApp,
      targetApp: target,
      backupRoot: join(root, 'backups'),
      faultAt: 'after-displace',
    })).rejects.toThrow(/fault injection/);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('does not commit the App swap when the outer rollback journal cannot be persisted', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const source = makeApp(root, 'Adapter.app', 'adapter');
    const staged = await stageAdapterApp(source, join(root, 'staging'), qa);
    let observed: Record<string, string> | null = null;
    await expect(installStagedApp({
      stagedApp: staged.stagedApp,
      targetApp: target,
      backupRoot: join(root, 'backups'),
      beforeCommit: async (context) => {
        observed = context;
        throw new Error('outer journal unavailable');
      },
    })).rejects.toThrow(/outer journal unavailable/);
    expect(observed?.backupApp).toContain('/backups/');
    expect(observed?.originalHash).toMatch(/^[a-f0-9]{64}$/);
    expect(observed?.installedHash).toMatch(/^[a-f0-9]{64}$/);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('restores official App and rolls back a failed restore', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'adapter');
    const official = makeApp(root, 'Official.app', 'official', false);
    await expect(restoreOfficialApp({
      backupApp: official,
      targetApp: target,
      stagingRoot: join(root, 'restore-stage'),
      faultAt: 'after-displace',
      allowUnsignedQa: true,
    })).rejects.toThrow(/fault injection/);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter');
    await restoreOfficialApp({ backupApp: official, targetApp: target, stagingRoot: join(root, 'restore-stage-2'), allowUnsignedQa: true });
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  }, 15_000);

  it('can defer deletion of the displaced Adapter until an outer transaction commits', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'adapter');
    const official = makeApp(root, 'Official.app', 'official', false);
    const restored = await restoreOfficialApp({
      backupApp: official,
      targetApp: target,
      stagingRoot: join(root, 'restore-stage'),
      keepDisplaced: true,
      allowUnsignedQa: true,
    });
    expect(restored.displacedApp).toBeTruthy();
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
    expect(readFileSync(join(restored.displacedApp!, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter');
  });

  it('writes private JSON atomically', async () => {
    const root = makeRoot();
    const path = join(root, 'private', 'manifest.json');
    await writePrivateJsonAtomic(path, { ok: true });
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ ok: true });
    const { statSync } = await import('node:fs');
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it('recovers an interrupted target displacement from its journal', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const displaced = join(root, '.Clash Verge.app.pre-adapter-op_test');
    const { renameSync } = await import('node:fs');
    renameSync(target, displaced);
    const operationDir = join(root, 'backups', 'op_test');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    const originalHash = await hashAppBundle(displaced);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_test',
      kind: 'install',
      state: 'ORIGINAL_DISPLACED',
      targetApp: target,
      stagedApp: join(root, 'missing-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash,
    });
    const result = await recoverInterruptedAppTransactions(join(root, 'backups'), { expectedTargetApp: target });
    expect(result).toEqual([{ operationId: 'op_test', ok: true }]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('treats a fully cleaned committed transaction as history after a later upgrade', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const adapterOne = makeApp(root, 'Adapter One.app', 'adapter-one');
    const stagedOne = await stageAdapterApp(adapterOne, join(root, 'stage-one'), qa);
    const firstRoot = join(root, 'first-upgrade');
    const first = await installStagedApp({
      stagedApp: stagedOne.stagedApp,
      targetApp: target,
      backupRoot: firstRoot,
    });
    expect(first.displacedApp).toBeNull();

    const adapterTwo = makeApp(root, 'Adapter Two.app', 'adapter-two');
    const stagedTwo = await stageAdapterApp(adapterTwo, join(root, 'stage-two'), qa);
    await installStagedApp({
      stagedApp: stagedTwo.stagedApp,
      targetApp: target,
      backupRoot: join(root, 'second-upgrade'),
    });

    await expect(recoverInterruptedAppTransactions(firstRoot, { expectedTargetApp: target }))
      .resolves.toEqual([]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter-two');
  }, 15_000);

  it('rejects a transaction backup root below an ancestor symlink', async () => {
    const root = makeRoot();
    const external = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    mkdirSync(join(external, 'apps'), { recursive: true });
    const linkedRoot = join(root, 'linked-backups');
    symlinkSync(external, linkedRoot);

    await expect(recoverInterruptedAppTransactions(join(linkedRoot, 'apps'), {
      expectedTargetApp: target,
    })).rejects.toThrow(/symlink/);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('rejects a write-capable interrupted journal without an original App hash', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const displaced = join(root, '.Clash Verge.app.pre-adapter-op_missing_original_hash');
    const { renameSync } = await import('node:fs');
    renameSync(target, displaced);
    const operationDir = join(root, 'backups', 'op_missing_original_hash');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_missing_original_hash',
      kind: 'install',
      state: 'ORIGINAL_DISPLACED',
      targetApp: target,
      stagedApp: join(root, 'missing-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).rejects.toThrow(/incomplete transaction journal/);
    expect(readFileSync(join(displaced, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('uses the verified backup for an uncommitted install when displaced App is missing', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'unverified-adapter');
    const displaced = join(root, '.Clash Verge.app.pre-adapter-op_uncommitted_backup');
    const operationDir = join(root, 'backups', 'op_uncommitted_backup');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    const originalHash = await hashAppBundle(backup);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_uncommitted_backup',
      kind: 'install',
      state: 'ADAPTER_INSTALLED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).resolves.toEqual([{ operationId: 'op_uncommitted_backup', ok: true }]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('finishes post-commit cleanup without rolling back the installed Adapter', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'adapter');
    const displaced = makeApp(root, '.Clash Verge.app.pre-adapter-op_committed', 'official', false);
    const operationDir = join(root, 'backups', 'op_committed');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_committed',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash: await hashAppBundle(displaced),
      installedHash: await hashAppBundle(target),
    });

    expect(await recoverInterruptedAppTransactions(join(root, 'backups'), { expectedTargetApp: target })).toEqual([
      { operationId: 'op_committed', ok: true },
    ]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter');
    expect(() => readFileSync(join(displaced, 'Contents', 'Resources', 'marker.txt'))).toThrow();
  });

  it('uses the verified backup when a committed target is missing and displaced App changed', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'adapter');
    const installedHash = await hashAppBundle(target);
    rmSync(target, { recursive: true, force: true });
    const displaced = makeApp(root, '.Clash Verge.app.pre-adapter-op_committed_fallback', 'tampered', false);
    const operationDir = join(root, 'backups', 'op_committed_fallback');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    const originalHash = await hashAppBundle(backup);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_committed_fallback',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash,
      installedHash,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).resolves.toEqual([{ operationId: 'op_committed_fallback', ok: true }]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
    expect(readFileSync(join(displaced, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('tampered');
    const recovered = JSON.parse(readFileSync(join(operationDir, 'transaction.json'), 'utf8'));
    expect(recovered.cleanupDeferredReason).toMatch(/hash mismatch/);
  });

  it('uses the verified backup when both committed target and displaced App are missing', async () => {
    const root = makeRoot();
    const installed = makeApp(root, 'Installed.app', 'adapter');
    const installedHash = await hashAppBundle(installed);
    rmSync(installed, { recursive: true, force: true });
    const target = join(root, 'Clash Verge.app');
    const displaced = join(root, '.Clash Verge.app.pre-adapter-op_committed_backup_only');
    const operationDir = join(root, 'backups', 'op_committed_backup_only');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    const originalHash = await hashAppBundle(backup);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_committed_backup_only',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash,
      installedHash,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).resolves.toEqual([{ operationId: 'op_committed_backup_only', ok: true }]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
  });

  it('fails closed when no committed rollback source matches the original App hash', async () => {
    const root = makeRoot();
    const expected = makeApp(root, 'Expected.app', 'official', false);
    const originalHash = await hashAppBundle(expected);
    const installed = makeApp(root, 'Installed.app', 'adapter');
    const installedHash = await hashAppBundle(installed);
    rmSync(installed, { recursive: true, force: true });
    const target = join(root, 'Clash Verge.app');
    const displaced = makeApp(root, '.Clash Verge.app.pre-adapter-op_committed_bad_sources', 'tampered-a', false);
    const operationDir = join(root, 'backups', 'op_committed_bad_sources');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'tampered-b', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_committed_bad_sources',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash,
      installedHash,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).rejects.toThrow(/rollback sources do not match original App hash/);
    expect(() => readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'))).toThrow();
    expect(readFileSync(join(displaced, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('tampered-a');
  });

  it('rejects a COMMITTED journal that omits its original or installed hash', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'adapter');
    const displaced = makeApp(root, '.Clash Verge.app.pre-adapter-op_committed_missing_hash', 'official', false);
    const operationDir = join(root, 'backups', 'op_committed_missing_hash');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_committed_missing_hash',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      installedHash: await hashAppBundle(target),
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: target,
    })).rejects.toThrow(/incomplete transaction journal/);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('adapter');
  });

  it('recognizes an outer rollback that restored the original App after commit', async () => {
    const root = makeRoot();
    const target = makeApp(root, 'Clash Verge.app', 'official', false);
    const displaced = makeApp(root, '.Clash Verge.app.pre-adapter-op_outer_rollback', 'official', false);
    const adapter = makeApp(root, 'Adapter.app', 'adapter');
    const operationDir = join(root, 'backups', 'op_outer_rollback');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'official', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 1,
      operationId: 'op_outer_rollback',
      kind: 'install',
      state: 'COMMITTED',
      targetApp: target,
      stagedApp: join(root, 'consumed-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
      originalHash: await hashAppBundle(target),
      installedHash: await hashAppBundle(adapter),
    });

    expect(await recoverInterruptedAppTransactions(join(root, 'backups'), { expectedTargetApp: target })).toEqual([
      { operationId: 'op_outer_rollback', ok: true },
    ]);
    expect(readFileSync(join(target, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('official');
    expect(() => readFileSync(join(displaced, 'Contents', 'Resources', 'marker.txt'))).toThrow();
  });

  it('fails closed on a malformed transaction journal', async () => {
    const root = makeRoot();
    const operationDir = join(root, 'backups', 'op_bad');
    mkdirSync(operationDir, { recursive: true });
    writeFileSync(join(operationDir, 'transaction.json'), 'not-json', { mode: 0o600 });
    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: join(root, 'Clash Verge.app'),
    })).rejects.toThrow(/RECOVERY_REQUIRED/);
  });

  it('rejects an unknown journal state and a target outside the fixed App path', async () => {
    const root = makeRoot();
    const victim = makeApp(root, 'Victim.app', 'do-not-delete', false);
    const operationDir = join(root, 'backups', 'op_malicious');
    mkdirSync(operationDir, { recursive: true });
    const backup = makeApp(operationDir, 'Clash Verge.app', 'fake-backup', false);
    const displaced = makeApp(root, '.Victim.app.pre-adapter-op_malicious', 'attacker', false);
    await writePrivateJsonAtomic(join(operationDir, 'transaction.json'), {
      schemaVersion: 999,
      operationId: 'op_malicious',
      kind: 'install',
      state: 'UNKNOWN',
      targetApp: victim,
      stagedApp: join(root, 'missing-stage.app'),
      backupApp: backup,
      displacedApp: displaced,
    });

    await expect(recoverInterruptedAppTransactions(join(root, 'backups'), {
      expectedTargetApp: join(root, 'Clash Verge.app'),
    })).rejects.toThrow(/RECOVERY_REQUIRED/);
    expect(readFileSync(join(victim, 'Contents', 'Resources', 'marker.txt'), 'utf8')).toBe('do-not-delete');
  });
});
