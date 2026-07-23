import { afterEach, describe, expect, it } from 'vitest';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createPatchPackage,
  hashCanonicalAppContent,
  inspectPatchPackage,
  preparePatchedAdapterApp,
  sha256File,
} from '../scripts/adapter-patch-lib.mjs';

const roots: string[] = [];
const architecture = process.arch === 'arm64' ? 'arm64' : 'x86_64';
const lipoArchitecture = process.arch === 'arm64' ? 'arm64e' : 'x86_64';

function makeRoot() {
  const root = mkdtempSync(join(tmpdir(), 'clash-adapter-patch-'));
  roots.push(root);
  return root;
}

function copyThinExecutable(source: string, destination: string) {
  execFileSync('/usr/bin/lipo', [source, '-thin', lipoArchitecture, '-output', destination]);
  chmodSync(destination, 0o755);
}

function signApp(app: string) {
  execFileSync('/usr/bin/codesign', [
    '--force', '--deep', '--sign', '-', '--timestamp=none', app,
  ]);
}

function makeApp(root: string, name: string, adapter: boolean) {
  const app = join(root, name);
  const macos = join(app, 'Contents', 'MacOS');
  const resources = join(app, 'Contents', 'Resources', 'resources');
  mkdirSync(macos, { recursive: true });
  mkdirSync(resources, { recursive: true });
  writeFileSync(join(app, 'Contents', 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.clash-verge-rev.clash-verge-rev</string>
<key>CFBundleShortVersionString</key><string>2.5.1</string>
<key>CFBundleExecutable</key><string>clash-verge</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
`);
  copyThinExecutable(adapter ? '/usr/bin/false' : '/usr/bin/true', join(macos, 'clash-verge'));
  copyThinExecutable('/usr/bin/true', join(macos, 'verge-mihomo'));
  copyThinExecutable('/usr/bin/true', join(macos, 'verge-mihomo-alpha'));
  writeFileSync(join(app, 'Contents', 'Resources', 'shared.txt'), 'must remain identical\n');
  if (adapter) {
    writeFileSync(join(resources, 'adapter-manifest.json'), `${JSON.stringify({
      adapterVersion: '1.1.0-test',
      adapterBuildId: 'patch-test-build',
      adapterProtocolVersion: 'v1',
      upstreamVergeTag: 'v2.5.1',
      upstreamUpdaterPolicy: 'disabled',
      platform: 'macos',
      architectures: [architecture],
    }, null, 2)}\n`);
  }
  signApp(app);
  return app;
}

function makeEntitlements(root: string) {
  const path = join(root, 'entitlements.plist');
  writeFileSync(path, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
</dict></plist>
`);
  return path;
}

async function makePackage(root: string) {
  const official = makeApp(root, 'Official.app', false);
  const adapter = makeApp(root, 'Adapter.app', true);
  const entitlements = makeEntitlements(root);
  const output = join(root, 'Patch');
  await createPatchPackage({
    officialApp: official,
    adapterApp: adapter,
    entitlementsPath: entitlements,
    outputDir: output,
    patchVersion: '1.1.0-unsigned.test',
    allowUnsignedOfficialQa: true,
  });
  return { official, adapter, entitlements, output };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe.runIf(process.platform === 'darwin')('unsigned Adapter patch package', () => {
  it('generates a minimal package with executable double-click commands', async () => {
    const root = makeRoot();
    const { output } = await makePackage(root);
    const inspected = await inspectPatchPackage(output);

    expect(inspected.manifest.upstream.version).toBe('2.5.1');
    expect(inspected.manifest.architecture).toBe(architecture);
    expect(inspected.manifest.payload.algorithm).toBe('replace-v1');
    expect(statSync(join(output, 'Install Adapter.command')).mode & 0o111).not.toBe(0);
    expect(statSync(join(output, 'Verify Adapter.command')).mode & 0o111).not.toBe(0);
    expect(statSync(join(output, 'Uninstall Adapter.command')).mode & 0o111).not.toBe(0);
    expect(existsSync(join(output, 'SHA256SUMS.txt'))).toBe(true);
    expect(readFileSync(join(output, 'SHA256SUMS.txt'), 'utf8')).toContain('Verify Adapter.command');
  });

  it('reconstructs and ad-hoc signs an Adapter App without changing the target', async () => {
    const root = makeRoot();
    const { official, output } = await makePackage(root);
    const originalHash = await sha256File(join(official, 'Contents', 'MacOS', 'clash-verge'));
    const result = await preparePatchedAdapterApp({
      packageRoot: output,
      targetApp: official,
      stagingRoot: join(root, 'staging'),
      allowUnsignedOfficialQa: true,
    });

    expect(result.inspection.valid).toBe(true);
    expect(result.inspection.notarized).toBe(false);
    expect(result.inspection.manifest.adapterBuildId).toBe('patch-test-build');
    expect(await sha256File(join(official, 'Contents', 'MacOS', 'clash-verge'))).toBe(originalHash);
    expect(await sha256File(join(result.stagedApp, 'Contents', 'MacOS', 'clash-verge'))).not.toBe(originalHash);
    execFileSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', result.stagedApp]);
  }, 15_000);

  it('supports a zero-write dry-run preflight', async () => {
    const root = makeRoot();
    const { official, output } = await makePackage(root);
    const staging = join(root, 'must-not-exist');
    const result = await preparePatchedAdapterApp({
      packageRoot: output,
      targetApp: official,
      stagingRoot: staging,
      dryRun: true,
      allowUnsignedOfficialQa: true,
    });

    expect(result.stageDir).toBeNull();
    expect(existsSync(staging)).toBe(false);
  });

  it('uses a content identity that is stable across harmless mode normalization', async () => {
    const root = makeRoot();
    const first = makeApp(root, 'First.app', false);
    const second = makeApp(root, 'Second.app', false);
    chmodSync(join(first, 'Contents', 'Info.plist'), 0o600);
    chmodSync(join(second, 'Contents', 'Info.plist'), 0o644);
    signApp(first);
    signApp(second);

    expect(await hashCanonicalAppContent(first)).toBe(await hashCanonicalAppContent(second));
  });

  it('rejects a modified payload before reconstruction', async () => {
    const root = makeRoot();
    const { output } = await makePackage(root);
    writeFileSync(join(output, 'payload', 'clash-verge'), 'tampered');
    await expect(inspectPatchPackage(output)).rejects.toThrow(/hash mismatch/);
  });

  it('rejects symlink payloads', async () => {
    const root = makeRoot();
    const { output } = await makePackage(root);
    const executable = join(output, 'payload', 'clash-verge');
    rmSync(executable);
    symlinkSync('/usr/bin/false', executable);
    await expect(inspectPatchPackage(output)).rejects.toThrow();
  });

  it('rejects a target whose signed bundle no longer matches the pinned baseline', async () => {
    const root = makeRoot();
    const { official, output } = await makePackage(root);
    writeFileSync(join(official, 'Contents', 'Resources', 'shared.txt'), 'changed\n');
    signApp(official);

    await expect(preparePatchedAdapterApp({
      packageRoot: output,
      targetApp: official,
      stagingRoot: join(root, 'staging'),
      dryRun: true,
      allowUnsignedOfficialQa: true,
    })).rejects.toThrow(/content hash does not match/);
  });

  it('refuses to package unrelated Adapter App changes', async () => {
    const root = makeRoot();
    const official = makeApp(root, 'Official.app', false);
    const adapter = makeApp(root, 'Adapter.app', true);
    writeFileSync(join(adapter, 'Contents', 'Resources', 'shared.txt'), 'unexpected change\n');
    signApp(adapter);

    await expect(createPatchPackage({
      officialApp: official,
      adapterApp: adapter,
      entitlementsPath: makeEntitlements(root),
      outputDir: join(root, 'Patch'),
      allowUnsignedOfficialQa: true,
    })).rejects.toThrow(/outside the supported patch payload/);
  });

  it('retains the official modes while accepting packaging-only mode normalization', async () => {
    const root = makeRoot();
    const official = makeApp(root, 'Official.app', false);
    const adapter = makeApp(root, 'Adapter.app', true);
    const officialShared = join(official, 'Contents', 'Resources', 'shared.txt');
    const adapterShared = join(adapter, 'Contents', 'Resources', 'shared.txt');
    chmodSync(officialShared, 0o600);
    chmodSync(adapterShared, 0o644);
    signApp(official);
    signApp(adapter);

    const output = join(root, 'Patch');
    await createPatchPackage({
      officialApp: official,
      adapterApp: adapter,
      entitlementsPath: makeEntitlements(root),
      outputDir: output,
      allowUnsignedOfficialQa: true,
    });
    const result = await preparePatchedAdapterApp({
      packageRoot: output,
      targetApp: official,
      stagingRoot: join(root, 'staging'),
      allowUnsignedOfficialQa: true,
    });

    expect(statSync(join(result.stagedApp, 'Contents', 'Resources', 'shared.txt')).mode & 0o777).toBe(0o600);
  });
});
