// Version-pinned, unsigned macOS Adapter patch package primitives.
//
// A patch package contains only the prebuilt Clash Verge main executable,
// the Adapter manifest and the entitlements used for local ad-hoc signing.
// It never contains the upstream Clash Verge source tree or a complete .app.

import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, constants as fsConstants } from 'node:fs';
import {
  chmod, copyFile, lstat, mkdir, open, readFile, readdir, readlink, rm, stat, writeFile,
} from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { dirname, join, relative, resolve, sep } from 'node:path';
import {
  hashAppBundle,
  inspectAdapterApp,
} from './adapter-app-transaction.mjs';

const EXPECTED_KIND = 'clash-verge-adapter-patch';
const EXPECTED_BUNDLE_ID = 'io.github.clash-verge-rev.clash-verge-rev';
const PATCH_SCHEMA_VERSION = 1;
const SHA256_RE = /^[a-f0-9]{64}$/;
const SAFE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
const MAX_MANIFEST_BYTES = 128 * 1024;
const MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024;
const MAX_ADAPTER_MANIFEST_BYTES = 256 * 1024;
const MAX_ENTITLEMENTS_BYTES = 64 * 1024;
const MAIN_EXECUTABLE = join('Contents', 'MacOS', 'clash-verge');
const ADAPTER_MANIFEST = join('Contents', 'Resources', 'resources', 'adapter-manifest.json');

const IGNORED_GENERATOR_PATHS = new Set([
  'Contents/CodeResources',
  'Contents/MacOS/clash-verge',
  'Contents/Resources/adapter-manifest.json',
  'Contents/Resources/resources/.original_dns.txt',
  'Contents/Resources/resources/adapter-manifest.json',
]);

function execFileResult(command, args) {
  return new Promise((resolvePromise) => {
    execFile(command, args, { encoding: 'utf8' }, (error, stdout, stderr) => {
      resolvePromise({
        ok: !error,
        stdout: stdout ?? '',
        stderr: stderr ?? '',
        error,
      });
    });
  });
}

async function execFileStrict(command, args) {
  const result = await execFileResult(command, args);
  if (!result.ok) {
    throw new Error(`${command} failed: ${(result.stderr || result.error?.message || 'unknown error').trim()}`);
  }
  return result.stdout.trim();
}

function assertExactKeys(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${label} has unexpected or missing fields`);
  }
}

function assertSha256(value, label) {
  if (typeof value !== 'string' || !SHA256_RE.test(value)) {
    throw new Error(`${label} must be a lowercase SHA-256 digest`);
  }
}

function assertSafeRelativePath(value, label) {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\0')) {
    throw new Error(`${label} must be a non-empty relative path`);
  }
  const normalized = value.replaceAll('\\', '/');
  if (normalized.startsWith('/')
    || normalized.split('/').some((part) => part === '' || part === '.' || part === '..')) {
    throw new Error(`${label} is not a safe relative path`);
  }
  return normalized;
}

function assertContained(parent, child, label) {
  const root = resolve(parent);
  const candidate = resolve(child);
  if (candidate !== root && !candidate.startsWith(`${root}${sep}`)) {
    throw new Error(`${label} escapes the patch package`);
  }
}

async function assertRealDirectory(path, label) {
  const metadata = await lstat(path).catch(() => null);
  if (!metadata?.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error(`${label} must be a real directory`);
  }
}

async function readRegularFile(path, { label, maxBytes }) {
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.nlink !== 1) {
      throw new Error(`${label} must be a single-link regular file`);
    }
    if (metadata.size < 1 || metadata.size > maxBytes) {
      throw new Error(`${label} has an invalid size`);
    }
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

export function sha256File(path) {
  return new Promise((resolvePromise, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(path);
    stream.on('error', reject);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolvePromise(hash.digest('hex')));
  });
}

function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function validatePatchManifest(manifest) {
  assertExactKeys(manifest, [
    'schemaVersion', 'kind', 'patchVersion', 'platform', 'architecture',
    'upstream', 'adapter', 'payload', 'signing',
  ], 'patch manifest');
  if (manifest.schemaVersion !== PATCH_SCHEMA_VERSION) throw new Error('unsupported patch schema version');
  if (manifest.kind !== EXPECTED_KIND) throw new Error('unexpected patch package kind');
  if (typeof manifest.patchVersion !== 'string' || !SAFE_VERSION_RE.test(manifest.patchVersion)) {
    throw new Error('patchVersion is invalid');
  }
  if (manifest.platform !== 'macos') throw new Error('patch package is not for macOS');
  if (!['arm64', 'x86_64'].includes(manifest.architecture)) throw new Error('unsupported patch architecture');

  assertExactKeys(manifest.upstream, [
    'bundleId', 'version', 'contentSha256', 'executableSha256',
  ], 'patch manifest upstream');
  if (manifest.upstream.bundleId !== EXPECTED_BUNDLE_ID) throw new Error('unsupported upstream Bundle ID');
  if (manifest.upstream.version !== '2.5.1') throw new Error('this installer only supports Clash Verge 2.5.1');
  assertSha256(manifest.upstream.contentSha256, 'upstream.contentSha256');
  assertSha256(manifest.upstream.executableSha256, 'upstream.executableSha256');

  assertExactKeys(manifest.adapter, [
    'version', 'buildId', 'protocolVersion', 'executableSha256', 'manifestSha256', 'entitlementsSha256',
  ], 'patch manifest adapter');
  for (const [key, value] of [
    ['adapter.version', manifest.adapter.version],
    ['adapter.buildId', manifest.adapter.buildId],
    ['adapter.protocolVersion', manifest.adapter.protocolVersion],
  ]) {
    if (typeof value !== 'string' || value.length === 0 || value.length > 160) {
      throw new Error(`${key} is invalid`);
    }
  }
  if (manifest.adapter.protocolVersion !== 'v1') throw new Error('unsupported Adapter protocol');
  assertSha256(manifest.adapter.executableSha256, 'adapter.executableSha256');
  assertSha256(manifest.adapter.manifestSha256, 'adapter.manifestSha256');
  assertSha256(manifest.adapter.entitlementsSha256, 'adapter.entitlementsSha256');

  assertExactKeys(manifest.payload, [
    'algorithm', 'executable', 'adapterManifest', 'entitlements',
  ], 'patch manifest payload');
  if (manifest.payload.algorithm !== 'replace-v1') throw new Error('unsupported patch payload algorithm');
  manifest.payload.executable = assertSafeRelativePath(manifest.payload.executable, 'payload.executable');
  manifest.payload.adapterManifest = assertSafeRelativePath(manifest.payload.adapterManifest, 'payload.adapterManifest');
  manifest.payload.entitlements = assertSafeRelativePath(manifest.payload.entitlements, 'payload.entitlements');

  assertExactKeys(manifest.signing, ['mode', 'notarized'], 'patch manifest signing');
  if (manifest.signing.mode !== 'adhoc' || manifest.signing.notarized !== false) {
    throw new Error('unsigned patch packages must use local ad-hoc signing');
  }
  return manifest;
}

async function readJsonRegular(path, label, maxBytes) {
  const bytes = await readRegularFile(path, { label, maxBytes });
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
}

function payloadPath(packageRoot, relativePath, label) {
  const path = resolve(packageRoot, relativePath);
  assertContained(packageRoot, path, label);
  return path;
}

export async function inspectPatchPackage(packageRoot) {
  const root = resolve(packageRoot);
  await assertRealDirectory(root, 'patch package');
  const manifestPath = join(root, 'manifest.json');
  const manifest = validatePatchManifest(await readJsonRegular(
    manifestPath,
    'patch manifest',
    MAX_MANIFEST_BYTES,
  ));
  const executablePath = payloadPath(root, manifest.payload.executable, 'payload executable');
  const adapterManifestPath = payloadPath(root, manifest.payload.adapterManifest, 'Adapter manifest');
  const entitlementsPath = payloadPath(root, manifest.payload.entitlements, 'entitlements');

  const [executableBytes, adapterManifestBytes, entitlementsBytes] = await Promise.all([
    readRegularFile(executablePath, { label: 'payload executable', maxBytes: MAX_EXECUTABLE_BYTES }),
    readRegularFile(adapterManifestPath, { label: 'Adapter manifest', maxBytes: MAX_ADAPTER_MANIFEST_BYTES }),
    readRegularFile(entitlementsPath, { label: 'entitlements', maxBytes: MAX_ENTITLEMENTS_BYTES }),
  ]);
  const executableSha256 = sha256Bytes(executableBytes);
  const adapterManifestSha256 = sha256Bytes(adapterManifestBytes);
  const entitlementsSha256 = sha256Bytes(entitlementsBytes);
  if (executableSha256 !== manifest.adapter.executableSha256) throw new Error('payload executable hash mismatch');
  if (adapterManifestSha256 !== manifest.adapter.manifestSha256) throw new Error('Adapter manifest hash mismatch');
  if (entitlementsSha256 !== manifest.adapter.entitlementsSha256) throw new Error('entitlements hash mismatch');

  let adapterManifest;
  try {
    adapterManifest = JSON.parse(adapterManifestBytes.toString('utf8'));
  } catch {
    throw new Error('Adapter manifest is not valid JSON');
  }
  if (adapterManifest.adapterVersion !== manifest.adapter.version
    || adapterManifest.adapterBuildId !== manifest.adapter.buildId
    || adapterManifest.adapterProtocolVersion !== manifest.adapter.protocolVersion
    || adapterManifest.upstreamVergeTag !== `v${manifest.upstream.version}`
    || adapterManifest.platform !== 'macos'
    || !Array.isArray(adapterManifest.architectures)
    || JSON.stringify([...adapterManifest.architectures].sort()) !== JSON.stringify([manifest.architecture])) {
    throw new Error('Adapter manifest does not match the patch package');
  }
  const plist = await execFileResult('/usr/bin/plutil', ['-lint', entitlementsPath]);
  if (!plist.ok) throw new Error('entitlements plist is invalid');
  return {
    root,
    manifestPath,
    manifest,
    executablePath,
    adapterManifestPath,
    entitlementsPath,
    adapterManifest,
    executableBytes,
    adapterManifestBytes,
    entitlementsBytes,
  };
}

export async function inspectPatchTarget(targetApp, patch, options = {}) {
  const inspection = await inspectAdapterApp(targetApp, {
    requireAdapterManifest: false,
    allowKnownUpstreamRuntimeArtifacts: true,
    allowUnsignedQa: options.allowUnsignedOfficialQa === true,
    allowUnnotarizedQa: options.allowUnsignedOfficialQa === true,
  });
  if (!inspection.valid) {
    throw new Error(`installed Clash Verge is not an eligible official baseline: ${inspection.errors.join('; ')}`);
  }
  if (inspection.manifest) throw new Error('an Adapter build is already installed');
  if (inspection.bundleId !== patch.manifest.upstream.bundleId) throw new Error('installed Bundle ID does not match patch');
  if (inspection.version !== patch.manifest.upstream.version) throw new Error('installed Clash Verge version does not match patch');
  if (inspection.architecture !== patch.manifest.architecture) throw new Error('installed architecture does not match patch');
  if (await hashCanonicalAppContent(targetApp) !== patch.manifest.upstream.contentSha256) {
    throw new Error('installed Clash Verge content hash does not match the supported 2.5.1 baseline');
  }
  const executable = join(targetApp, MAIN_EXECUTABLE);
  if (await sha256File(executable) !== patch.manifest.upstream.executableSha256) {
    throw new Error('installed Clash Verge executable hash does not match the supported 2.5.1 baseline');
  }
  return inspection;
}

async function copyAppBundle(source, destination) {
  if (process.platform !== 'darwin') throw new Error('Adapter patch installation is only supported on macOS');
  await execFileStrict('/usr/bin/ditto', ['--rsrc', '--extattr', '--acl', source, destination]);
}

export async function preparePatchedAdapterApp({
  packageRoot,
  targetApp,
  stagingRoot,
  dryRun = false,
  allowUnsignedOfficialQa = false,
}) {
  if (process.platform !== 'darwin') throw new Error('Adapter patch installation is only supported on macOS');
  const patch = await inspectPatchPackage(packageRoot);
  const target = await inspectPatchTarget(targetApp, patch, { allowUnsignedOfficialQa });
  if (dryRun) return { patch, target, stageDir: null, stagedApp: null, inspection: null };

  await mkdir(stagingRoot, { recursive: true, mode: 0o700 });
  const stageRootStat = await stat(stagingRoot);
  const targetParentStat = await stat(dirname(targetApp));
  if (stageRootStat.dev !== targetParentStat.dev) {
    throw new Error('patch staging directory and Clash Verge must be on the same filesystem');
  }
  const stageDir = join(stagingRoot, `patch-${Date.now()}-${randomUUID()}`);
  const stagedApp = join(stageDir, 'Clash Verge.app');
  const stagedEntitlements = join(stageDir, 'entitlements.plist');
  await mkdir(stageDir, { mode: 0o700 });
  try {
    await copyAppBundle(targetApp, stagedApp);
    const stagedExecutable = join(stagedApp, MAIN_EXECUTABLE);
    const stagedManifest = join(stagedApp, ADAPTER_MANIFEST);
    await rm(stagedExecutable, { force: true });
    await writeFile(stagedExecutable, patch.executableBytes, { mode: 0o755, flag: 'wx' });
    await mkdir(dirname(stagedManifest), { recursive: true, mode: 0o755 });
    await writeFile(stagedManifest, patch.adapterManifestBytes, { mode: 0o644, flag: 'wx' });
    await writeFile(stagedEntitlements, patch.entitlementsBytes, { mode: 0o600, flag: 'wx' });

    if (await sha256File(stagedExecutable) !== patch.manifest.adapter.executableSha256) {
      throw new Error('staged executable hash mismatch before signing');
    }
    if (await sha256File(stagedManifest) !== patch.manifest.adapter.manifestSha256) {
      throw new Error('staged Adapter manifest hash mismatch');
    }

    await execFileStrict('/usr/bin/codesign', [
      '--force', '--deep', '--sign', '-', '--timestamp=none',
      '--entitlements', stagedEntitlements,
      stagedApp,
    ]);
    await execFileStrict('/usr/bin/codesign', ['--verify', '--deep', '--strict', '--verbose=4', stagedApp]);
    const inspection = await inspectAdapterApp(stagedApp, {
      expectedVersion: patch.manifest.upstream.version,
      expectedProtocolVersion: patch.manifest.adapter.protocolVersion,
      allowUnsignedQa: true,
      allowUnnotarizedQa: true,
      requireAdapterManifest: true,
    });
    if (!inspection.valid) {
      throw new Error(`reconstructed Adapter App failed validation: ${inspection.errors.join('; ')}`);
    }
    if (inspection.manifest?.adapterBuildId !== patch.manifest.adapter.buildId) {
      throw new Error('reconstructed Adapter build ID mismatch');
    }
    return { patch, target, stageDir, stagedApp, inspection };
  } catch (error) {
    await rm(stageDir, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function collectContentEntries(appPath, ignoredPaths, current = appPath, entries = new Map()) {
  for (const name of (await readdir(current)).sort()) {
    const path = join(current, name);
    const metadata = await lstat(path);
    const rel = relative(appPath, path).replaceAll(sep, '/');
    if (rel === 'Contents/_CodeSignature'
      || rel.startsWith('Contents/_CodeSignature/')
      || rel === 'Contents/CodeResources'
      || ignoredPaths.has(rel)) continue;
    if (metadata.isDirectory() && !metadata.isSymbolicLink()) {
      await collectContentEntries(appPath, ignoredPaths, path, entries);
    } else if (metadata.isSymbolicLink()) {
      entries.set(rel, `link:${await readlink(path)}`);
    } else if (metadata.isFile()) {
      // Tauri packaging normalizes modes (for example 0700 -> 0755 and
      // 0600 -> 0644). The patch does not copy invariant files, so the
      // official App's original modes are retained. Compare file identity by
      // type and bytes; any real content drift still fails closed.
      entries.set(rel, `file:${await sha256File(path)}`);
    } else {
      throw new Error(`unsupported App bundle entry: ${rel}`);
    }
  }
  return entries;
}

export async function hashCanonicalAppContent(appPath) {
  const entries = await collectContentEntries(appPath, new Set([
    'Contents/Resources/resources/.original_dns.txt',
  ]));
  const hash = createHash('sha256');
  for (const [path, identity] of [...entries.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    hash.update(`${path}\0${identity}\0`);
  }
  return hash.digest('hex');
}

async function collectInvariantEntries(appPath) {
  return collectContentEntries(appPath, IGNORED_GENERATOR_PATHS);
}

function compareInvariantEntries(official, adapter) {
  const differences = [];
  for (const path of new Set([...official.keys(), ...adapter.keys()])) {
    if (official.get(path) !== adapter.get(path)) differences.push(path);
  }
  if (differences.length > 0) {
    throw new Error(`Adapter build changes files outside the supported patch payload: ${differences.slice(0, 10).join(', ')}`);
  }
}

const installCommand = `#!/bin/zsh
set -u
PACKAGE_DIR="$(cd "$(dirname "$0")" && pwd -P)"
CLI="$(command -v clash-control-adapter 2>/dev/null || true)"
for CANDIDATE in /opt/homebrew/bin/clash-control-adapter /usr/local/bin/clash-control-adapter "$HOME/.local/bin/clash-control-adapter" "$HOME/.npm-global/bin/clash-control-adapter"; do
  if [[ -z "$CLI" && -x "$CANDIDATE" ]]; then CLI="$CANDIDATE"; fi
done
if [[ -z "$CLI" ]]; then
  echo "未找到 clash-control-adapter。请先安装 Clash Control MCP，再重新双击本文件。"
  read -r "?按回车键关闭..."
  exit 1
fi
"$CLI" patch-install --patch-package "$PACKAGE_DIR"
STATUS=$?
if [[ $STATUS -eq 0 ]]; then
  echo "补丁安装流程已完成。请按终端提示重启 Clash Verge 和 MCP 客户端。"
else
  echo "补丁安装失败或被安全检查阻止；原版应用不会被无验证覆盖。"
fi
read -r "?按回车键关闭..."
exit $STATUS
`;

const uninstallCommand = `#!/bin/zsh
set -u
CLI="$(command -v clash-control-adapter 2>/dev/null || true)"
for CANDIDATE in /opt/homebrew/bin/clash-control-adapter /usr/local/bin/clash-control-adapter "$HOME/.local/bin/clash-control-adapter" "$HOME/.npm-global/bin/clash-control-adapter"; do
  if [[ -z "$CLI" && -x "$CANDIDATE" ]]; then CLI="$CANDIDATE"; fi
done
if [[ -z "$CLI" ]]; then
  echo "未找到 clash-control-adapter。请先安装 Clash Control MCP。"
  read -r "?按回车键关闭..."
  exit 1
fi
"$CLI" patch-uninstall
STATUS=$?
read -r "?按回车键关闭..."
exit $STATUS
`;

const verifyCommand = `#!/bin/zsh
set -u
CLI="$(command -v clash-control-adapter 2>/dev/null || true)"
for CANDIDATE in /opt/homebrew/bin/clash-control-adapter /usr/local/bin/clash-control-adapter "$HOME/.local/bin/clash-control-adapter" "$HOME/.npm-global/bin/clash-control-adapter"; do
  if [[ -z "$CLI" && -x "$CANDIDATE" ]]; then CLI="$CANDIDATE"; fi
done
if [[ -z "$CLI" ]]; then
  echo "未找到 clash-control-adapter。请先安装 Clash Control MCP。"
  read -r "?按回车键关闭..."
  exit 1
fi
"$CLI" patch-verify
STATUS=$?
if [[ $STATUS -eq 0 ]]; then
  echo "Adapter 跨重启验收已完成。"
else
  echo "验收失败；安装器会按事务记录尝试恢复原版。请保留终端输出。"
fi
read -r "?按回车键关闭..."
exit $STATUS
`;

function packageReadme(manifest) {
  return `# Clash Verge 2.5.1 Adapter 无签名补丁

此补丁固定支持：

- macOS ${manifest.architecture}
- Clash Verge ${manifest.upstream.version}
- Adapter ${manifest.adapter.version}

Adapter 是完整产品的必需组件。安装前请先安装 Clash Control MCP，并完全退出 Clash Verge。双击 \`Install Adapter.command\` 即可。安装后重启 Clash Verge 和 MCP 客户端，再双击 \`Verify Adapter.command\` 完成验收。

安装器会严格检查官方 App 的签名、Bundle ID、版本、架构、规范化全内容哈希和主程序哈希；任何不匹配都会停止。安装前会创建完整可验证备份，失败时自动恢复。\`Uninstall Adapter.command\` 用于恢复原版。

这是无 Apple Developer ID、未公证的发布候选版。安装后的 App 使用本机 Ad-hoc 签名，macOS Gatekeeper 不会将其视为已认证开发者版本。请只从项目官方 GitHub 发布页获取，并对照 \`SHA256SUMS.txt\`。

补丁包不包含 Clash Verge 源码或完整 App；对应 GPL-3.0 修改源码在 https://github.com/huaqing0/clash-verge-adapter 提供。
`;
}

export async function createPatchPackage({
  officialApp,
  adapterApp,
  entitlementsPath,
  outputDir,
  patchVersion = '1.0.0-unsigned.1',
  allowUnsignedOfficialQa = false,
}) {
  if (process.platform !== 'darwin') throw new Error('Adapter patch generation is only supported on macOS');
  if (!SAFE_VERSION_RE.test(patchVersion)) throw new Error('patchVersion is invalid');
  const output = resolve(outputDir);
  if (await lstat(output).catch(() => null)) throw new Error('patch output directory already exists');

  const official = await inspectAdapterApp(officialApp, {
    requireAdapterManifest: false,
    allowKnownUpstreamRuntimeArtifacts: true,
    allowUnsignedQa: allowUnsignedOfficialQa,
    allowUnnotarizedQa: allowUnsignedOfficialQa,
  });
  if (!official.valid || official.manifest) {
    throw new Error(`official App is not an eligible baseline: ${official.errors.join('; ')}`);
  }
  const adapter = await inspectAdapterApp(adapterApp, {
    expectedVersion: official.version,
    allowUnsignedQa: true,
    allowUnnotarizedQa: true,
    requireAdapterManifest: true,
  });
  if (!adapter.valid) throw new Error(`Adapter App is invalid: ${adapter.errors.join('; ')}`);
  if (official.bundleId !== adapter.bundleId
    || official.version !== adapter.version
    || official.architecture !== adapter.architecture
    || official.architecture === 'universal2') {
    throw new Error('official and Adapter Apps do not have the same supported thin architecture/version');
  }
  if (official.version !== '2.5.1') throw new Error('patch generation is pinned to Clash Verge 2.5.1');

  compareInvariantEntries(
    await collectInvariantEntries(officialApp),
    await collectInvariantEntries(adapterApp),
  );
  const sourceExecutable = join(officialApp, MAIN_EXECUTABLE);
  const adapterExecutable = join(adapterApp, MAIN_EXECUTABLE);
  const sourceManifest = join(adapterApp, ADAPTER_MANIFEST);
  const entitlements = resolve(entitlementsPath);
  await readRegularFile(entitlements, { label: 'entitlements', maxBytes: MAX_ENTITLEMENTS_BYTES });
  const payloadDir = join(output, 'payload');
  await mkdir(payloadDir, { recursive: true, mode: 0o755 });
  const payloadExecutable = join(payloadDir, 'clash-verge');
  const payloadManifest = join(payloadDir, 'adapter-manifest.json');
  const payloadEntitlements = join(payloadDir, 'entitlements.plist');
  try {
    await copyFile(adapterExecutable, payloadExecutable);
    await chmod(payloadExecutable, 0o755);
    await copyFile(sourceManifest, payloadManifest);
    await chmod(payloadManifest, 0o644);
    await copyFile(entitlements, payloadEntitlements);
    await chmod(payloadEntitlements, 0o644);
    const adapterManifest = JSON.parse((await readFile(payloadManifest)).toString('utf8'));
    const manifest = {
      schemaVersion: PATCH_SCHEMA_VERSION,
      kind: EXPECTED_KIND,
      patchVersion,
      platform: 'macos',
      architecture: official.architecture,
      upstream: {
        bundleId: official.bundleId,
        version: official.version,
        contentSha256: await hashCanonicalAppContent(officialApp),
        executableSha256: await sha256File(sourceExecutable),
      },
      adapter: {
        version: adapterManifest.adapterVersion,
        buildId: adapterManifest.adapterBuildId,
        protocolVersion: adapterManifest.adapterProtocolVersion,
        executableSha256: await sha256File(payloadExecutable),
        manifestSha256: await sha256File(payloadManifest),
        entitlementsSha256: await sha256File(payloadEntitlements),
      },
      payload: {
        algorithm: 'replace-v1',
        executable: 'payload/clash-verge',
        adapterManifest: 'payload/adapter-manifest.json',
        entitlements: 'payload/entitlements.plist',
      },
      signing: { mode: 'adhoc', notarized: false },
    };
    await writeFile(join(output, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
    await writeFile(join(output, 'Install Adapter.command'), installCommand, { mode: 0o755 });
    await writeFile(join(output, 'Verify Adapter.command'), verifyCommand, { mode: 0o755 });
    await writeFile(join(output, 'Uninstall Adapter.command'), uninstallCommand, { mode: 0o755 });
    await writeFile(join(output, 'README.md'), packageReadme(manifest), { mode: 0o644 });
    const checksums = [
      `${await sha256File(join(output, 'manifest.json'))}  manifest.json`,
      `${await sha256File(join(output, 'Install Adapter.command'))}  Install Adapter.command`,
      `${await sha256File(join(output, 'Verify Adapter.command'))}  Verify Adapter.command`,
      `${await sha256File(join(output, 'Uninstall Adapter.command'))}  Uninstall Adapter.command`,
      `${await sha256File(join(output, 'README.md'))}  README.md`,
      `${await sha256File(payloadExecutable)}  payload/clash-verge`,
      `${await sha256File(payloadManifest)}  payload/adapter-manifest.json`,
      `${await sha256File(payloadEntitlements)}  payload/entitlements.plist`,
    ].join('\n');
    await writeFile(join(output, 'SHA256SUMS.txt'), `${checksums}\n`, { mode: 0o644 });
    const inspected = await inspectPatchPackage(output);
    return { outputDir: output, manifest: inspected.manifest };
  } catch (error) {
    await rm(output, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}
