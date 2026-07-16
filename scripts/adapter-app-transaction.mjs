// Safe macOS .app staging/install/restore primitives.
// All functions accept explicit paths so integration tests can run in isolated temp directories.

import { createHash, randomUUID } from 'node:crypto';
import {
  chmod, cp, lstat, mkdir, open, readFile, readlink, readdir, realpath, rename, rm, stat, writeFile,
} from 'node:fs/promises';
import { basename, dirname, join, parse, relative, resolve, sep } from 'node:path';
import { execFile } from 'node:child_process';
import { constants as fsConstants } from 'node:fs';
import { isIP } from 'node:net';

const EXPECTED_BUNDLE_ID = 'io.github.clash-verge-rev.clash-verge-rev';
const UPSTREAM_DNS_RUNTIME_ARTIFACT = join(
  'Contents',
  'Resources',
  'resources',
  '.original_dns.txt',
);
const SAFE_OPERATION_ID = /^[A-Za-z0-9_-]{1,128}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const RECOVERABLE_INSTALL_STATES = new Set([
  'BACKUP_VERIFIED',
  'ORIGINAL_DISPLACED',
  'ADAPTER_INSTALLED',
  'COMMITTED',
  'ROLLED_BACK',
  'RECOVERED',
  'RECOVERY_REQUIRED',
]);
const STATES_REQUIRING_ORIGINAL_HASH = new Set([
  'BACKUP_VERIFIED',
  'ORIGINAL_DISPLACED',
  'ADAPTER_INSTALLED',
  'COMMITTED',
  'RECOVERY_REQUIRED',
]);

function execFileText(command, args) {
  return new Promise((resolvePromise, reject) => {
    execFile(command, args, { encoding: 'utf8' }, (error, stdout, stderr) => {
      if (error) reject(new Error(`${command} failed: ${(stderr || error.message).trim()}`));
      else resolvePromise(stdout.trim());
    });
  });
}

function execFileResult(command, args) {
  return new Promise((resolvePromise) => {
    execFile(command, args, { encoding: 'utf8' }, (error, stdout, stderr) => {
      resolvePromise({
        ok: !error,
        stdout: stdout ?? '',
        stderr: stderr ?? '',
      });
    });
  });
}

async function inspectUpstreamDnsRuntimeArtifact(appPath) {
  const artifactPath = join(appPath, UPSTREAM_DNS_RUNTIME_ARTIFACT);
  let handle;
  try {
    handle = await open(artifactPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (error) {
    return error?.code === 'ENOENT'
      ? { present: false, valid: false, artifactPath }
      : { present: true, valid: false, artifactPath, error: 'runtime artifact cannot be opened safely' };
  }
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.nlink !== 1) {
      return { present: true, valid: false, artifactPath, error: 'runtime artifact must be a single-link regular file' };
    }
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      return { present: true, valid: false, artifactPath, error: 'runtime artifact owner mismatch' };
    }
    const mode = metadata.mode & 0o777;
    if ((mode & 0o133) !== 0) {
      return { present: true, valid: false, artifactPath, error: 'runtime artifact is executable or writable by other users' };
    }
    if (metadata.size < 1 || metadata.size > 4096) {
      return { present: true, valid: false, artifactPath, error: 'runtime artifact size is invalid' };
    }
    const content = (await handle.readFile('utf8')).trim();
    const values = content.split(/\s+/).filter(Boolean);
    if (content !== 'empty'
      && (values.length === 0 || values.length > 64 || values.some((value) => isIP(value) === 0))) {
      return { present: true, valid: false, artifactPath, error: 'runtime artifact content is invalid' };
    }
    return { present: true, valid: true, artifactPath };
  } finally {
    await handle.close();
  }
}

async function copyAppBundle(source, destination) {
  if (process.platform === 'darwin') {
    await execFileText('/usr/bin/ditto', ['--rsrc', '--extattr', '--acl', source, destination]);
  } else {
    await cp(source, destination, { recursive: true, preserveTimestamps: true, errorOnExist: true });
  }
}

async function fsyncFile(path) {
  const handle = await open(path, 'r');
  try { await handle.sync(); } finally { await handle.close(); }
}

async function fsyncDirectory(path) {
  const handle = await open(path, 'r');
  try { await handle.sync(); } finally { await handle.close(); }
}

async function readPrivateJson(path, maxBytes = 64 * 1024) {
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.nlink !== 1) throw new Error('private JSON must be a single-link regular file');
    if ((metadata.mode & 0o077) !== 0) throw new Error('private JSON permissions are too broad');
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) throw new Error('private JSON owner mismatch');
    if (metadata.size > maxBytes) throw new Error('private JSON is too large');
    return JSON.parse(await handle.readFile('utf8'));
  } finally {
    await handle.close();
  }
}

export async function readPrivateJsonFile(path, maxBytes = 64 * 1024) {
  return readPrivateJson(path, maxBytes);
}

function assertContained(parent, child) {
  const base = resolve(parent);
  const candidate = resolve(child);
  if (candidate !== base && !candidate.startsWith(`${base}${sep}`)) {
    throw new Error(`path escapes parent: ${candidate}`);
  }
}

async function ensureRealDirectory(path, mode = 0o700) {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  for (const segment of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, segment);
    let metadata = await lstat(current).catch((error) => {
      if (error?.code === 'ENOENT') return null;
      throw error;
    });
    if (!metadata) {
      await mkdir(current, { mode });
      metadata = await lstat(current);
    }
    if (metadata.isSymbolicLink()
      && process.platform === 'darwin'
      && (current === '/var' || current === '/tmp')) {
      current = await realpath(current);
      continue;
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`directory path contains a non-directory or symlink: ${current}`);
    }
  }
  const metadata = await lstat(absolute);
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`directory owner mismatch: ${absolute}`);
  }
  await chmod(absolute, mode);
}

/** Validate an existing directory chain without creating or following links. */
async function assertExistingRealDirectory(
  path,
  label = 'directory',
  { requireOwner = true, allowMacApplicationsParent = false } = {},
) {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  for (const segment of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, segment);
    const metadata = await lstat(current).catch((error) => {
      if (error?.code === 'ENOENT') return null;
      throw error;
    });
    if (!metadata) throw new Error(`${label} is missing: ${current}`);
    if (metadata.isSymbolicLink()
      && process.platform === 'darwin'
      && (current === '/var' || current === '/tmp')) {
      current = await realpath(current);
      continue;
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new Error(`${label} contains a non-directory or symlink: ${current}`);
    }
  }
  const metadata = await lstat(current);
  if (requireOwner && typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`${label} owner mismatch: ${absolute}`);
  }
  const isStandardMacApplicationsParent = allowMacApplicationsParent
    && process.platform === 'darwin'
    && absolute === '/Applications'
    && metadata.uid === 0
    && (metadata.mode & 0o002) === 0;
  if ((metadata.mode & 0o022) !== 0 && !isStandardMacApplicationsParent) {
    throw new Error(`${label} must not be group/world writable: ${absolute}`);
  }
}

async function walkBundle(root, current = root, entries = []) {
  const names = (await readdir(current)).sort();
  for (const name of names) {
    const path = join(current, name);
    const metadata = await lstat(path);
    const rel = relative(root, path);
    if (metadata.isSymbolicLink()) {
      entries.push({ type: 'link', rel, mode: metadata.mode & 0o7777, target: await readlink(path) });
    } else if (metadata.isDirectory()) {
      entries.push({ type: 'dir', rel, mode: metadata.mode & 0o7777 });
      await walkBundle(root, path, entries);
    } else if (metadata.isFile()) {
      entries.push({ type: 'file', rel, mode: metadata.mode & 0o7777, size: metadata.size, path });
    } else {
      throw new Error(`unsupported bundle entry type: ${path}`);
    }
  }
  return entries;
}

/** Deterministic content hash for an .app directory, including paths, modes and symlinks. */
export async function hashAppBundle(appPath) {
  const metadata = await lstat(appPath);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error(`Adapter Build must be a real .app directory: ${appPath}`);
  }
  const entries = await walkBundle(appPath);
  const dnsRuntimeArtifact = await inspectUpstreamDnsRuntimeArtifact(appPath);
  if (dnsRuntimeArtifact.present && !dnsRuntimeArtifact.valid) {
    throw new Error(
      `invalid upstream DNS runtime artifact: ${dnsRuntimeArtifact.error ?? 'validation failed'}`,
    );
  }
  const hash = createHash('sha256');
  for (const entry of entries) {
    // Clash Verge writes and removes this one upstream-owned runtime file from
    // inside its signed bundle. Its bytes are not part of the installed code or
    // resources identity, but accepting it without validation would weaken the
    // bundle CAS. Validate the exact path above, then omit only that entry so
    // legitimate DNS state changes do not invalidate installation journals.
    if (entry.rel === UPSTREAM_DNS_RUNTIME_ARTIFACT) continue;
    hash.update(`${entry.type}\0${entry.rel}\0${entry.mode}\0`);
    if (entry.type === 'link') hash.update(`${entry.target}\0`);
    if (entry.type === 'file') {
      hash.update(`${entry.size}\0`);
      hash.update(await readFile(entry.path));
    }
  }
  return hash.digest('hex');
}

async function plistValue(infoPlist, key) {
  return execFileText('/usr/bin/plutil', ['-extract', key, 'raw', '-o', '-', infoPlist]);
}

async function machOArchitectures(executable) {
  const normalize = (value) => value === 'arm64e' ? 'arm64' : value;
  try {
    const output = await execFileText('/usr/bin/lipo', ['-archs', executable]);
    return [...new Set(output.split(/\s+/).filter(Boolean).map(normalize))].sort();
  } catch {
    const output = await execFileText('/usr/bin/file', [executable]);
    return [...new Set(['arm64', 'x86_64'].filter((arch) => output.includes(arch)))].sort();
  }
}

/** Validate a concrete staged .app bundle. Unsigned builds require explicit QA opt-in. */
export async function inspectAdapterApp(appPath, options = {}) {
  const {
    expectedBundleId = EXPECTED_BUNDLE_ID,
    expectedVersion = null,
    expectedProtocolVersion = 'v1',
    allowUnsignedQa = false,
    allowUnnotarizedQa = allowUnsignedQa,
    requireAdapterManifest = true,
    allowKnownUpstreamRuntimeArtifacts = false,
  } = options;
  const errors = [];
  let metadata;
  try { metadata = await lstat(appPath); } catch { return { valid: false, appPath, errors: ['app bundle not found'] }; }
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) errors.push('app bundle must be a non-symlink directory');

  const infoPlist = join(appPath, 'Contents', 'Info.plist');
  let bundleId = null;
  let version = null;
  try { bundleId = await plistValue(infoPlist, 'CFBundleIdentifier'); } catch { errors.push('cannot read CFBundleIdentifier'); }
  try { version = await plistValue(infoPlist, 'CFBundleShortVersionString'); } catch { errors.push('cannot read CFBundleShortVersionString'); }
  if (bundleId && bundleId !== expectedBundleId) errors.push(`unexpected Bundle ID: ${bundleId}`);
  if (expectedVersion && version !== expectedVersion) errors.push(`unexpected version: ${version}`);

  const executable = join(appPath, 'Contents', 'MacOS', 'clash-verge');
  let architecture = null;
  let architectures = [];
  try {
    architectures = await machOArchitectures(executable);
    architecture = architectures.length === 1 ? architectures[0] : architectures.length > 1 ? 'universal2' : 'unknown';
    if (architectures.length === 0) errors.push('unsupported executable architecture');
    const hostArchitecture = process.arch === 'x64' ? 'x86_64' : process.arch;
    if (!architectures.includes(hostArchitecture)) {
      errors.push(`App does not contain the host architecture: ${hostArchitecture}`);
    }
  } catch { errors.push('required clash-verge executable missing'); }
  for (const sidecar of ['verge-mihomo', 'verge-mihomo-alpha']) {
    const sidecarPath = join(appPath, 'Contents', 'MacOS', sidecar);
    const sidecarStat = await lstat(sidecarPath).catch(() => null);
    if (!sidecarStat?.isFile() || (sidecarStat.mode & 0o111) === 0) {
      errors.push(`required executable sidecar missing: ${sidecar}`);
      continue;
    }
    try {
      const sidecarArchitectures = await machOArchitectures(sidecarPath);
      if (JSON.stringify(sidecarArchitectures) !== JSON.stringify(architectures)) {
        errors.push(`${sidecar} architectures do not match clash-verge executable`);
      }
    } catch {
      errors.push(`cannot inspect sidecar architecture: ${sidecar}`);
    }
  }

  let signed = false;
  let signatureNormalized = false;
  const knownRuntimeArtifacts = [];
  const signatureResult = await execFileResult('/usr/bin/codesign', [
    '--verify', '--deep', '--strict', '--verbose=2', appPath,
  ]);
  if (signatureResult.ok) {
    signed = true;
  } else if (allowKnownUpstreamRuntimeArtifacts) {
    const artifact = await inspectUpstreamDnsRuntimeArtifact(appPath);
    const diagnosticPaths = signatureResult.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => line.match(/^file added: (.+)$/)?.[1] ?? null);
    const diagnosticArtifactPath = diagnosticPaths.length === 1 && diagnosticPaths[0]
      ? await realpath(diagnosticPaths[0]).catch(() => null)
      : null;
    const expectedArtifactPath = artifact.present
      ? await realpath(artifact.artifactPath).catch(() => null)
      : null;
    const onlyKnownArtifact = artifact.valid
      && diagnosticPaths.length === 1
      && diagnosticArtifactPath !== null
      && diagnosticArtifactPath === expectedArtifactPath;
    if (onlyKnownArtifact) {
      const codeOnly = await execFileResult('/usr/bin/codesign', [
        '--verify', '--deep', '--strict', '--ignore-resources', appPath,
      ]);
      if (codeOnly.ok) {
        signed = true;
        signatureNormalized = true;
        knownRuntimeArtifacts.push(UPSTREAM_DNS_RUNTIME_ARTIFACT);
      }
    }
  }
  if (!signed && !allowUnsignedQa) errors.push('app bundle is not validly signed');

  let notarized = false;
  if (signatureNormalized) {
    const stapler = await execFileResult('/usr/bin/xcrun', ['stapler', 'validate', appPath]);
    notarized = stapler.ok;
  } else {
    const gatekeeper = await execFileResult('/usr/sbin/spctl', [
      '--assess', '--type', 'execute', '--verbose=4', appPath,
    ]);
    notarized = gatekeeper.ok;
  }
  if (!notarized && !allowUnnotarizedQa) errors.push('app bundle is not notarized/accepted by Gatekeeper');

  const directManifestPath = join(appPath, 'Contents', 'Resources', 'adapter-manifest.json');
  const nestedManifestPath = join(appPath, 'Contents', 'Resources', 'resources', 'adapter-manifest.json');
  const manifestPath = (await lstat(directManifestPath).catch(() => null)) ? directManifestPath : nestedManifestPath;
  let manifest = null;
  try {
    manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
    if (manifest.adapterProtocolVersion !== expectedProtocolVersion) {
      errors.push(`unsupported adapter protocol: ${manifest.adapterProtocolVersion ?? 'missing'}`);
    }
    if (typeof manifest.adapterVersion !== 'string' || manifest.adapterVersion.length === 0) {
      errors.push('manifest adapterVersion missing');
    }
    if (typeof manifest.adapterBuildId !== 'string' || manifest.adapterBuildId.length === 0) {
      errors.push('manifest adapterBuildId missing');
    }
    if (manifest.upstreamUpdaterPolicy !== 'disabled') {
      errors.push('manifest must disable the upstream updater');
    }
    if (manifest.platform !== 'macos') {
      errors.push(`unsupported manifest platform: ${manifest.platform ?? 'missing'}`);
    }
    if (version && manifest.upstreamVergeTag && manifest.upstreamVergeTag !== `v${version}`) {
      errors.push('manifest upstreamVergeTag does not match bundle version');
    }
    if (!Array.isArray(manifest.architectures)
      || manifest.architectures.some((arch) => !['arm64', 'x86_64'].includes(arch))) {
      errors.push('manifest architectures must be an array');
    } else {
      const declaredArchitectures = [...new Set(manifest.architectures)].sort();
      if (JSON.stringify(declaredArchitectures) !== JSON.stringify(architectures)) {
        errors.push(`manifest architectures do not exactly match bundle: declared=${declaredArchitectures.join(',')} actual=${architectures.join(',')}`);
      }
    }
  } catch {
    if (requireAdapterManifest) errors.push('required adapter-manifest.json missing or invalid');
  }

  let hash = null;
  try { hash = await hashAppBundle(appPath); } catch (error) { errors.push(`bundle hash failed: ${error.message}`); }
  return {
    valid: errors.length === 0,
    appPath,
    bundleId,
    version,
    architecture,
    architectures,
    signed,
    notarized,
    signatureNormalized,
    knownRuntimeArtifacts,
    manifest,
    hash,
    errors,
  };
}

/** Copy a source build into a private staging directory and verify copy integrity. */
export async function stageAdapterApp(sourceApp, stagingRoot, options = {}) {
  const source = await inspectAdapterApp(sourceApp, options);
  if (!source.valid) throw new Error(`Adapter Build validation failed: ${source.errors.join('; ')}`);
  await mkdir(stagingRoot, { recursive: true, mode: 0o700 });
  const stageId = `stage-${Date.now()}-${randomUUID()}`;
  const stageDir = join(stagingRoot, stageId);
  const stagedApp = join(stageDir, basename(sourceApp));
  assertContained(stagingRoot, stagedApp);
  await mkdir(stageDir, { mode: 0o700 });
  try {
    await copyAppBundle(sourceApp, stagedApp);
    const staged = await inspectAdapterApp(stagedApp, options);
    if (!staged.valid) throw new Error(`staged Adapter Build invalid: ${staged.errors.join('; ')}`);
    if (source.hash !== staged.hash) throw new Error('staged bundle hash does not match source');
    await fsyncDirectory(stageDir);
    return { stageDir, stagedApp, inspection: staged };
  } catch (error) {
    await rm(stageDir, { recursive: true, force: true });
    throw error;
  }
}

async function copyAndVerifyApp(source, destination) {
  await copyAppBundle(source, destination);
  const [sourceHash, destinationHash] = await Promise.all([hashAppBundle(source), hashAppBundle(destination)]);
  if (sourceHash !== destinationHash) throw new Error('App backup copy hash mismatch');
  return destinationHash;
}

/** Create a durable, verified App backup before any outer transaction write. */
export async function createVerifiedAppBackup({ sourceApp, backupApp, backupRoot, expectedHash = null }) {
  assertContained(backupRoot, backupApp, 'App backup');
  await ensureRealDirectory(backupRoot);
  await ensureRealDirectory(dirname(backupApp));
  if (await lstat(backupApp).catch((error) => {
    if (error?.code === 'ENOENT') return null;
    throw error;
  })) {
    throw new Error(`App backup already exists: ${backupApp}`);
  }
  try {
    const hash = await copyAndVerifyApp(sourceApp, backupApp);
    if (expectedHash && hash !== expectedHash) throw new Error('App changed after preflight');
    await fsyncDirectory(dirname(backupApp));
    return { exists: true, hash, backupPath: backupApp };
  } catch (error) {
    await rm(backupApp, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function removeVerifiedDisplacedApp(journal) {
  const metadata = await lstat(journal.displacedApp).catch((error) => {
    if (error?.code === 'ENOENT') return null;
    throw error;
  });
  if (!metadata) return { removed: false, missing: true };
  let matches = false;
  try {
    matches = await hashAppBundle(journal.displacedApp) === journal.originalHash;
  } catch { /* preserve any object that cannot be verified as the displaced App */ }
  if (!matches) {
    journal.cleanupDeferredAt = journal.cleanupDeferredAt ?? new Date().toISOString();
    journal.cleanupDeferredReason = 'displaced App hash mismatch; preserved for manual inspection';
    return { removed: false, missing: false };
  }
  await rm(journal.displacedApp, { recursive: true, force: true });
  journal.cleanupCompletedAt = new Date().toISOString();
  delete journal.cleanupDeferredAt;
  delete journal.cleanupDeferredReason;
  return { removed: true, missing: false };
}

/**
 * Replace targetApp with stagedApp using rename, keeping a verified durable backup.
 * Callers must stage on the same filesystem as targetApp; otherwise the operation stops.
 */
export async function installStagedApp({
  stagedApp,
  targetApp,
  backupRoot,
  faultAt = null,
  keepDisplaced = false,
  expectedStagedHash = null,
  expectedTargetHash = null,
  beforeSwap = null,
  beforeCommit = null,
}) {
  const targetParent = dirname(targetApp);
  const [stageStat, parentStat] = await Promise.all([stat(stagedApp), stat(targetParent)]);
  if (stageStat.dev !== parentStat.dev) throw new Error('staged App and target must be on the same filesystem');
  const stagedHash = await hashAppBundle(stagedApp);
  if (expectedStagedHash && stagedHash !== expectedStagedHash) {
    throw new Error('staged App changed after validation');
  }
  await ensureRealDirectory(backupRoot);
  const operationId = `install-${Date.now()}-${randomUUID()}`;
  const operationDir = join(backupRoot, operationId);
  const backupApp = join(operationDir, basename(targetApp));
  const journalPath = join(operationDir, 'transaction.json');
  const displacedApp = join(targetParent, `.${basename(targetApp)}.pre-adapter-${operationId}`);
  assertContained(backupRoot, backupApp);
  await mkdir(operationDir, { mode: 0o700 });
  let displaced = false;
  let installed = false;
  let committed = false;
  let originalHash = null;
  let installedHash = null;
  try {
    originalHash = await copyAndVerifyApp(targetApp, backupApp);
    if (expectedTargetHash && originalHash !== expectedTargetHash) {
      throw new Error('target App changed after preflight');
    }
    const journal = {
      schemaVersion: 1,
      operationId,
      kind: 'install',
      state: 'BACKUP_VERIFIED',
      targetApp,
      stagedApp,
      backupApp,
      displacedApp,
      keepDisplaced,
      originalHash,
      updatedAt: new Date().toISOString(),
    };
    await writePrivateJsonAtomic(journalPath, journal);
    await fsyncDirectory(operationDir);
    if (faultAt === 'after-backup') throw new Error('fault injection: after-backup');
    if (beforeSwap) await beforeSwap();
    await rename(targetApp, displacedApp);
    displaced = true;
    journal.state = 'ORIGINAL_DISPLACED';
    journal.updatedAt = new Date().toISOString();
    await writePrivateJsonAtomic(journalPath, journal);
    if (faultAt === 'after-displace') throw new Error('fault injection: after-displace');
    await rename(stagedApp, targetApp);
    installed = true;
    journal.state = 'ADAPTER_INSTALLED';
    journal.updatedAt = new Date().toISOString();
    await writePrivateJsonAtomic(journalPath, journal);
    if (faultAt === 'after-install') throw new Error('fault injection: after-install');
    installedHash = await hashAppBundle(targetApp);
    if (installedHash !== stagedHash) throw new Error('installed App hash does not match staged App');
    await fsyncDirectory(targetParent);
    // Give the outer install/upgrade transaction a durable chance to record
    // its rollback source before this inner App transaction commits. If the
    // callback fails (or the process is killed before COMMITTED), the normal
    // inner recovery path still restores the displaced App.
    if (beforeCommit) {
      await beforeCommit({
        operationId,
        backupApp,
        journalPath,
        originalHash,
        installedHash,
        stagedHash,
      });
    }
    journal.installedHash = installedHash;
    journal.state = 'COMMITTED';
    journal.updatedAt = new Date().toISOString();
    await writePrivateJsonAtomic(journalPath, journal);
    committed = true;

    // COMMITTED is the transaction boundary. Cleanup failures must never remove
    // the newly installed App; the next run can finish cleanup from the journal.
    let cleanupPending = false;
    if (!keepDisplaced) {
      try {
        const cleanup = await removeVerifiedDisplacedApp(journal);
        displaced = !cleanup.removed && !cleanup.missing;
        cleanupPending = displaced;
        journal.updatedAt = new Date().toISOString();
        await writePrivateJsonAtomic(journalPath, journal);
        await fsyncDirectory(targetParent);
      } catch {
        cleanupPending = true;
      }
    }
    return {
      operationId,
      backupApp,
      journalPath,
      originalHash,
      installedHash,
      stagedHash,
      displacedApp: keepDisplaced || cleanupPending ? displacedApp : null,
      cleanupPending,
    };
  } catch (error) {
    if (committed) {
      return {
        operationId,
        backupApp,
        journalPath,
        originalHash,
        installedHash,
        displacedApp: displaced ? displacedApp : null,
        cleanupPending: true,
      };
    }
    if (installed) await rm(targetApp, { recursive: true, force: true });
    if (displaced) await rename(displacedApp, targetApp);
    await writePrivateJsonAtomic(journalPath, {
      schemaVersion: 1,
      operationId,
      kind: 'install',
      state: 'ROLLED_BACK',
      targetApp,
      stagedApp,
      backupApp,
      displacedApp,
      error: error instanceof Error ? error.message : String(error),
      updatedAt: new Date().toISOString(),
    }).catch(() => {});
    await fsyncDirectory(targetParent).catch(() => {});
    throw error;
  }
}

/** Recover journaled App replacements interrupted between the two renames. */
export async function recoverInterruptedAppTransactions(
  backupRoot,
  { dryRun = false, expectedTargetApp = null } = {},
) {
  if (typeof expectedTargetApp !== 'string' || expectedTargetApp.length === 0) {
    throw new Error('expectedTargetApp is required for safe App transaction recovery');
  }
  const fixedTargetApp = resolve(expectedTargetApp);
  if (!(await lstat(backupRoot).catch(() => null))?.isDirectory()) return [];
  await assertExistingRealDirectory(backupRoot, 'transaction backup root');
  await assertExistingRealDirectory(dirname(fixedTargetApp), 'target App parent', {
    requireOwner: false,
    allowMacApplicationsParent: true,
  });
  const recovered = [];
  for (const name of (await readdir(backupRoot)).sort()) {
    const operationDir = join(backupRoot, name);
    const operationMetadata = await lstat(operationDir).catch(() => null);
    if (!operationMetadata?.isDirectory() || operationMetadata.isSymbolicLink()) {
      throw new Error(`RECOVERY_REQUIRED: invalid transaction directory ${operationDir}`);
    }
    await assertExistingRealDirectory(operationDir, 'transaction directory');
    const journalPath = join(operationDir, 'transaction.json');
    if (!(await lstat(journalPath).catch(() => null))) continue;
    let journal;
    try { journal = await readPrivateJson(journalPath); } catch (error) {
      throw new Error(`RECOVERY_REQUIRED: invalid transaction journal ${journalPath}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (journal.schemaVersion !== 1
      || journal.kind !== 'install'
      || typeof journal.operationId !== 'string'
      || !SAFE_OPERATION_ID.test(journal.operationId)
      || journal.operationId !== name
      || !RECOVERABLE_INSTALL_STATES.has(journal.state)
      || typeof journal.targetApp !== 'string'
      || typeof journal.stagedApp !== 'string'
      || typeof journal.backupApp !== 'string'
      || typeof journal.displacedApp !== 'string'
      || (STATES_REQUIRING_ORIGINAL_HASH.has(journal.state)
        && !SHA256_RE.test(journal.originalHash))
      || (journal.state === 'COMMITTED' && !SHA256_RE.test(journal.installedHash))) {
      throw new Error(`RECOVERY_REQUIRED: incomplete transaction journal ${journalPath}`);
    }
    if (resolve(journal.targetApp) !== fixedTargetApp) {
      throw new Error(`RECOVERY_REQUIRED: transaction target does not match expected App for ${journal.operationId}`);
    }
    assertContained(backupRoot, journal.backupApp);
    const expectedDisplacedApp = join(
      dirname(fixedTargetApp),
      `.${basename(fixedTargetApp)}.pre-adapter-${journal.operationId}`,
    );
    if (resolve(journal.displacedApp) !== resolve(expectedDisplacedApp)) {
      throw new Error(`RECOVERY_REQUIRED: invalid displaced App path for ${journal.operationId}`);
    }
    if (['ROLLED_BACK', 'RECOVERED'].includes(journal.state)) continue;
    await assertExistingRealDirectory(dirname(journal.backupApp), 'transaction App backup parent');
    if (journal.state === 'COMMITTED') {
      const displacedExists = Boolean(await lstat(journal.displacedApp).catch(() => null));
      const targetExists = Boolean(await lstat(journal.targetApp).catch(() => null));
      if (dryRun) {
        if (!targetExists) {
          recovered.push({ operationId: journal.operationId, ok: false, wouldRecover: true });
          continue;
        }
        if (!displacedExists) continue;
        const targetHash = await hashAppBundle(journal.targetApp);
        if (targetHash !== journal.installedHash && targetHash !== journal.originalHash) {
          throw new Error(`RECOVERY_REQUIRED for ${journal.operationId}: committed target hash mismatch`);
        }
        if (displacedExists) {
          recovered.push({ operationId: journal.operationId, ok: false, wouldCleanup: true });
        }
        continue;
      }
      if (!targetExists) {
        let displacedVerified = false;
        try {
          if (!displacedExists) throw new Error('displaced App is missing');
          displacedVerified = await hashAppBundle(journal.displacedApp) === journal.originalHash;
        } catch { /* fall back to the durable verified backup below */ }
        if (displacedVerified) {
          await rename(journal.displacedApp, journal.targetApp);
        } else {
          const backupExists = Boolean(await lstat(journal.backupApp).catch(() => null));
          if (!backupExists || await hashAppBundle(journal.backupApp) !== journal.originalHash) {
            throw new Error('committed rollback sources do not match original App hash');
          }
          await copyAndVerifyApp(journal.backupApp, journal.targetApp);
          if (displacedExists) await removeVerifiedDisplacedApp(journal);
        }
        journal.state = 'RECOVERED';
        journal.recoveredAt = new Date().toISOString();
      } else {
        // No displaced App means this committed transaction already finished
        // all cleanup. It is durable history, not a perpetual integrity lock on
        // the target path: a later verified upgrade is allowed to change the
        // target App hash. Current-install integrity belongs to the outer
        // acceptance/lineage record.
        if (!displacedExists) continue;
        const targetHash = await hashAppBundle(journal.targetApp);
        if (targetHash !== journal.installedHash) {
          // A later outer installation step may have failed after this App
          // transaction committed and then restored the verified official
          // backup. Treat that exact original hash as an intentional outer
          // rollback, not corruption. Any other target still fails closed.
          if (targetHash === journal.originalHash) {
            if (displacedExists) await removeVerifiedDisplacedApp(journal);
            journal.state = 'RECOVERED';
            journal.recoveredAt = new Date().toISOString();
            journal.recoveryReason = 'outer transaction restored original App';
            journal.updatedAt = journal.recoveredAt;
            await writePrivateJsonAtomic(journalPath, journal);
            await fsyncDirectory(dirname(journal.targetApp));
            recovered.push({ operationId: journal.operationId, ok: true });
            continue;
          }
          journal.state = 'RECOVERY_REQUIRED';
          journal.error = 'committed target hash mismatch';
          journal.updatedAt = new Date().toISOString();
          await writePrivateJsonAtomic(journalPath, journal);
          throw new Error(`RECOVERY_REQUIRED for ${journal.operationId}: committed target hash mismatch`);
        }
        if (journal.keepDisplaced === true) {
          journal.cleanupDeferredAt = journal.cleanupDeferredAt ?? new Date().toISOString();
        } else {
          await removeVerifiedDisplacedApp(journal);
        }
      }
      journal.updatedAt = new Date().toISOString();
      await writePrivateJsonAtomic(journalPath, journal);
      await fsyncDirectory(dirname(journal.targetApp));
      recovered.push({ operationId: journal.operationId, ok: true });
      continue;
    }
    if (dryRun) {
      recovered.push({ operationId: journal.operationId, ok: false, wouldRecover: true });
      continue;
    }
    const displacedExists = Boolean(await lstat(journal.displacedApp).catch(() => null));
    const targetExists = Boolean(await lstat(journal.targetApp).catch(() => null));
    try {
      if (displacedExists) {
        if (await hashAppBundle(journal.displacedApp) !== journal.originalHash) {
          throw new Error('displaced original App hash mismatch');
        }
        if (targetExists) await rm(journal.targetApp, { recursive: true, force: true });
        await rename(journal.displacedApp, journal.targetApp);
      } else if (targetExists && await hashAppBundle(journal.targetApp) === journal.originalHash) {
        // The original App was already restored before the previous process
        // stopped; no target mutation is necessary.
      } else if (await lstat(journal.backupApp).catch(() => null)) {
        if (await hashAppBundle(journal.backupApp) !== journal.originalHash) {
          throw new Error('official App backup hash mismatch');
        }
        if (targetExists) await rm(journal.targetApp, { recursive: true, force: true });
        await copyAndVerifyApp(journal.backupApp, journal.targetApp);
      } else {
        throw new Error('no verified original App rollback source is available');
      }
      journal.state = 'RECOVERED';
      journal.recoveredAt = new Date().toISOString();
      journal.updatedAt = journal.recoveredAt;
      await writePrivateJsonAtomic(journalPath, journal);
      recovered.push({ operationId: journal.operationId, ok: true });
    } catch (error) {
      journal.state = 'RECOVERY_REQUIRED';
      journal.error = error instanceof Error ? error.message : String(error);
      journal.updatedAt = new Date().toISOString();
      await writePrivateJsonAtomic(journalPath, journal).catch(() => {});
      throw new Error(`RECOVERY_REQUIRED for ${journal.operationId}: ${journal.error}`);
    }
  }
  return recovered;
}

/** Restore a verified official backup while preserving the current Adapter App on failure. */
export async function restoreOfficialApp({
  backupApp,
  targetApp,
  stagingRoot,
  journalRoot = join(stagingRoot, 'restore-transactions'),
  faultAt = null,
  keepDisplaced = false,
  allowUnsignedQa = false,
  expectedTargetHash = null,
  beforeSwap = null,
}) {
  const stage = await stageAdapterApp(backupApp, stagingRoot, {
    allowUnsignedQa,
    allowUnnotarizedQa: allowUnsignedQa,
    requireAdapterManifest: false,
    allowKnownUpstreamRuntimeArtifacts: true,
  });
  try {
    const transaction = await installStagedApp({
      stagedApp: stage.stagedApp,
      targetApp,
      backupRoot: journalRoot,
      faultAt: faultAt === 'after-restore' ? 'after-install' : faultAt,
      keepDisplaced,
      expectedStagedHash: stage.inspection.hash,
      expectedTargetHash,
      beforeSwap,
    });
    return {
      operationId: transaction.operationId,
      restoredHash: transaction.installedHash,
      displacedApp: transaction.displacedApp,
      journalPath: transaction.journalPath,
      cleanupPending: transaction.cleanupPending,
    };
  } catch (error) {
    throw error;
  } finally {
    await rm(stage.stageDir, { recursive: true, force: true }).catch(() => {});
  }
}

/** Atomic private JSON manifest write used by installation records. */
export async function writePrivateJsonAtomic(path, value) {
  const parent = dirname(path);
  await ensureRealDirectory(parent);
  const parentMetadata = await lstat(parent);
  if (!parentMetadata.isDirectory() || parentMetadata.isSymbolicLink()) {
    throw new Error(`private JSON parent must be a real directory: ${parent}`);
  }
  if (typeof process.getuid === 'function' && parentMetadata.uid !== process.getuid()) {
    throw new Error(`private JSON parent owner mismatch: ${parent}`);
  }
  await chmod(parent, 0o700);
  const tmp = join(parent, `.${basename(path)}.${process.pid}.${randomUUID()}.tmp`);
  assertContained(parent, tmp);
  try {
    await writeFile(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    await fsyncFile(tmp);
    await rename(tmp, path);
    // rename is the commit boundary. A directory-fsync failure cannot be
    // reported as a pre-commit failure because callers would then roll back
    // state that is already visible at the destination path.
    await fsyncDirectory(parent).catch(() => {});
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => {});
    throw error;
  }
}
