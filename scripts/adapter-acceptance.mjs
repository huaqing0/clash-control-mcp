// Durable, private, cross-restart acceptance journal for Adapter install/upgrade.
//
// The journal contains only paths, existence bits and SHA-256 hashes. File
// contents (including credentials and Controller secrets) live only in private
// backup files and are never serialized into the journal.

import { createHash, randomUUID } from 'node:crypto';
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readlink,
  rename,
  rm,
  unlink,
} from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { hashAppBundle } from './adapter-app-transaction.mjs';

export const ACCEPTANCE_SCHEMA_VERSION = 1;
export const ACCEPTANCE_KIND = 'adapter-acceptance';
export const ACCEPTANCE_STATES = Object.freeze([
  'PREPARED',
  'PENDING_RESTART',
  'RECOVERING',
  'VERIFIED',
  'FAILED_RECOVERED',
  'RECOVERY_REQUIRED',
]);

const ACTIVE_STATES = new Set([
  'PREPARED',
  'PENDING_RESTART',
  'RECOVERING',
  'RECOVERY_REQUIRED',
]);
const TERMINAL_STATES = new Set(['VERIFIED', 'FAILED_RECOVERED']);
const TRANSITIONS = new Map([
  ['PREPARED', new Set(['PENDING_RESTART', 'RECOVERING', 'RECOVERY_REQUIRED'])],
  ['PENDING_RESTART', new Set(['RECOVERING', 'VERIFIED', 'RECOVERY_REQUIRED'])],
  ['RECOVERING', new Set(['FAILED_RECOVERED', 'RECOVERY_REQUIRED'])],
  ['RECOVERY_REQUIRED', new Set(['RECOVERING'])],
  ['VERIFIED', new Set()],
  ['FAILED_RECOVERED', new Set()],
]);
const FAILURE_STEPS = new Set([
  'STOP_APP',
  'RESTORE_APP',
  'RESTORE_CREDENTIALS',
  'RESTORE_CLIENTS',
  'START_APP',
  'POST_RECOVERY_CAS',
  'VERIFY_RESTORED',
]);
const OPERATION_ID_RE = /^[A-Za-z0-9_-]{16,128}$/;
const CLIENT_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const RUNTIME_ID_RE = /^[A-Za-z0-9._:+-]{1,128}$/;
const CAPABILITY_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const ACTIVE_FILE = 'active.acceptance.json';
const ARCHIVE_RE = /^acceptance-([A-Za-z0-9_-]{16,128})\.json$/;
const MAX_JOURNAL_BYTES = 128 * 1024;
const DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024;

function ownKeys(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? Object.keys(value).sort()
    : [];
}

function assertExactKeys(value, required, optional = [], label = 'object') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) {
      throw new Error(`${label} missing field: ${key}`);
    }
  }
  for (const key of ownKeys(value)) {
    if (!allowed.has(key)) throw new Error(`${label} contains unknown field: ${key}`);
  }
}

function canonicalAbsolutePath(path, label) {
  if (typeof path !== 'string' || !isAbsolute(path) || resolve(path) !== path) {
    throw new Error(`${label} must be a canonical absolute path`);
  }
  return path;
}

function assertContained(parent, child, label = 'path') {
  const base = canonicalAbsolutePath(parent, 'parent path');
  const candidate = canonicalAbsolutePath(child, label);
  if (candidate !== base && !candidate.startsWith(`${base}${sep}`)) {
    throw new Error(`${label} escapes its allowed root`);
  }
}

function assertHash(hash, label) {
  if (typeof hash !== 'string' || !HASH_RE.test(hash)) {
    throw new Error(`${label} must be a lowercase SHA-256 hash`);
  }
}

function assertSnapshot(snapshot, label, { backup = false } = {}) {
  assertExactKeys(snapshot, backup ? ['exists', 'hash', 'backupPath'] : ['exists', 'hash'], [], label);
  if (typeof snapshot.exists !== 'boolean') throw new Error(`${label}.exists must be boolean`);
  if (snapshot.exists) assertHash(snapshot.hash, `${label}.hash`);
  else if (snapshot.hash !== null) throw new Error(`${label}.hash must be null when absent`);
  if (backup) {
    if (snapshot.exists) canonicalAbsolutePath(snapshot.backupPath, `${label}.backupPath`);
    else if (snapshot.backupPath !== null) {
      throw new Error(`${label}.backupPath must be null when absent`);
    }
  }
}

function assertIsoTimestamp(value, label) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
    || !Number.isFinite(Date.parse(value))) {
    throw new Error(`${label} must be an ISO timestamp`);
  }
}

function validateJournalSchema(journal) {
  assertExactKeys(journal, [
    'schemaVersion',
    'kind',
    'operationId',
    'operationType',
    'state',
    'targetApp',
    'backupRoot',
    'app',
    'credentials',
    'clients',
    'expectedRuntime',
    'createdAt',
    'updatedAt',
    'recoveryFailureStep',
  ], [], 'acceptance journal');
  if (journal.schemaVersion !== ACCEPTANCE_SCHEMA_VERSION) throw new Error('unsupported acceptance journal schema');
  if (journal.kind !== ACCEPTANCE_KIND) throw new Error('unexpected acceptance journal kind');
  if (typeof journal.operationId !== 'string' || !OPERATION_ID_RE.test(journal.operationId)) {
    throw new Error('unsafe acceptance operationId');
  }
  if (!['install', 'upgrade', 'uninstall'].includes(journal.operationType)) {
    throw new Error('acceptance operationType must be install, upgrade, or uninstall');
  }
  if (!ACCEPTANCE_STATES.includes(journal.state)) throw new Error('invalid acceptance state');
  canonicalAbsolutePath(journal.targetApp, 'targetApp');
  canonicalAbsolutePath(journal.backupRoot, 'backupRoot');
  assertExactKeys(journal.app, ['before', 'after'], [], 'app');
  assertSnapshot(journal.app.before, 'app.before', { backup: true });
  assertSnapshot(journal.app.after, 'app.after');
  if (!journal.app.before.exists || !journal.app.after.exists) {
    throw new Error('App must exist both before and after the operation');
  }

  assertExactKeys(journal.credentials, ['path', 'before', 'after'], [], 'credentials');
  canonicalAbsolutePath(journal.credentials.path, 'credentials.path');
  assertSnapshot(journal.credentials.before, 'credentials.before', { backup: true });
  assertSnapshot(journal.credentials.after, 'credentials.after');

  if (!Array.isArray(journal.clients) || journal.clients.length > 32) {
    throw new Error('clients must be an array with at most 32 entries');
  }
  const names = new Set();
  const paths = new Set();
  for (const [index, client] of journal.clients.entries()) {
    const label = `clients[${index}]`;
    assertExactKeys(client, ['name', 'path', 'before', 'after'], [], label);
    if (typeof client.name !== 'string' || !CLIENT_NAME_RE.test(client.name) || names.has(client.name)) {
      throw new Error(`${label}.name is unsafe or duplicated`);
    }
    canonicalAbsolutePath(client.path, `${label}.path`);
    if (paths.has(client.path)) throw new Error(`${label}.path is duplicated`);
    names.add(client.name);
    paths.add(client.path);
    assertSnapshot(client.before, `${label}.before`, { backup: true });
    assertSnapshot(client.after, `${label}.after`);
  }
  assertExactKeys(journal.expectedRuntime, [
    'protocolVersion',
    'vergeVersion',
    'adapterBuildId',
    'installationId',
    'activeProfileUid',
    'activeProfileUidVerified',
    'requiredCapabilities',
  ], [], 'expectedRuntime');
  if (journal.expectedRuntime.protocolVersion !== 'v1') {
    throw new Error('expectedRuntime.protocolVersion must be v1');
  }
  for (const field of ['vergeVersion', 'adapterBuildId']) {
    if (typeof journal.expectedRuntime[field] !== 'string'
      || !RUNTIME_ID_RE.test(journal.expectedRuntime[field])) {
      throw new Error(`expectedRuntime.${field} is invalid`);
    }
  }
  if (typeof journal.expectedRuntime.installationId !== 'string'
    || !UUID_RE.test(journal.expectedRuntime.installationId)) {
    throw new Error('expectedRuntime.installationId is invalid');
  }
  const profileUid = journal.expectedRuntime.activeProfileUid;
  if (profileUid !== null
    && (typeof profileUid !== 'string' || profileUid.length === 0 || profileUid.length > 256 || /[\u0000-\u001f]/.test(profileUid))) {
    throw new Error('expectedRuntime.activeProfileUid is invalid');
  }
  if (typeof journal.expectedRuntime.activeProfileUidVerified !== 'boolean') {
    throw new Error('expectedRuntime.activeProfileUidVerified must be boolean');
  }
  if (journal.expectedRuntime.activeProfileUidVerified && profileUid === null) {
    throw new Error('a verified active Profile UID cannot be null');
  }
  if (!Array.isArray(journal.expectedRuntime.requiredCapabilities)
    || journal.expectedRuntime.requiredCapabilities.length > 64) {
    throw new Error('expectedRuntime.requiredCapabilities must be an array');
  }
  const capabilities = new Set();
  for (const capability of journal.expectedRuntime.requiredCapabilities) {
    if (typeof capability !== 'string' || !CAPABILITY_RE.test(capability) || capabilities.has(capability)) {
      throw new Error('expectedRuntime.requiredCapabilities contains an invalid or duplicate value');
    }
    capabilities.add(capability);
  }
  assertIsoTimestamp(journal.createdAt, 'createdAt');
  assertIsoTimestamp(journal.updatedAt, 'updatedAt');
  if (journal.recoveryFailureStep !== null && !FAILURE_STEPS.has(journal.recoveryFailureStep)) {
    throw new Error('invalid recoveryFailureStep');
  }
  if (journal.state === 'RECOVERY_REQUIRED' && journal.recoveryFailureStep === null) {
    throw new Error('RECOVERY_REQUIRED journal must record a fixed failure step');
  }
  if (journal.state !== 'RECOVERY_REQUIRED' && journal.recoveryFailureStep !== null) {
    throw new Error('recoveryFailureStep is only valid for RECOVERY_REQUIRED');
  }
  return journal;
}

function validateJournalPaths(journal, options = {}) {
  const {
    expectedTargetApp,
    backupRoot,
    allowedClientPaths,
    credentialsPath,
  } = options;
  if (expectedTargetApp !== undefined
    && journal.targetApp !== canonicalAbsolutePath(expectedTargetApp, 'expectedTargetApp')) {
    throw new Error('acceptance targetApp does not match the expected App');
  }
  if (backupRoot !== undefined
    && journal.backupRoot !== canonicalAbsolutePath(backupRoot, 'expected backupRoot')) {
    throw new Error('acceptance backupRoot does not match the expected backup root');
  }
  if (credentialsPath !== undefined
    && journal.credentials.path !== canonicalAbsolutePath(credentialsPath, 'expected credentialsPath')) {
    throw new Error('acceptance credentials path does not match the expected path');
  }
  if (allowedClientPaths !== undefined) {
    if (!Array.isArray(allowedClientPaths)) throw new Error('allowedClientPaths must be an array');
    const allowed = new Set(allowedClientPaths.map((path) => canonicalAbsolutePath(path, 'allowed client path')));
    for (const client of journal.clients) {
      if (!allowed.has(client.path)) throw new Error(`client path is not allowed: ${client.path}`);
    }
  }
  assertContained(journal.backupRoot, journal.app.before.backupPath, 'App backup path');
  if (journal.credentials.before.exists) {
    assertContained(journal.backupRoot, journal.credentials.before.backupPath, 'credentials backup path');
  }
  for (const client of journal.clients) {
    if (client.before.exists) {
      assertContained(journal.backupRoot, client.before.backupPath, `${client.name} backup path`);
    }
  }
  return journal;
}

function allowedSystemSymlink(path, target) {
  if (process.platform !== 'darwin') return false;
  return (path === '/var' && target === 'private/var')
    || (path === '/tmp' && target === 'private/tmp')
    || (path === '/etc' && target === 'private/etc');
}

async function assertDirectory(path, {
  privateMode = false,
  create = false,
  allowMissing = false,
} = {}) {
  canonicalAbsolutePath(path, 'directory path');
  const components = path.split(sep).filter(Boolean);
  let current = sep;
  for (const component of components) {
    current = current === sep ? join(sep, component) : join(current, component);
    let metadata;
    try { metadata = await lstat(current); } catch (error) {
      if (error?.code === 'ENOENT' && allowMissing) return null;
      if (error?.code !== 'ENOENT' || !create) throw error;
      try { await mkdir(current, { mode: 0o700 }); } catch (mkdirError) {
        if (mkdirError?.code !== 'EEXIST') throw mkdirError;
      }
      metadata = await lstat(current);
    }
    if (metadata.isSymbolicLink()) {
      const target = await readlink(current);
      if (allowedSystemSymlink(current, target)) continue;
      throw new Error(`directory path contains a symlink: ${current}`);
    }
    if (!metadata.isDirectory()) throw new Error(`directory path component is not a directory: ${current}`);
  }
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error(`directory must be a real directory: ${path}`);
  }
  if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
    throw new Error(`directory owner mismatch: ${path}`);
  }
  if (privateMode && (metadata.mode & 0o077) !== 0) {
    throw new Error(`directory permissions are too broad: ${path}`);
  }
  return metadata;
}

async function fsyncDirectory(path) {
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try { await handle.sync(); } finally { await handle.close(); }
}

async function openPrivateFile(path, maxBytes) {
  let handle;
  try {
    handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error?.code === 'ELOOP') throw new Error(`private file must not be a symlink: ${path}`);
    throw error;
  }
  try {
    const metadata = await handle.stat();
    if (!metadata.isFile()) throw new Error(`private file must be regular: ${path}`);
    if (metadata.nlink !== 1) throw new Error(`private file must have link count 1: ${path}`);
    if ((metadata.mode & 0o777) !== 0o600) throw new Error(`private file mode must be 0600: ${path}`);
    if (typeof process.getuid === 'function' && metadata.uid !== process.getuid()) {
      throw new Error(`private file owner mismatch: ${path}`);
    }
    if (metadata.size > maxBytes) throw new Error(`private file is too large: ${path}`);
    return { handle, metadata };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function readPrivateFile(path, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  const { handle } = await openPrivateFile(path, maxBytes);
  try { return await handle.readFile(); } finally { await handle.close(); }
}

async function readPrivateJson(path, maxBytes = MAX_JOURNAL_BYTES) {
  const buffer = await readPrivateFile(path, maxBytes);
  try { return JSON.parse(buffer.toString('utf8')); } catch { throw new Error(`private JSON is invalid: ${path}`); }
}

async function privateFileState(path, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  const parent = await assertDirectory(dirname(path), { allowMissing: true });
  if (!parent) return { exists: false, hash: null };
  let metadata;
  try { metadata = await lstat(path); } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false, hash: null };
    throw error;
  }
  if (metadata.isSymbolicLink()) throw new Error(`private file must not be a symlink: ${path}`);
  const buffer = await readPrivateFile(path, maxBytes);
  return { exists: true, hash: createHash('sha256').update(buffer).digest('hex') };
}

export async function inspectAcceptanceFile(path, options = {}) {
  canonicalAbsolutePath(path, 'file path');
  return privateFileState(path, options.maxBytes ?? DEFAULT_MAX_FILE_BYTES);
}

async function writeBufferAtomic(path, buffer) {
  await assertDirectory(dirname(path));
  const tempPath = join(dirname(path), `.${basename(path)}.tmp-${process.pid}-${randomUUID()}`);
  let handle;
  try {
    handle = await open(
      tempPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
      0o600,
    );
    await handle.writeFile(buffer);
    await handle.sync();
    await handle.close();
    handle = null;
    await chmod(tempPath, 0o600);
    await rename(tempPath, path);
    // rename is the visibility/commit boundary. A directory fsync warning must
    // not be surfaced as a pre-commit failure that could trigger a rollback of
    // an already-visible journal state.
    await fsyncDirectory(dirname(path)).catch(() => {});
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await rm(tempPath, { force: true }).catch(() => {});
    throw error;
  }
}

async function writeJsonExclusive(path, value) {
  const buffer = Buffer.from(`${JSON.stringify(value, null, 2)}\n`);
  if (buffer.length > MAX_JOURNAL_BYTES) throw new Error('acceptance journal is too large');
  let handle;
  let created = false;
  try {
    handle = await open(
      path,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
      0o600,
    );
    created = true;
    await handle.writeFile(buffer);
    await handle.sync();
  } catch (error) {
    if (created) await rm(path, { force: true }).catch(() => {});
    throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
  // The O_EXCL-created, fsynced file is already the active-operation commit
  // point. Directory fsync remains best effort to avoid ambiguous retries.
  await fsyncDirectory(dirname(path)).catch(() => {});
}

async function writeJsonAtomic(path, value) {
  const buffer = Buffer.from(`${JSON.stringify(value, null, 2)}\n`);
  if (buffer.length > MAX_JOURNAL_BYTES) throw new Error('acceptance journal is too large');
  await writeBufferAtomic(path, buffer);
}

export async function createAcceptanceFileBackup({
  sourcePath,
  backupPath,
  backupRoot,
  maxBytes = DEFAULT_MAX_FILE_BYTES,
}) {
  canonicalAbsolutePath(sourcePath, 'sourcePath');
  canonicalAbsolutePath(backupRoot, 'backupRoot');
  await assertDirectory(backupRoot, { privateMode: true, create: true });
  const state = await privateFileState(sourcePath, maxBytes);
  if (!state.exists) return { exists: false, hash: null, backupPath: null };
  canonicalAbsolutePath(backupPath, 'backupPath');
  assertContained(backupRoot, backupPath, 'backupPath');
  const buffer = await readPrivateFile(sourcePath, maxBytes);
  await assertDirectory(dirname(backupPath), { privateMode: true, create: true });
  const handle = await open(
    backupPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0),
    0o600,
  );
  try {
    await handle.writeFile(buffer);
    await handle.sync();
  } catch (error) {
    await handle.close().catch(() => {});
    await rm(backupPath, { force: true }).catch(() => {});
    throw error;
  }
  await handle.close().catch(() => {});
  await fsyncDirectory(dirname(backupPath)).catch(() => {});
  let backupState;
  try {
    backupState = await privateFileState(backupPath, maxBytes);
    if (backupState.hash !== state.hash) throw new Error('acceptance backup hash mismatch');
  } catch (error) {
    await rm(backupPath, { force: true }).catch(() => {});
    throw error;
  }
  return { ...state, backupPath };
}

function activePath(root) {
  return join(root, ACTIVE_FILE);
}

function archivePath(root, operationId) {
  return join(root, `acceptance-${operationId}.json`);
}

function assertJournalFileName(path, root) {
  assertContained(root, path, 'journal path');
  if (dirname(path) !== root) throw new Error('acceptance journal must be a direct child of root');
  const name = basename(path);
  if (name !== ACTIVE_FILE && !ARCHIVE_RE.test(name)) throw new Error('unexpected acceptance journal filename');
}

async function readJournalAt(path, options) {
  const root = canonicalAbsolutePath(options.root, 'acceptance root');
  await assertDirectory(root, { privateMode: true });
  assertJournalFileName(path, root);
  const journal = validateJournalPaths(validateJournalSchema(await readPrivateJson(path)), options);
  const match = basename(path).match(ARCHIVE_RE);
  if (match && match[1] !== journal.operationId) throw new Error('archive filename does not match operationId');
  return journal;
}

export async function readAcceptanceJournal({ journalPath, ...options }) {
  canonicalAbsolutePath(journalPath, 'journalPath');
  return readJournalAt(journalPath, options);
}

export async function listAcceptanceJournals(options) {
  const root = canonicalAbsolutePath(options.root, 'acceptance root');
  let names;
  try {
    await assertDirectory(root, { privateMode: true });
    names = await readdir(root);
  } catch (error) {
    if (error?.code === 'ENOENT') return [];
    throw error;
  }
  const journalNames = names.filter((name) => name === ACTIVE_FILE || ARCHIVE_RE.test(name)).sort();
  const journals = [];
  for (const name of journalNames) {
    const journalPath = join(root, name);
    const journal = await readJournalAt(journalPath, options);
    journals.push({ journalPath, journal });
  }
  const active = journals.filter(({ journal }) => ACTIVE_STATES.has(journal.state));
  if (active.length > 1) throw new Error('multiple active acceptance journals detected');
  return journals;
}

export async function readActiveAcceptanceJournal(options) {
  const journals = await listAcceptanceJournals(options);
  return journals.find(({ journal }) => ACTIVE_STATES.has(journal.state)) ?? null;
}

async function assertAppSnapshot(path, snapshot, label) {
  const actual = await appState(path, label);
  if (actual.exists !== snapshot.exists || actual.hash !== snapshot.hash) {
    throw new Error(`${label} CAS mismatch`);
  }
}

async function appState(path, label) {
  try { return { exists: true, hash: await hashAppBundle(path) }; } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false, hash: null };
    throw new Error(`${label} cannot be inspected: ${error.message}`);
  }
}

async function assertFileSnapshot(path, snapshot, label) {
  const actual = await privateFileState(path);
  if (actual.exists !== snapshot.exists || actual.hash !== snapshot.hash) {
    throw new Error(`${label} CAS mismatch`);
  }
}

function classifySnapshot(actual, before, after, mode, label) {
  const matches = (expected) => actual.exists === expected.exists && actual.hash === expected.hash;
  if (mode === 'after') {
    if (!matches(after)) throw new Error(`${label} CAS mismatch`);
    return 'after';
  }
  if (matches(before)) return 'before';
  if (matches(after)) return 'after';
  throw new Error(`${label} CAS mismatch`);
}

async function classifyResourceSet(journal, mode) {
  const classification = {
    app: classifySnapshot(
      await appState(journal.targetApp, 'App'),
      journal.app.before,
      journal.app.after,
      mode,
      'App',
    ),
    credentials: classifySnapshot(
      await privateFileState(journal.credentials.path),
      journal.credentials.before,
      journal.credentials.after,
      mode,
      'credentials',
    ),
    clients: new Map(),
  };
  for (const client of journal.clients) {
    classification.clients.set(client.name, classifySnapshot(
      await privateFileState(client.path),
      client.before,
      client.after,
      mode,
      client.name,
    ));
  }
  return classification;
}

async function assertRecoveryAssets(journal) {
  await assertDirectory(journal.backupRoot, { privateMode: true });
  await assertAppSnapshot(journal.app.before.backupPath, {
    exists: true,
    hash: journal.app.before.hash,
  }, 'App backup');
  if (journal.credentials.before.exists) {
    await assertFileSnapshot(
      journal.credentials.before.backupPath,
      { exists: true, hash: journal.credentials.before.hash },
      'credentials backup',
    );
  }
  for (const client of journal.clients) {
    if (client.before.exists) {
      await assertFileSnapshot(
        client.before.backupPath,
        { exists: true, hash: client.before.hash },
        `${client.name} backup`,
      );
    }
  }
}

async function assertResourceSet(journal, side) {
  await assertAppSnapshot(journal.targetApp, journal.app[side], `App ${side}`);
  await assertFileSnapshot(journal.credentials.path, journal.credentials[side], `credentials ${side}`);
  for (const client of journal.clients) {
    await assertFileSnapshot(client.path, client[side], `${client.name} ${side}`);
  }
}

function newJournal(input, now = new Date()) {
  const journal = {
    schemaVersion: ACCEPTANCE_SCHEMA_VERSION,
    kind: ACCEPTANCE_KIND,
    operationId: input.operationId ?? `accept-${randomUUID()}`,
    operationType: input.operationType,
    state: 'PREPARED',
    targetApp: input.targetApp,
    backupRoot: input.backupRoot,
    app: input.app,
    credentials: input.credentials,
    clients: input.clients,
    expectedRuntime: input.expectedRuntime,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    recoveryFailureStep: null,
  };
  return validateJournalPaths(validateJournalSchema(journal), input);
}

async function archiveTerminalJournal(root, options) {
  const path = activePath(root);
  let current;
  try { current = await readJournalAt(path, options); } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw error;
  }
  if (!TERMINAL_STATES.has(current.state)) throw new Error('an acceptance operation is already active');
  const destination = archivePath(root, current.operationId);
  const destinationMetadata = await lstat(destination).catch((error) => {
    if (error?.code === 'ENOENT') return null;
    throw error;
  });
  if (destinationMetadata) throw new Error('acceptance archive already exists');
  await rename(path, destination);
  await fsyncDirectory(root);
  return true;
}

export async function createAcceptanceJournal(input) {
  const root = canonicalAbsolutePath(input.root, 'acceptance root');
  const backupRoot = canonicalAbsolutePath(input.backupRoot, 'backupRoot');
  await assertDirectory(root, { privateMode: true, create: true });
  await assertDirectory(backupRoot, { privateMode: true, create: true });
  const journal = newJournal({ ...input, root, backupRoot });
  await assertRecoveryAssets(journal);
  await assertResourceSet(journal, 'before');

  // Historical terminal journals belong to earlier operation-specific backup
  // roots. Scan them with the invariant target/credential/client constraints,
  // but do not incorrectly bind every archive to the new operation's root.
  const {
    backupRoot: _newBackupRoot,
    allowedClientPaths: _newAllowedClientPaths,
    ...scanInput
  } = input;
  const scanOptions = { ...scanInput, root };
  const existing = await listAcceptanceJournals(scanOptions);
  if (existing.some(({ journal: candidate }) => ACTIVE_STATES.has(candidate.state))) {
    throw new Error('an acceptance operation is already active');
  }
  await archiveTerminalJournal(root, scanOptions);
  const journalPath = activePath(root);
  try {
    await writeJsonExclusive(journalPath, journal);
  } catch (error) {
    if (error?.code === 'EEXIST') throw new Error('an acceptance operation is already active');
    throw error;
  }
  return { journalPath, journal };
}

export async function updateAcceptanceJournal({
  journalPath,
  nextState,
  expectedState,
  recoveryFailureStep = null,
  ...options
}) {
  if (!ACCEPTANCE_STATES.includes(nextState)) throw new Error('invalid next acceptance state');
  const journal = await readAcceptanceJournal({ journalPath, ...options });
  if (expectedState !== undefined && journal.state !== expectedState) {
    throw new Error(`acceptance state changed: expected ${expectedState}, got ${journal.state}`);
  }
  if (!TRANSITIONS.get(journal.state)?.has(nextState)) {
    throw new Error(`invalid acceptance transition: ${journal.state} -> ${nextState}`);
  }
  if (nextState === 'RECOVERY_REQUIRED') {
    if (!FAILURE_STEPS.has(recoveryFailureStep)) throw new Error('RECOVERY_REQUIRED needs a fixed failure step');
  } else if (recoveryFailureStep !== null) {
    throw new Error('recoveryFailureStep is only valid for RECOVERY_REQUIRED');
  }
  const updated = {
    ...journal,
    state: nextState,
    updatedAt: new Date().toISOString(),
    recoveryFailureStep,
  };
  validateJournalPaths(validateJournalSchema(updated), options);
  await writeJsonAtomic(journalPath, updated);
  return updated;
}

/**
 * Persist a client's rollback intent from configure*.beforeWrite, before the
 * first byte of that client configuration is replaced.
 */
export async function addAcceptanceClientSnapshot({ journalPath, client, ...options }) {
  if (!Array.isArray(options.allowedClientPaths)) {
    throw new Error('allowedClientPaths is required when adding a client snapshot');
  }
  const journal = await readAcceptanceJournal({ journalPath, ...options });
  if (journal.state !== 'PREPARED') throw new Error('client snapshots can only be added in PREPARED');
  if (journal.clients.some((item) => item.name === client?.name || item.path === client?.path)) {
    throw new Error('acceptance client snapshot is duplicated');
  }
  const candidate = {
    ...journal,
    clients: [...journal.clients, client],
    updatedAt: new Date().toISOString(),
  };
  validateJournalPaths(validateJournalSchema(candidate), options);
  await assertDirectory(candidate.backupRoot, { privateMode: true });
  if (client.before.exists) {
    await assertFileSnapshot(
      client.before.backupPath,
      { exists: true, hash: client.before.hash },
      `${client.name} backup`,
    );
  }
  await assertFileSnapshot(client.path, client.before, `${client.name} before`);
  await classifyResourceSet(candidate, 'mixed');
  await writeJsonAtomic(journalPath, candidate);
  return candidate;
}

export async function markAcceptancePendingRestart(options) {
  const journal = await readAcceptanceJournal(options);
  await assertResourceSet(journal, 'after');
  return updateAcceptanceJournal({ ...options, expectedState: 'PREPARED', nextState: 'PENDING_RESTART' });
}

export async function markAcceptanceVerified(options) {
  const journal = await readAcceptanceJournal(options);
  await assertResourceSet(journal, 'after');
  return updateAcceptanceJournal({ ...options, expectedState: 'PENDING_RESTART', nextState: 'VERIFIED' });
}

async function restoreFile(path, before) {
  // O_NOFOLLOW protects only the final component. Reject a substituted parent
  // before any unlink/rename so a client config path cannot be redirected into
  // an unrelated directory during recovery.
  await assertDirectory(dirname(path));
  if (!before.exists) {
    const metadata = await lstat(path).catch((error) => {
      if (error?.code === 'ENOENT') return null;
      throw error;
    });
    if (metadata) {
      await assertDirectory(dirname(path));
      await unlink(path);
    }
    await fsyncDirectory(dirname(path));
    return;
  }
  const buffer = await readPrivateFile(before.backupPath);
  if (createHash('sha256').update(buffer).digest('hex') !== before.hash) {
    throw new Error('backup changed after recovery preflight');
  }
  await writeBufferAtomic(path, buffer);
}

function callbackSucceeded(result) {
  return result === true || (result && typeof result === 'object' && result.ok === true);
}

/**
 * Restore the pre-install/upgrade state after an acceptance failure.
 *
 * Every current target and every backup asset is CAS-checked before the journal
 * enters RECOVERING or any callback/file mutation occurs. A preflight mismatch
 * therefore leaves the journal and all managed resources untouched.
 */
export async function recoverAcceptanceJournal({
  journalPath,
  root,
  expectedTargetApp,
  backupRoot,
  allowedClientPaths,
  credentialsPath,
  restoreApp,
  stopApp,
  startApp,
  verifyRestored,
}) {
  canonicalAbsolutePath(root, 'acceptance root');
  canonicalAbsolutePath(expectedTargetApp, 'expectedTargetApp');
  canonicalAbsolutePath(backupRoot, 'expected backupRoot');
  canonicalAbsolutePath(credentialsPath, 'expected credentialsPath');
  if (!Array.isArray(allowedClientPaths)) throw new Error('allowedClientPaths must be an array');
  for (const [name, callback] of Object.entries({ restoreApp, stopApp, startApp, verifyRestored })) {
    if (typeof callback !== 'function') throw new Error(`${name} callback is required`);
  }
  const constraints = {
    root,
    expectedTargetApp,
    backupRoot,
    allowedClientPaths,
    credentialsPath,
  };
  const journal = await readAcceptanceJournal({ journalPath, ...constraints });
  if (!['PREPARED', 'PENDING_RESTART', 'RECOVERING', 'RECOVERY_REQUIRED'].includes(journal.state)) {
    throw new Error(`acceptance journal cannot be recovered from state ${journal.state}`);
  }

  // Full, read-only CAS gate. Do not move this below the state update. A
  // PREPARED/RECOVERY_REQUIRED journal may represent a hard kill between
  // individual writes, so each resource may independently be before or after.
  await assertRecoveryAssets(journal);
  const casMode = journal.state === 'PENDING_RESTART' ? 'after' : 'mixed';
  let classification = await classifyResourceSet(journal, casMode);

  // RECOVERING is deliberately re-entrant. If the process was killed between
  // any two restore steps, resources can independently be at before/after and
  // the same CAS-driven workflow safely resumes without another transition.
  let current = journal.state === 'RECOVERING'
    ? journal
    : await updateAcceptanceJournal({
      journalPath,
      ...constraints,
      expectedState: journal.state,
      nextState: 'RECOVERING',
    });
  let failureStep = 'STOP_APP';
  try {
    await stopApp({ operationId: current.operationId, targetApp: current.targetApp });

    // Detect drift caused while the process was stopping, before target writes.
    await assertRecoveryAssets(current);
    classification = await classifyResourceSet(current, casMode);

    failureStep = 'RESTORE_APP';
    if (classification.app === 'after') {
      await assertAppSnapshot(current.targetApp, current.app.after, 'App recovery');
      await restoreApp({
        operationId: current.operationId,
        targetApp: current.targetApp,
        backupApp: current.app.before.backupPath,
        expectedBeforeHash: current.app.before.hash,
        expectedAfterHash: current.app.after.hash,
      });
    }
    await assertAppSnapshot(current.targetApp, current.app.before, 'restored App');

    failureStep = 'RESTORE_CREDENTIALS';
    if (classification.credentials === 'after') {
      await assertFileSnapshot(
        current.credentials.path,
        current.credentials.after,
        'credentials recovery',
      );
      await restoreFile(current.credentials.path, current.credentials.before);
    }

    failureStep = 'RESTORE_CLIENTS';
    for (const client of current.clients) {
      if (classification.clients.get(client.name) === 'after') {
        await assertFileSnapshot(client.path, client.after, `${client.name} recovery`);
        await restoreFile(client.path, client.before);
      }
    }

    failureStep = 'START_APP';
    await startApp({ operationId: current.operationId, targetApp: current.targetApp });

    failureStep = 'POST_RECOVERY_CAS';
    await assertResourceSet(current, 'before');

    failureStep = 'VERIFY_RESTORED';
    const verified = await verifyRestored({
      operationId: current.operationId,
      targetApp: current.targetApp,
      expectedAppHash: current.app.before.hash,
      expectedRuntime: current.expectedRuntime,
    });
    if (!callbackSucceeded(verified)) throw new Error('restored environment verification failed');

    current = await updateAcceptanceJournal({
      journalPath,
      ...constraints,
      expectedState: 'RECOVERING',
      nextState: 'FAILED_RECOVERED',
    });
    return current;
  } catch (error) {
    try {
      await updateAcceptanceJournal({
        journalPath,
        ...constraints,
        expectedState: 'RECOVERING',
        nextState: 'RECOVERY_REQUIRED',
        recoveryFailureStep: failureStep,
      });
    } catch (journalError) {
      throw new AggregateError(
        [error, journalError],
        'recovery failed and the acceptance journal could not enter RECOVERY_REQUIRED',
      );
    }
    throw error;
  }
}
