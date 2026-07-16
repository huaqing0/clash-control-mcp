// Shared runtime glue for the durable Adapter acceptance journal.
//
// This module deliberately contains no CLI entrypoint. install/upgrade/verify/
// uninstall can therefore share the exact same active-operation lookup,
// fail-closed recovery, and lineage commit rules.

import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import {
  BACKUPS_DIR,
  CREDENTIALS_PATH,
  STAGING_DIR,
  assertClashVergeStopped,
  findLatestOfficialBackupManifest,
  launchClashVergeAndWait,
  quitClashVergeGracefully,
  readActiveProfileSnapshot,
  recoverInterruptedAppTransactions,
  resolveController,
  restoreOfficialApp,
  verifyControllerNetworkReadOnly,
  verifyControllerReadOnly,
  writePrivateJsonAtomic,
} from './adapter-install-lib.mjs';
import { hashAppBundle } from './adapter-app-transaction.mjs';
import {
  listAcceptanceJournals,
  readActiveAcceptanceJournal,
  recoverAcceptanceJournal,
  updateAcceptanceJournal,
} from './adapter-acceptance.mjs';

export const FIXED_CLASH_VERGE_APP = '/Applications/Clash Verge.app';
export const ACCEPTANCE_ROOT = join(BACKUPS_DIR, 'acceptance');
export const ACCEPTANCE_ASSETS_ROOT = join(BACKUPS_DIR, 'acceptance-assets');

const KNOWN_CLIENTS = new Set(['codex', 'zcode', 'trae']);

function knownClientPaths() {
  const home = homedir();
  const paths = {
    codex: [join(home, '.codex', 'config.toml')],
    zcode: [join(home, '.zcode', 'cli', 'config.json')],
    trae: [
      join(home, 'Library', 'Application Support', 'TRAE SOLO CN', 'User', 'mcp.json'),
      join(home, 'Library', 'Application Support', 'Trae CN', 'User', 'mcp.json'),
      join(home, 'Library', 'Application Support', 'TRAE SOLO', 'User', 'mcp.json'),
      join(home, 'Library', 'Application Support', 'Trae', 'User', 'mcp.json'),
      join(home, '.trae', 'mcp.json'),
    ],
  };
  if (process.env.TRAE_MCP_CONFIG !== undefined) {
    if (!isAbsolute(process.env.TRAE_MCP_CONFIG)
      || resolve(process.env.TRAE_MCP_CONFIG) !== process.env.TRAE_MCP_CONFIG) {
      throw new Error('TRAE_MCP_CONFIG must be a canonical absolute path');
    }
    paths.trae.unshift(process.env.TRAE_MCP_CONFIG);
  }
  return Object.fromEntries(
    Object.entries(paths).map(([name, values]) => [name, [...new Set(values.map((value) => resolve(value)))]]),
  );
}

export function allowedAcceptanceClientPaths(recordedClients = []) {
  const allowed = new Set(Object.values(knownClientPaths()).flat());
  for (const client of recordedClients) {
    if (client?.name === 'trae'
      && typeof client.path === 'string'
      && isAbsolute(client.path)
      && resolve(client.path) === client.path) {
      allowed.add(client.path);
    }
  }
  return [...allowed];
}

function assertJournalClientBindings(journal) {
  const allowedByName = knownClientPaths();
  for (const client of journal.clients) {
    const recordedCustomTraePath = client.name === 'trae'
      && isAbsolute(client.path)
      && resolve(client.path) === client.path
      && !allowedByName.codex.includes(client.path)
      && !allowedByName.zcode.includes(client.path);
    if (!KNOWN_CLIENTS.has(client.name)
      || (!allowedByName[client.name].includes(resolve(client.path)) && !recordedCustomTraePath)) {
      throw new Error(`acceptance journal contains an unexpected ${client.name} client path`);
    }
  }
}

export function acceptanceConstraints(journal, recordedClients = journal.clients) {
  const expectedBackupRoot = join(ACCEPTANCE_ASSETS_ROOT, journal.operationId);
  if (journal.backupRoot !== expectedBackupRoot) {
    throw new Error('acceptance backup root is not bound to its operationId');
  }
  return {
    root: ACCEPTANCE_ROOT,
    expectedTargetApp: FIXED_CLASH_VERGE_APP,
    backupRoot: expectedBackupRoot,
    credentialsPath: CREDENTIALS_PATH,
    allowedClientPaths: allowedAcceptanceClientPaths(recordedClients),
  };
}

export async function loadActiveAcceptance() {
  const active = await readActiveAcceptanceJournal({
    root: ACCEPTANCE_ROOT,
    expectedTargetApp: FIXED_CLASH_VERGE_APP,
    credentialsPath: CREDENTIALS_PATH,
  });
  if (!active) return null;
  assertJournalClientBindings(active.journal);
  return { ...active, constraints: acceptanceConstraints(active.journal) };
}

/**
 * Resolve the exact VERIFIED install/upgrade acceptance record linked by an
 * install manifest. Terminal journals are archived after the next operation,
 * so the operation id is the durable identity; acceptanceJournalPath is still
 * constrained to the acceptance root and may name either the active slot or
 * that operation's archive.
 */
export async function loadVerifiedInstalledAcceptance(manifest) {
  if (!manifest || typeof manifest !== 'object'
    || manifest.acceptanceState !== 'VERIFIED'
    || typeof manifest.acceptanceOperationId !== 'string'
    || typeof manifest.acceptanceJournalPath !== 'string') {
    throw new Error('install manifest does not link a VERIFIED acceptance operation');
  }
  const operationId = manifest.acceptanceOperationId;
  const activePath = join(ACCEPTANCE_ROOT, 'active.acceptance.json');
  const archivePath = join(ACCEPTANCE_ROOT, `acceptance-${operationId}.json`);
  if (![activePath, archivePath].includes(manifest.acceptanceJournalPath)) {
    throw new Error('install manifest acceptance path is outside its durable journal slot');
  }

  const journals = await listAcceptanceJournals({
    root: ACCEPTANCE_ROOT,
    expectedTargetApp: FIXED_CLASH_VERGE_APP,
    credentialsPath: CREDENTIALS_PATH,
  });
  const matches = journals.filter(({ journal }) => journal.operationId === operationId);
  if (matches.length !== 1) {
    throw new Error('install manifest acceptance operation is missing or ambiguous');
  }
  const record = matches[0];
  assertJournalClientBindings(record.journal);
  const constraints = acceptanceConstraints(record.journal);
  if (record.journal.state !== 'VERIFIED'
    || !['install', 'upgrade'].includes(record.journal.operationType)) {
    throw new Error('linked install acceptance journal is not a VERIFIED install or upgrade');
  }
  if (record.journal.app.after.hash !== manifest.currentAdapterHash) {
    throw new Error('linked install acceptance App hash does not match the current Adapter');
  }
  if (!sameClientSet(manifest.selectedClients, record.journal.clients)) {
    throw new Error('linked install acceptance client set does not match the install manifest');
  }
  return { ...record, constraints };
}

export async function assertNoActiveAcceptance(operationName) {
  const active = await loadActiveAcceptance();
  if (!active) return;
  throw new Error(
    `acceptance operation ${active.journal.operationId} is ${active.journal.state}; `
    + `run verify-adapter-install.mjs --recover-on-failure before ${operationName}`,
  );
}

function sameClientSet(manifestClients, journalClients) {
  const left = Array.isArray(manifestClients) ? [...manifestClients].sort() : [];
  const right = journalClients.map((client) => client.name).sort();
  return left.length === right.length && left.every((name, index) => name === right[index]);
}

export async function findLinkedAcceptanceLineage(record, { required = false } = {}) {
  const journalField = record.journal.operationType === 'uninstall'
    ? 'uninstallAcceptanceJournalPath'
    : 'acceptanceJournalPath';
  const operationField = record.journal.operationType === 'uninstall'
    ? 'uninstallAcceptanceOperationId'
    : 'acceptanceOperationId';
  const lineage = await findLatestOfficialBackupManifest(BACKUPS_DIR, {
    includeRestored: record.journal.operationType === 'uninstall',
    linkedAcceptance: {
      journalField,
      operationField,
      journalPath: record.journalPath,
      operationId: record.journal.operationId,
    },
  });
  const linked = lineage?.manifest?.[journalField] === record.journalPath
    && lineage?.manifest?.[operationField] === record.journal.operationId
    ? lineage
    : null;
  if (required && !linked) {
    throw new Error('acceptance journal is not linked from the active official restore manifest');
  }
  if (linked && !sameClientSet(linked.manifest.selectedClients, record.journal.clients)) {
    throw new Error('acceptance client set does not match the official restore manifest');
  }
  return linked;
}

/**
 * Commit the separately persisted install lineage before the journal reaches
 * VERIFIED. The update is idempotent: a crash between these two writes can be
 * completed by rerunning verification.
 */
export async function commitVerifiedAcceptanceLineage(record) {
  const lineage = await findLinkedAcceptanceLineage(record, { required: true });
  const { journal } = record;
  const manifest = lineage.manifest;
  const now = new Date().toISOString();

  if (journal.operationType === 'install') {
    if (manifest.operation !== 'install'
      || manifest.adapterBuild?.hash !== journal.app.after.hash
      || ![journal.app.after.hash].includes(manifest.currentAdapterHash)) {
      throw new Error('install lineage does not match the accepted Adapter App');
    }
  } else if (journal.operationType === 'upgrade') {
    if (manifest.operation !== 'install'
      || ![journal.app.before.hash, journal.app.after.hash].includes(manifest.currentAdapterHash)) {
      throw new Error('upgrade lineage is not at a recoverable commit point');
    }
    const history = Array.isArray(manifest.adapterHistory) ? manifest.adapterHistory : [];
    let operationEntry = history.find(
      (item) => item?.acceptanceOperationId === journal.operationId,
    );
    if (!operationEntry) {
      operationEntry = {
        upgradedAt: now,
        previousHash: journal.app.before.hash,
        adapterHash: journal.app.after.hash,
        acceptanceOperationId: journal.operationId,
      };
      manifest.adapterHistory = [
        ...history,
        operationEntry,
      ];
    }
    manifest.currentAdapterHash = journal.app.after.hash;
    manifest.lastUpgradeAt = operationEntry.upgradedAt;
  } else {
    if (manifest.operation !== 'install'
      || manifest.currentAdapterHash !== journal.app.before.hash) {
      throw new Error('uninstall lineage does not match the installed Adapter App');
    }
    manifest.uninstalledAdapterHash = journal.app.before.hash;
    delete manifest.currentAdapterHash;
    manifest.restoration = 'completed';
    manifest.restoredAt = manifest.restoredAt ?? now;
    manifest.uninstallAcceptanceState = 'VERIFIED';
    manifest.uninstallAcceptanceVerifiedAt = manifest.uninstallAcceptanceVerifiedAt ?? now;
    delete manifest.uninstallAcceptanceRecoveredAt;
  }

  if (journal.operationType !== 'uninstall') {
    manifest.acceptanceState = 'VERIFIED';
    manifest.acceptanceVerifiedAt = manifest.acceptanceVerifiedAt ?? now;
  }
  delete manifest.pendingAdapterHash;
  delete manifest.pendingAcceptanceOperationId;
  await writePrivateJsonAtomic(lineage.path, manifest);
  return lineage;
}

async function restoreAcceptanceLineage(record) {
  const lineage = await findLinkedAcceptanceLineage(record);
  if (!lineage) return;
  const { journal } = record;
  const manifest = lineage.manifest;
  const now = new Date().toISOString();

  if (journal.operationType === 'install') {
    manifest.restoration = 'completed';
    manifest.restoredAt = manifest.restoredAt ?? now;
  } else if (journal.operationType === 'upgrade') {
    const history = Array.isArray(manifest.adapterHistory) ? manifest.adapterHistory : [];
    manifest.adapterHistory = history.filter(
      (item) => item?.acceptanceOperationId !== journal.operationId,
    );
    manifest.currentAdapterHash = journal.app.before.hash;
    const previousUpgrade = [...manifest.adapterHistory].reverse()
      .find((item) => typeof item?.upgradedAt === 'string');
    if (previousUpgrade) manifest.lastUpgradeAt = previousUpgrade.upgradedAt;
    else delete manifest.lastUpgradeAt;
  } else {
    delete manifest.restoration;
    delete manifest.restoredAt;
    delete manifest.uninstalledAdapterHash;
    manifest.currentAdapterHash = journal.app.before.hash;
    manifest.uninstallAcceptanceState = 'FAILED_RECOVERED';
    manifest.uninstallAcceptanceRecoveredAt = manifest.uninstallAcceptanceRecoveredAt ?? now;
    delete manifest.uninstallAcceptanceVerifiedAt;
    await writePrivateJsonAtomic(lineage.path, manifest);
    return;
  }
  manifest.acceptanceState = 'FAILED_RECOVERED';
  manifest.acceptanceRecoveredAt = manifest.acceptanceRecoveredAt ?? now;
  delete manifest.pendingAdapterHash;
  delete manifest.pendingAcceptanceOperationId;
  await writePrivateJsonAtomic(lineage.path, manifest);
}

async function markUnverifiableProfileRecovery(record) {
  const { journal } = record;
  if (journal.state === 'RECOVERY_REQUIRED') return;
  await updateAcceptanceJournal({
    journalPath: record.journalPath,
    ...record.constraints,
    expectedState: journal.state,
    nextState: 'RECOVERY_REQUIRED',
    recoveryFailureStep: 'VERIFY_RESTORED',
  });
}

async function verifyRestoredRuntime(controller, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await verifyControllerReadOnly(controller)
      && await verifyControllerNetworkReadOnly(controller)) return true;
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 500));
  }
  return false;
}

/** Restore an install/upgrade acceptance operation through one shared path. */
export async function recoverAcceptanceEnvironment({
  record,
  resolveControllerAfterRestore = null,
  allowUnsignedQa = false,
}) {
  if (!record?.journal || !record?.constraints) throw new Error('active acceptance record is required');
  if (!record.journal.expectedRuntime.activeProfileUidVerified) {
    await markUnverifiableProfileRecovery(record);
    throw new Error('RECOVERY_REQUIRED: the pre-operation active Profile UID was not verified');
  }

  // An App swap used by install/upgrade/recovery has its own inner journal.
  // Reconcile every inner journal before the outer journal classifies the App.
  // Otherwise a SIGKILL between ADAPTER_INSTALLED and COMMITTED could leave a
  // stale inner restore which later swaps the already-restored official App
  // back to the displaced Adapter.
  for (const root of [
    join(BACKUPS_DIR, 'apps'),
    join(BACKUPS_DIR, 'upgrades'),
    join(BACKUPS_DIR, 'restores'),
  ]) {
    await recoverInterruptedAppTransactions(root, {
      dryRun: false,
      expectedTargetApp: FIXED_CLASH_VERGE_APP,
    });
  }

  return recoverAcceptanceJournal({
    journalPath: record.journalPath,
    ...record.constraints,
    stopApp: () => quitClashVergeGracefully(),
    restoreApp: ({ backupApp, targetApp, expectedAfterHash }) => restoreOfficialApp({
      backupApp,
      targetApp,
      stagingRoot: STAGING_DIR,
      journalRoot: join(BACKUPS_DIR, 'restores'),
      allowUnsignedQa,
      expectedTargetHash: expectedAfterHash,
      beforeSwap: assertClashVergeStopped,
    }),
    startApp: ({ targetApp }) => launchClashVergeAndWait(targetApp),
    verifyRestored: async ({ targetApp, expectedAppHash, expectedRuntime }) => {
      if (await hashAppBundle(targetApp) !== expectedAppHash) return false;
      const profile = await readActiveProfileSnapshot();
      if (!profile.verified || profile.uid !== expectedRuntime.activeProfileUid) return false;
      const recordedClientPaths = Object.fromEntries(
        record.journal.clients.map((client) => [client.name, client.path]),
      );
      // Always rediscover after the original App and client files are restored.
      // Even an empty client set must reach Verge discovery; a Controller
      // captured before the swap may describe the Adapter we just removed.
      let restoredController = await resolveController(recordedClientPaths);
      if ((!restoredController?.controllerUrl || !restoredController?.controllerSecret)
        && typeof resolveControllerAfterRestore === 'function') {
        restoredController = await resolveControllerAfterRestore();
      }
      if (!restoredController?.controllerUrl || !restoredController?.controllerSecret) return false;
      if (!await verifyRestoredRuntime(restoredController)) return false;
      await restoreAcceptanceLineage(record);
      return true;
    },
  });
}
