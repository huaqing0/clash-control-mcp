/**
 * Five-State Verification Engine.
 *
 * Per v2.3.1 §8.4 (updated):
 *   desiredState   - what the config file should achieve
 *   persistedState - what the real owner file actually stores
 *   reportedState  - what Mihomo/Verge API reports
 *   guiState       - what the Verge GUI/memory shows
 *   observedState  - what the OS actually observes
 *
 * Non-system settings require: desired / persisted / reported / gui consistency.
 * System-level settings also require: observedState consistency.
 * Any unverified state must be marked UNVERIFIED, not inferred as success.
 */

import type { MihomoClient } from './mihomo-client.js';

// --- Types ---

export type StateName = 'desiredState' | 'persistedState' | 'reportedState' | 'guiState' | 'observedState';
export type VerificationStatus = 'CONSISTENT' | 'INCONSISTENT' | 'UNVERIFIED';
export type SettingCategory = 'non_system' | 'system';

export interface StateValue {
  name: StateName;
  value: unknown;
  verified: boolean;
  source: string;
  message?: string;
  matchesDesired?: boolean;
}

export interface FiveStateResult {
  setting: string;
  category: SettingCategory;
  states: StateValue[];
  status: VerificationStatus;
  consistent: boolean;
  summary: string;
}

// --- Verification ---

/**
 * Verify a setting across five states.
 *
 * Per §8.4: non-system settings require desired/persisted/reported/gui.
 * System-level settings also require observedState.
 *
 * guiState is always UNVERIFIED in v0.4 because we have no verified
 * mechanism to read Verge's internal memory state.
 */
export async function verifyFiveStates(params: {
  setting: string;
  category: SettingCategory;
  desiredState: unknown;
  persistedState: unknown;
  client: MihomoClient;
  runtimeKey: string;
  reportedState?: unknown;
  reportedSource?: string;
  reportedVerified?: boolean;
  reportedMatchesDesired?: boolean;
  guiState?: unknown;
  guiSource?: string;
  guiVerified?: boolean;
  observedState?: unknown;   // provided by system-level verifiers
  observedSource?: string;
  observedVerified?: boolean;
  observedMatchesDesired?: boolean;
}): Promise<FiveStateResult> {
  const states: StateValue[] = [];

  // 1. desiredState - always known
  states.push({
    name: 'desiredState',
    value: params.desiredState,
    verified: true,
    source: 'user request',
  });

  // 2. persistedState - from owner file
  states.push({
    name: 'persistedState',
    value: params.persistedState,
    verified: true,
    source: 'owner file',
  });

  // 3. reportedState - from Mihomo API
  let reportedValue: unknown = params.reportedState;
  let reportedVerified = params.reportedVerified ?? false;
  if (params.reportedState === undefined && params.reportedVerified === undefined) {
    try {
      const config = await params.client.getConfigs();
      reportedValue = getNestedValue(config, params.runtimeKey);
      reportedVerified = reportedValue !== undefined;
    } catch {
      reportedVerified = false;
    }
  }
  states.push({
    name: 'reportedState',
    value: reportedValue,
    verified: reportedVerified,
    matchesDesired: params.reportedMatchesDesired,
    source: params.reportedSource ?? 'Mihomo API /configs',
    ...(!reportedVerified ? { message: 'Could not read Mihomo runtime config' } : {}),
  });

  // 4. guiState - verified only when an authenticated in-process Verge
  // Adapter returns the value from the same draft used by the GUI.
  states.push({
    name: 'guiState',
    value: params.guiState,
    verified: params.guiVerified ?? false,
    source: params.guiSource ?? 'Verge GUI memory',
    ...(!(params.guiVerified ?? false) ? { message: 'Verge GUI memory state is not verifiable without authenticated Adapter evidence' } : {}),
  });

  // 5. observedState - only for system-level settings
  if (params.category === 'system') {
    if (params.observedState !== undefined) {
      states.push({
        name: 'observedState',
        value: params.observedState,
        verified: params.observedVerified ?? true,
        matchesDesired: params.observedMatchesDesired,
        source: params.observedSource ?? 'system verifier',
      });
    } else {
      states.push({
        name: 'observedState',
        value: undefined,
        verified: false,
        source: 'system verifier',
        message: 'System-level verification not performed',
      });
    }
  }

  // Determine consistency
  const requiredStates = params.category === 'system'
    ? ['desiredState', 'persistedState', 'reportedState', 'guiState', 'observedState'] as StateName[]
    : ['desiredState', 'persistedState', 'reportedState', 'guiState'] as StateName[];

  const verifiedMismatches = states
    .filter((s) => requiredStates.includes(s.name) && s.verified && s.name !== 'desiredState')
    .filter((s) => s.matchesDesired === false || (s.matchesDesired === undefined && !deepContains(s.value, params.desiredState)));

  if (verifiedMismatches.length > 0) {
    return {
      setting: params.setting, category: params.category, states,
      status: 'INCONSISTENT', consistent: false,
      summary: `Inconsistent states: ${verifiedMismatches.map((s) => s.name).join(', ')}`,
    };
  }

  const allVerified = states
    .filter((s) => requiredStates.includes(s.name))
    .every((s) => s.verified);

  if (!allVerified) {
    const unverified = states
      .filter((s) => requiredStates.includes(s.name) && !s.verified)
      .map((s) => s.name);
    return {
      setting: params.setting,
      category: params.category,
      states,
      status: 'UNVERIFIED',
      consistent: false,
      summary: `Unverified states: ${unverified.join(', ')}`,
    };
  }

  // Every required state is verified and the mismatch pass above confirmed
  // that each state either contains the desired config value or carries
  // explicit system-observation evidence that matches the desired outcome.
  // Operational evidence (for example `{ resolvable: true }`) is intentionally
  // a different shape from the persisted DNS object and must not be compared
  // to it with exact object equality.
  return {
    setting: params.setting,
    category: params.category,
    states,
    status: 'CONSISTENT',
    consistent: true,
    summary: 'All required states are verified and match the desired state',
  };
}

// --- Helpers ---

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (typeof a !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if ((a as unknown[]).length !== (b as unknown[]).length) return false;
    return a.every((item, i) => deepEqual(item, (b as unknown[])[i]));
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  return keysA.every((k) => k in objB && deepEqual(objA[k], objB[k]));
}

function deepContains(actual: unknown, desired: unknown): boolean {
  if (deepEqual(actual, desired)) return true;
  if (!desired || typeof desired !== 'object' || !actual || typeof actual !== 'object') return false;
  if (Array.isArray(desired)) return deepEqual(actual, desired);
  return Object.entries(desired as Record<string, unknown>).every(([key, value]) =>
    key in (actual as Record<string, unknown>) && deepContains((actual as Record<string, unknown>)[key], value)
  );
}

/**
 * Get a nested value from an object using dot notation.
 * e.g., getNestedValue(config, 'tun.enable') -> config.tun.enable
 */
function getNestedValue(obj: Record<string, unknown>, key: string): unknown {
  const parts = key.split('.');
  let current: unknown = obj;
  for (const part of parts) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}
