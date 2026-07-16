/**
 * Tools: clash.runtime.test_proxy_delay, clash.runtime.select_proxy
 *
 * Per v0.2-A review:
 * - P0: uses official PUT /proxies/:group (not /name)
 * - P0: forced verification + forced rollback + rollback verification (no opt-out)
 * - P0: COMMITTED / ROLLED_BACK / ROLLBACK_FAILED states
 * - P1: lock acquired BEFORE reading previous (no race)
 * - P1: confirmed parameter for light confirmation
 * - P1: delay target allowlist (no arbitrary URL)
 * - P1: total deadline with AbortController
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeAdapterClient } from '../verge-adapter-client.js';
import { GroupLock } from '../group-lock.js';
import { ErrorCode, ClashControlMcpError, normalizeError, type ErrorCodeType } from '../errors.js';
import { redactValue } from '../redaction.js';

const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance']);

// Singleton group lock for the process
const groupLock = new GroupLock();

// --- Delay target allowlist ---

const DELAY_TARGETS: Record<string, string> = {
  default: 'https://www.gstatic.com/generate_204',
  google_204: 'https://www.gstatic.com/generate_204',
  cloudflare_204: 'https://cp.cloudflare.com/generate_204',
};
const MAX_DELAY_TOOL_TIMEOUT_MS = 15_000;
const DELAY_TOOL_BUFFER_MS = 1_000;

// --- test_proxy_delay ---

export interface TestProxyDelayParams {
  proxy: string;
  target?: string; // allowlist key, not a URL
  timeoutMs?: number;
  samples?: number;
}

export interface TestProxyDelayResult {
  proxy: string;
  reachable: boolean;
  samples: number[];
  medianDelayMs: number | null;
  jitterMs: number | null;
  error?: string;
  status?: 'PARTIAL';
  completed?: number;
  total?: number;
  timedOut?: boolean;
}

/**
 * Validate and sanitize delay test input parameters.
 */
function validateDelayParams(params: TestProxyDelayParams): {
  proxy: string;
  testUrl: string;
  timeoutMs: number;
  samples: number;
} {
  const { proxy, target = 'default', timeoutMs, samples } = params;

  if (!proxy || typeof proxy !== 'string') {
    throw new ClashControlMcpError(ErrorCode.PROXY_NOT_FOUND, 'Proxy name is required', false);
  }

  // Target must be in allowlist - never accept arbitrary URL
  const testUrl = DELAY_TARGETS[target];
  if (!testUrl) {
    throw new ClashControlMcpError(
      ErrorCode.OPERATION_NOT_ALLOWED,
      `Unknown delay target. Allowed: ${Object.keys(DELAY_TARGETS).join(', ')}`,
      false
    );
  }

  // Validate timeoutMs: must be finite integer, 500-30000
  let validatedTimeout = 5000;
  if (timeoutMs !== undefined) {
    if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || !Number.isInteger(timeoutMs)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'timeoutMs must be a finite integer', false);
    }
    if (timeoutMs < 500 || timeoutMs > 30000) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'timeoutMs must be between 500 and 30000', false);
    }
    validatedTimeout = timeoutMs;
  }

  // Validate samples: must be finite integer, 1-10
  let validatedSamples = 3;
  if (samples !== undefined) {
    if (typeof samples !== 'number' || !Number.isFinite(samples) || !Number.isInteger(samples)) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'samples must be a finite integer', false);
    }
    if (samples < 1 || samples > 10) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'samples must be between 1 and 10', false);
    }
    validatedSamples = samples;
  }

  return { proxy, testUrl, timeoutMs: validatedTimeout, samples: validatedSamples };
}

/**
 * Test delay for a specific proxy with multiple samples.
 * Per §14.1: has total deadline and cancellation.
 * Per §14.2: takes multiple samples and calculates median.
 *
 * No lock needed (per §11.1: 延迟测试 无全局锁).
 */
export async function testProxyDelay(
  client: MihomoClient,
  params: TestProxyDelayParams
): Promise<TestProxyDelayResult> {
  const { proxy, testUrl, timeoutMs, samples: sampleCount } = validateDelayParams(params);

  // Total deadline has a hard cap per §14.1, regardless of input size.
  const totalDeadlineMs = Math.min(
    sampleCount * timeoutMs + DELAY_TOOL_BUFFER_MS,
    MAX_DELAY_TOOL_TIMEOUT_MS
  );
  const totalController = new AbortController();
  const totalTimeout = setTimeout(() => totalController.abort(), totalDeadlineMs);

  const results: number[] = [];
  let lastError: string | undefined;
  let timedOut = false;

  try {
    // First verify proxy exists within the same tool deadline.
    try {
      const proxies = await client.getProxies({
        signal: totalController.signal,
        timeoutMs: Math.min(timeoutMs + 500, totalDeadlineMs),
      });
      if (!proxies.proxies[proxy]) {
        throw new ClashControlMcpError(ErrorCode.PROXY_NOT_FOUND, `Proxy "${proxy}" not found`, false);
      }
    } catch (err) {
      if (err instanceof ClashControlMcpError) throw err;
      throw new ClashControlMcpError(ErrorCode.CONTROLLER_UNREACHABLE, normalizeError(err), true);
    }

    for (let i = 0; i < sampleCount; i++) {
      if (totalController.signal.aborted) {
        timedOut = true;
        break;
      }
      try {
        const result = await client.getProxyDelay(proxy, testUrl, timeoutMs, totalController.signal);
        if (result.delay !== undefined && result.delay > 0) {
          results.push(result.delay);
        } else if (result.message) {
          lastError = result.message;
        }
      } catch (err) {
        if (err instanceof ClashControlMcpError && err.code === ErrorCode.CONTROLLER_UNAUTHORIZED) {
          throw err;
        }
        if (totalController.signal.aborted) {
          timedOut = true;
          lastError = 'Delay test reached its tool deadline';
          break;
        }
        lastError = normalizeError(err);
      }
    }
  } finally {
    clearTimeout(totalTimeout);
  }

  const reachable = results.length > 0;
  const medianDelayMs = results.length > 0 ? calculateMedian(results) : null;
  const jitterMs = results.length > 1 ? calculateJitter(results) : null;

  return redactValue({
    proxy,
    reachable,
    samples: results,
    medianDelayMs,
    jitterMs,
    ...(timedOut ? { status: 'PARTIAL', completed: results.length, total: sampleCount, timedOut: true } : {}),
    ...(!reachable && lastError ? { error: lastError } : {}),
  }) as TestProxyDelayResult;
}

function calculateMedian(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Math.round((sorted[mid - 1] + sorted[mid]) / 2)
    : sorted[mid];
}

function calculateJitter(values: number[]): number {
  if (values.length < 2) return 0;
  const max = Math.max(...values);
  const min = Math.min(...values);
  return max - min;
}

// --- select_proxy ---

export type SwitchState = 'COMMITTED' | 'ROLLED_BACK' | 'ROLLBACK_FAILED';

export interface SelectProxyParams {
  group: string;
  proxy: string;
  confirmed: boolean;
}

export interface SelectProxyResult {
  state: SwitchState;
  group: string;
  previous: string;
  requested: string;
  current: string;
  verified: boolean;
  rollbackAttempted: boolean;
  rollbackVerified?: boolean;
  profileUid?: string;
  runtimeState?: string;
  memoryState?: string;
  persistedState?: string;
  persistenceVerified?: boolean;
  guiRefreshEmitted?: boolean;
  traySynced?: boolean;
  autoCloseConnection?: boolean;
  connectionsMatched?: number;
  connectionsClosed?: number;
  error?: { code: ErrorCodeType; message: string };
}

type PersistentProxyAdapter = Pick<VergeAdapterClient, 'selectProxyPersistent'>;

function isDefinitiveSelectionRejection(err: unknown): boolean {
  return err instanceof ClashControlMcpError && [
    ErrorCode.CONTROLLER_UNAUTHORIZED,
    ErrorCode.GROUP_NOT_FOUND,
    ErrorCode.PROXY_NOT_IN_GROUP,
    ErrorCode.PROXY_NOT_SELECTABLE,
  ].includes(err.code as never);
}

async function restorePreviousProxy(
  client: MihomoClient,
  group: string,
  previous: string,
  requested: string,
  observedCurrent: string
): Promise<SelectProxyResult> {
  let rollbackCurrent = observedCurrent || 'UNKNOWN';

  try {
    await client.selectProxy(group, previous);
  } catch {
    // A timeout/connection loss is ambiguous; always verify the actual state below.
  }

  try {
    const afterRollback = await client.getProxies();
    rollbackCurrent = afterRollback.proxies[group]?.now ?? 'UNKNOWN';
  } catch {
    rollbackCurrent = 'UNKNOWN';
  }

  if (rollbackCurrent === previous) {
    return {
      state: 'ROLLED_BACK',
      group,
      previous,
      requested,
      current: rollbackCurrent,
      verified: false,
      rollbackAttempted: true,
      rollbackVerified: true,
      error: {
        code: ErrorCode.RUNTIME_SWITCH_VERIFICATION_FAILED,
        message: 'The requested proxy did not become active; the previous proxy was restored.',
      },
    };
  }

  return {
    state: 'ROLLBACK_FAILED',
    group,
    previous,
    requested,
    current: rollbackCurrent,
    verified: false,
    rollbackAttempted: true,
    rollbackVerified: false,
    error: {
      code: ErrorCode.ROLLBACK_FAILED,
      message: 'The previous proxy could not be restored. Manual intervention is required.',
    },
  };
}

/**
 * Select a proxy in a Selector group with FORCED verification and auto-rollback.
 *
 * Per P0: verify and rollbackOnFailure are NOT optional.
 * Per P1: lock acquired BEFORE reading previous.
 * Per P1: confirmed must be true or APPROVAL_REQUIRED is returned.
 *
 * Flow:
 * 1. Validate basic input (group, proxy, confirmed)
 * 2. Acquire group lock
 * 3. Inside lock: read /proxies, validate group/proxy
 * 4. Inside lock: record previous
 * 5. PUT /proxies/:group { name: proxy }
 * 6. Re-read /proxies, verify group.now === proxy
 * 7. If verify failed: PUT previous, re-read, verify group.now === previous
 * 8. Release lock (always, via finally)
 */
export async function selectProxy(
  client: MihomoClient,
  params: SelectProxyParams,
  adapter?: PersistentProxyAdapter | null,
  expectedProfileUid?: string | null,
): Promise<SelectProxyResult> {
  const { group, proxy, confirmed } = params;

  // 1. Basic input validation (before lock)
  if (!group) {
    throw new ClashControlMcpError(ErrorCode.GROUP_NOT_FOUND, 'Group name is required', false);
  }
  if (!proxy) {
    throw new ClashControlMcpError(ErrorCode.PROXY_NOT_FOUND, 'Proxy name is required', false);
  }

  // Light confirmation check
  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Proxy switching requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  // 2. Acquire group lock BEFORE reading any state
  return groupLock.withLock(group, async () => {
    // 3. Inside lock: read latest /proxies
    const proxiesResponse = await client.getProxies();
    const groupData = proxiesResponse.proxies[group];

    if (!groupData) {
      throw new ClashControlMcpError(ErrorCode.GROUP_NOT_FOUND, `Proxy group "${group}" not found`, false);
    }

    if (!GROUP_TYPES.has(groupData.type)) {
      throw new ClashControlMcpError(ErrorCode.PROXY_NOT_SELECTABLE, `Group "${group}" is type "${groupData.type}", not a valid group type`, false);
    }

    if (groupData.type !== 'Selector') {
      throw new ClashControlMcpError(ErrorCode.PROXY_NOT_SELECTABLE, `Group "${group}" is type "${groupData.type}". Only Selector type supports manual switching.`, false);
    }

    // Validate proxy is in group
    const candidates = groupData.all ?? [];
    if (!candidates.includes(proxy)) {
      throw new ClashControlMcpError(ErrorCode.PROXY_NOT_IN_GROUP, `Proxy "${proxy}" is not in group "${group}"`, false);
    }

    // 4. Record previous (inside lock)
    const previous = groupData.now ?? '';
    if (!previous) {
      throw new ClashControlMcpError(
        ErrorCode.RUNTIME_SWITCH_VERIFICATION_FAILED,
        'The current proxy selection is unknown; switching was not attempted.',
        true
      );
    }

    // When a verified Verge Adapter is available, it owns the complete state
    // transition: Mihomo runtime + Verge in-memory profile + profiles.yaml +
    // GUI/tray refresh + optional stale-connection cleanup. Do not silently
    // fall back to a runtime-only PUT if this atomic path fails.
    if (adapter) {
      const result = await adapter.selectProxyPersistent(group, proxy, expectedProfileUid);
      const persistenceVerified = result.ok === true
        && result.verified === true
        && result.runtimeState === proxy
        && result.memoryState === proxy
        && result.persistedState === proxy;
      if (!persistenceVerified) {
        throw new ClashControlMcpError(
          ErrorCode.TRANSACTION_FAILED,
          'Verge Adapter did not verify runtime, in-memory, and persisted proxy selection state.',
          true,
        );
      }
      return {
        state: 'COMMITTED',
        group,
        previous: result.previous,
        requested: proxy,
        current: result.runtimeState,
        verified: true,
        rollbackAttempted: false,
        profileUid: result.profileUid,
        runtimeState: result.runtimeState,
        memoryState: result.memoryState,
        persistedState: result.persistedState,
        persistenceVerified: true,
        guiRefreshEmitted: result.guiRefreshEmitted,
        traySynced: result.traySynced,
        autoCloseConnection: result.autoCloseConnection,
        connectionsMatched: result.connectionsMatched,
        connectionsClosed: result.connectionsClosed,
      };
    }

    // No-op if already selected
    if (previous === proxy) {
      return {
        state: 'COMMITTED',
        group,
        previous,
        requested: proxy,
        current: proxy,
        verified: true,
        rollbackAttempted: false,
      };
    }

    // 5. Execute switch. Timeout/connection failures are ambiguous because the
    // controller may have applied the PUT before the response was lost.
    let switchError: unknown;
    try {
      await client.selectProxy(group, proxy);
    } catch (err) {
      if (isDefinitiveSelectionRejection(err)) throw err;
      switchError = err;
    }

    // 6. Verify: re-read and check group.now
    let current = proxy;
    let verified = false;
    let verificationReadable = false;
    try {
      const updated = await client.getProxies();
      current = updated.proxies[group]?.now ?? '';
      verified = current === proxy;
      verificationReadable = true;
    } catch {
      // Verification read failed
      verified = false;
    }

    if (verified) {
      // 7a. Success
      return {
        state: 'COMMITTED',
        group,
        previous,
        requested: proxy,
        current,
        verified: true,
        rollbackAttempted: false,
      };
    }

    // If an ambiguous PUT error occurred but the previous state is still
    // confirmed active, report a safe rolled-back/no-commit result.
    if (switchError && verificationReadable && current === previous) {
      return {
        state: 'ROLLED_BACK',
        group,
        previous,
        requested: proxy,
        current,
        verified: false,
        rollbackAttempted: false,
        rollbackVerified: true,
        error: {
          code: ErrorCode.RUNTIME_SWITCH_VERIFICATION_FAILED,
          message: 'The switch response was uncertain, but the previous proxy remains active.',
        },
      };
    }

    // Verification failed or state could not be read -> forced rollback and
    // independent verification of the actual post-rollback state.
    return restorePreviousProxy(client, group, previous, proxy, current);
  });
}

/**
 * Export the group lock for testing and diagnostics.
 */
export function getGroupLock(): GroupLock {
  return groupLock;
}

/**
 * Export delay targets for testing.
 */
export function getDelayTargets(): Record<string, string> {
  return { ...DELAY_TARGETS };
}
