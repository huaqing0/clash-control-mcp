/**
 * Tools: clash.runtime.refresh_proxy_provider, clash.runtime.refresh_rule_provider, clash.runtime.close_connection
 *
 * Per v2.3.1 §6 v0.2-B:
 *   - refresh_proxy_provider: per-provider lock + confirmed + verify
 *   - refresh_rule_provider: per-provider lock + confirmed + verify
 *   - close_connection: single connection only, NO close-all
 *
 * Per §11.1: per-provider lock (not global).
 * Per §15: refresh = 轻确认, close connection = 轻确认.
 *
 * Per v2.3.1 §17 安全策略: "关闭全部连接" is 强制确认 level, NOT supported in v0.2.
 */

import type { MihomoClient } from '../mihomo-client.js';
import { GroupLock } from '../group-lock.js';
import { ErrorCode, ClashControlMcpError } from '../errors.js';
import { redactValue } from '../redaction.js';
import { paginateConnections, paginateItems } from '../payload.js';
import type { PaginatedResult, PaginationParams, MihomoConnection } from '../mihomo/types.js';

// Per-provider in-process lock (reuses GroupLock which is generic enough for named resources)
const providerLock = new GroupLock();

function isAmbiguousControllerError(error: ClashControlMcpError | null): boolean {
  return error?.code === ErrorCode.CONTROLLER_TIMEOUT || error?.code === ErrorCode.CONTROLLER_UNREACHABLE;
}

export interface ProxyProviderSummary {
  name: string;
  type: string;
  vehicleType: string;
  refreshable: boolean;
  proxyCount: number;
  aliveCount: number;
  updatedAt: string | null;
}

export interface RuleProviderSummary {
  name: string;
  type: string;
  vehicleType: string;
  behavior: string;
  refreshable: boolean;
  ruleCount: number;
  updatedAt: string | null;
}

/** Safe discovery companion for refresh_proxy_provider. */
export async function listProxyProviders(
  client: MihomoClient,
  params: PaginationParams = {},
): Promise<PaginatedResult<ProxyProviderSummary>> {
  const response = await client.getProxyProviders();
  const items = Object.entries(response.providers).map(([key, provider]) => ({
    name: provider.name || key,
    type: provider.type,
    vehicleType: provider.vehicleType,
    refreshable: provider.vehicleType.toLowerCase() !== 'compatible',
    proxyCount: provider.proxies?.length ?? 0,
    aliveCount: provider.proxies?.filter((proxy) => proxy.alive === true).length ?? 0,
    updatedAt: provider.updatedAt ?? null,
  }));
  return redactValue(paginateItems(items, params, (item, filter) =>
    [item.name, item.type, item.vehicleType].some((value) => value.toLowerCase().includes(filter)))) as PaginatedResult<ProxyProviderSummary>;
}

/** Safe discovery companion for refresh_rule_provider. */
export async function listRuleProviders(
  client: MihomoClient,
  params: PaginationParams = {},
): Promise<PaginatedResult<RuleProviderSummary>> {
  const response = await client.getRuleProviders();
  const items = Object.entries(response.providers).map(([key, provider]) => ({
    name: provider.name || key,
    type: provider.type,
    vehicleType: provider.vehicleType,
    behavior: provider.behavior,
    refreshable: provider.vehicleType.toLowerCase() !== 'compatible',
    ruleCount: provider.ruleCount ?? 0,
    updatedAt: provider.updatedAt ?? null,
  }));
  return redactValue(paginateItems(items, params, (item, filter) =>
    [item.name, item.type, item.vehicleType, item.behavior].some((value) => value.toLowerCase().includes(filter)))) as PaginatedResult<RuleProviderSummary>;
}

/** Safe discovery companion for close_connection. */
export async function listConnections(
  client: MihomoClient,
  params: PaginationParams = {},
): Promise<PaginatedResult<Partial<MihomoConnection>>> {
  return paginateConnections(await client.getConnections(), params);
}

// --- refresh_proxy_provider ---

export interface RefreshProxyProviderParams {
  name: string;
  confirmed: boolean;
}

export interface RefreshProxyProviderResult {
  state: 'COMMITTED' | 'FAILED' | 'UNVERIFIED';
  provider: string;
  providerType: string | null;
  previousProxyCount: number;
  currentProxyCount: number | null;
  verified: boolean;
  previousUpdatedAt: string | null;
  currentUpdatedAt: string | null;
  error?: { code: string; message: string };
}

/**
 * Refresh a proxy provider.
 *
 * Flow:
 * 1. Validate name and confirmed
 * 2. Acquire provider lock
 * 3. Inside lock: read /providers/proxies, validate provider exists
 * 4. Record previous proxy count
 * 5. PUT /providers/proxies/:name
 * 6. Re-read /providers/proxies, verify provider still exists
 * 7. Release lock
 */
export async function refreshProxyProvider(
  client: MihomoClient,
  params: RefreshProxyProviderParams
): Promise<RefreshProxyProviderResult> {
  const { name, confirmed } = params;

  if (!name) {
    throw new ClashControlMcpError(ErrorCode.PROVIDER_NOT_FOUND, 'Provider name is required', false);
  }

  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Provider refresh requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  return providerLock.withLock(name, async () => {
    // 3. Validate provider exists
    const providersResponse = await client.getProxyProviders();
    const provider = providersResponse.providers[name];

    if (!provider) {
      throw new ClashControlMcpError(
        ErrorCode.PROVIDER_NOT_FOUND,
        'Proxy provider not found',
        false
      );
    }

    // 4. Record previous state
    const previousProxyCount = provider.proxies?.length ?? 0;
    const providerType = provider.type ?? null;
    const previousUpdatedAt = provider.updatedAt ?? null;

    // 5. Execute refresh
    let requestError: ClashControlMcpError | null = null;
    try {
      await client.refreshProxyProvider(name);
    } catch (err) {
      if (err instanceof ClashControlMcpError) {
        requestError = err;
      } else {
        throw err;
      }
    }

    // 6. Verify: re-read providers
    let verified = false;
    let currentProxyCount: number | null = null;
    let currentUpdatedAt: string | null = null;
    try {
      const updated = await client.getProxyProviders();
      const updatedProvider = updated.providers[name];
      if (updatedProvider) {
        currentProxyCount = updatedProvider.proxies?.length ?? 0;
        currentUpdatedAt = updatedProvider.updatedAt ?? null;
        verified = currentUpdatedAt !== null && currentUpdatedAt !== previousUpdatedAt;
      }
    } catch {
      verified = false;
    }

    const state = verified
      ? 'COMMITTED' as const
      : requestError && !isAmbiguousControllerError(requestError)
        ? 'FAILED' as const
        : 'UNVERIFIED' as const;
    return redactValue({
      state,
      provider: name,
      providerType,
      previousProxyCount,
      currentProxyCount,
      verified,
      previousUpdatedAt,
      currentUpdatedAt,
      ...(!verified ? { error: {
        code: state === 'FAILED' ? requestError!.code : 'PROVIDER_REFRESH_UNVERIFIED',
        message: requestError
          ? 'The refresh response was uncertain and no observable refresh change could be verified.'
          : 'The provider still exists, but no observable refresh change could be verified.',
      } } : {}),
    }) as RefreshProxyProviderResult;
  });
}

// --- refresh_rule_provider ---

export interface RefreshRuleProviderParams {
  name: string;
  confirmed: boolean;
}

export interface RefreshRuleProviderResult {
  state: 'COMMITTED' | 'FAILED' | 'UNVERIFIED';
  provider: string;
  providerType: string | null;
  previousRuleCount: number;
  currentRuleCount: number | null;
  verified: boolean;
  previousUpdatedAt: string | null;
  currentUpdatedAt: string | null;
  error?: { code: string; message: string };
}

/**
 * Refresh a rule provider.
 *
 * Same flow as refresh_proxy_provider but for rule providers.
 */
export async function refreshRuleProvider(
  client: MihomoClient,
  params: RefreshRuleProviderParams
): Promise<RefreshRuleProviderResult> {
  const { name, confirmed } = params;

  if (!name) {
    throw new ClashControlMcpError(ErrorCode.PROVIDER_NOT_FOUND, 'Provider name is required', false);
  }

  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Provider refresh requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  return providerLock.withLock(name, async () => {
    // Validate provider exists
    const providersResponse = await client.getRuleProviders();
    const provider = providersResponse.providers[name];

    if (!provider) {
      throw new ClashControlMcpError(
        ErrorCode.PROVIDER_NOT_FOUND,
        'Rule provider not found',
        false
      );
    }

    const previousRuleCount = provider.ruleCount ?? 0;
    const providerType = provider.type ?? null;
    const previousUpdatedAt = provider.updatedAt ?? null;

    let requestError: ClashControlMcpError | null = null;
    try {
      await client.refreshRuleProvider(name);
    } catch (err) {
      if (err instanceof ClashControlMcpError) {
        requestError = err;
      } else {
        throw err;
      }
    }

    // Verify
    let verified = false;
    let currentRuleCount: number | null = null;
    let currentUpdatedAt: string | null = null;
    try {
      const updated = await client.getRuleProviders();
      const updatedProvider = updated.providers[name];
      if (updatedProvider) {
        currentRuleCount = updatedProvider.ruleCount ?? 0;
        currentUpdatedAt = updatedProvider.updatedAt ?? null;
        verified = currentUpdatedAt !== null && currentUpdatedAt !== previousUpdatedAt;
      }
    } catch {
      verified = false;
    }

    return redactValue({
      state: verified
        ? 'COMMITTED' as const
        : requestError && !isAmbiguousControllerError(requestError)
          ? 'FAILED' as const
          : 'UNVERIFIED' as const,
      provider: name,
      providerType,
      previousRuleCount,
      currentRuleCount,
      verified,
      previousUpdatedAt,
      currentUpdatedAt,
      ...(!verified ? { error: {
        code: requestError && !isAmbiguousControllerError(requestError) ? requestError.code : 'PROVIDER_REFRESH_UNVERIFIED',
        message: requestError
          ? 'The refresh response was uncertain and no observable refresh change could be verified.'
          : 'The provider still exists, but no observable refresh change could be verified.',
      } } : {}),
    }) as RefreshRuleProviderResult;
  });
}

// --- close_connection ---

export interface CloseConnectionParams {
  connectionId: string;
  confirmed: boolean;
}

export interface CloseConnectionResult {
  state: 'COMMITTED' | 'FAILED' | 'UNVERIFIED';
  connectionId: string;
  verified: boolean;
  error?: { code: string; message: string };
}

/**
 * Close a specific connection by ID.
 *
 * Per v2.3.1 §15: light confirmation.
 * Per v2.3.1 §17: "关闭全部连接" is 强制确认 level and NOT supported.
 * This tool ONLY closes a single connection by ID.
 *
 * Flow:
 * 1. Validate connectionId and confirmed
 * 2. DELETE /connections/:id
 * 3. Verify: read /connections, confirm the ID no longer exists
 */
export async function closeConnection(
  client: MihomoClient,
  params: CloseConnectionParams
): Promise<CloseConnectionResult> {
  const { connectionId, confirmed } = params;

  if (!connectionId) {
    throw new ClashControlMcpError(
      ErrorCode.CONNECTION_NOT_FOUND,
      'Connection ID is required',
      false
    );
  }

  if (confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Connection close requires confirmation. Set "confirmed": true to proceed.',
      true
    );
  }

  const before = await client.getConnections();
  if (!before.connections.some((connection) => connection.id === connectionId)) {
    throw new ClashControlMcpError(ErrorCode.CONNECTION_NOT_FOUND, 'Connection not found', false);
  }

  // Execute close. A timeout is ambiguous, so verification is still mandatory.
  let requestError: ClashControlMcpError | null = null;
  try {
    await client.closeConnection(connectionId);
  } catch (err) {
    if (err instanceof ClashControlMcpError) {
      requestError = err;
    } else {
      throw err;
    }
  }

  // Verify: connection should no longer exist
  let verified = false;
  let verificationReadable = false;
  try {
    const connections = await client.getConnections();
    const stillExists = connections.connections.some((c) => c.id === connectionId);
    verificationReadable = true;
    verified = !stillExists;
  } catch {
    verified = false;
  }

  const state = verified ? 'COMMITTED' as const : verificationReadable ? 'FAILED' as const : 'UNVERIFIED' as const;
  return redactValue({
    state,
    connectionId,
    verified,
    ...(!verified ? { error: {
      code: verificationReadable ? 'CONNECTION_CLOSE_VERIFICATION_FAILED' : 'CONNECTION_CLOSE_UNVERIFIED',
      message: verificationReadable
        ? 'The connection is still active.'
        : requestError
          ? 'The close response was uncertain and the final connection state could not be read.'
          : 'The close request returned, but the final connection state could not be read.',
    } } : {}),
  }) as CloseConnectionResult;
}

/**
 * Export the provider lock for testing.
 */
export function getProviderLock(): GroupLock {
  return providerLock;
}
