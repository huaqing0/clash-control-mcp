import { ClashControlMcpError, ErrorCode } from './errors.js';
import { readResponseTextLimited } from './http-response.js';
import { redactValueWithSecrets } from './redaction.js';

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export interface VergeAdapterConfig {
  url: string;
  token: string;
  timeoutMs: number;
  protocolVersion?: string;
}

export interface AdapterProfile {
  uid: string;
  type?: string;
  name?: string;
  file?: string;
  updated?: number;
}

interface ProfilesResponse {
  ok: boolean;
  profiles?: { current?: string; items?: AdapterProfile[] };
  error?: string;
}

interface OperationResponse {
  ok: boolean;
  profileUid?: string;
  outcome?: { status?: string };
  error?: string;
}

/** v0.5-D.3: health 响应 */
export interface HealthResponse {
  ok: boolean;
  protocolVersion: string;
  vergeVersion: string;
  adapterBuildId: string;
  capabilities: string[];
  error?: string;
}

/** v0.5-D.3: 激活租约 prepare 响应 */
export interface ActivationLeaseResponse {
  ok: boolean;
  operationId: string;
  previousProfileUid: string;
  targetProfileUid: string;
  deadline: number;
  state: string; // PENDING_COMMIT | COMMITTED | ROLLED_BACK | ROLLBACK_FAILED
  error?: string;
}

/** v0.5-D.3: 租约状态查询响应 */
export interface LeaseStatusResponse {
  ok: boolean;
  operationId: string;
  state: string;
  previousProfileUid?: string;
  targetProfileUid?: string;
  deadline?: number;
  error?: string;
}

/** v0.5-D.3: commit/rollback 响应 */
export interface LeaseOperationResponse {
  ok: boolean;
  operationId: string;
  state: string;
  error?: string;
}

export interface PersistentProxySelectionResponse {
  ok: boolean;
  profileUid: string;
  group: string;
  previous: string;
  requested: string;
  runtimeState: string;
  memoryState: string;
  persistedState: string;
  verified: boolean;
  guiRefreshEmitted: boolean;
  traySynced: boolean;
  autoCloseConnection: boolean;
  connectionsMatched: number;
  connectionsClosed: number;
  error?: string;
}

export interface AdapterBooleanSettingResponse {
  ok: boolean;
  setting: string;
  previous: boolean;
  desiredState: boolean;
  memoryState: boolean;
  persistedState: boolean;
  runtimeState?: boolean;
  guiRefreshEmitted?: boolean;
  verified: boolean;
  error?: string;
}

export interface AdapterClashSettingResponse {
  ok: boolean;
  setting: string;
  previous: unknown;
  desiredState: unknown;
  memoryState: unknown;
  persistedState: unknown;
  runtimeState: unknown;
  appliedToRuntime: boolean;
  verified: boolean;
  guiRefreshEmitted: boolean;
  traySynced: boolean;
  error?: string;
}

// v1.1: Verge Preferences responses.
// Per v2.3.1 §6 v1.1-B line 857: Adapter must return desiredState, memoryState,
// persistedState, guiRefreshEmitted, sideEffectState, effectiveTiming, verified,
// and rollbackVerified. Missing any current field must NOT be faked.

/** Response from GET /adapter/v1/settings/verge-preferences (read-only). */
export interface AdapterVergePreferencesResponse {
  ok: boolean;
  /** Live Config::verge memory draft (only allowlisted keys are present). */
  memoryState: Record<string, unknown>;
  /** Persisted verge.yaml snapshot (only allowlisted keys are present). */
  persistedState?: Record<string, unknown>;
  /** SHA-256 prefix of the actual verge.yaml bytes read by the Adapter. */
  ownerFingerprint: string;
  error?: string;
}

/**
 * Side-effect verification state returned by the Adapter.
 * Per P0-6: GUI-visible effects can remain `"UNVERIFIED"`; native effects such
 * as hotkey registration may be `"VERIFIED"` by the in-process Tauri manager.
 * - `"UNVERIFIED"`: write applied but GUI/OS side effect not confirmed
 * - `"VERIFIED"`:   write applied AND the applicable native/GUI side effect confirmed
 * - `null`:         side effect is not applicable for this field
 */
export type AdapterSideEffectState = 'UNVERIFIED' | 'VERIFIED' | null;

/** Response from POST /adapter/v1/settings/verge-preferences (write). */
export interface AdapterVergePreferencesWriteResponse {
  ok: boolean;
  /** Per-field results, keyed by the allowlisted preference key. */
  fields?: Record<string, {
    previous: unknown;
    desiredState: unknown;
    memoryState: unknown;
    persistedState: unknown;
    guiRefreshEmitted: boolean;
    /** Side-effect verification (e.g. visible color change, tray icon redraw). null = N/A. */
    sideEffectState: AdapterSideEffectState;
    effectiveTiming: 'IMMEDIATE' | 'NEXT_WINDOW' | 'NEXT_LAUNCH';
    verified: boolean;
  }>;
  /** Whether compensating rollback was invoked (always false on success). */
  rollbackInvoked?: boolean;
  /** Whether rollback itself verified (false when rollbackInvoked=false). */
  rollbackVerified?: boolean;
  /** New owner fingerprint after the write (for follow-up calls). */
  ownerFingerprint?: string;
  errorCode?: string;
  /**
   * Top-level GUI side-effect state. Current Preferences writes remain
   * "UNVERIFIED" because emitting a refresh is not GUI acknowledgement.
   */
  sideEffectState?: AdapterSideEffectState;
  /** Whether a GUI refresh event was queued (not the same as GUI processed). */
  guiRefreshQueued?: boolean;
  error?: string;
}

/** Response from POST /adapter/v1/settings/hotkeys (write). */
export interface AdapterHotkeysWriteResponse {
  ok: boolean;
  /** Previous mapping (function -> accelerator) before the change. */
  previousMapping?: Record<string, string>;
  /** Desired mapping after the change. */
  desiredMapping?: Record<string, string>;
  /** Mapping expected to be registered for the current global/focus state. */
  expectedNativeMapping?: Record<string, string>;
  /** Mapping actually registered at the OS level (may differ on partial failure). */
  registeredMapping?: Record<string, string>;
  /** Previous enable_global_hotkey state. */
  previousEnableGlobal?: boolean;
  /** Desired enable_global_hotkey state. */
  desiredEnableGlobal?: boolean;
  /** Live enable_global_hotkey state in memory. */
  memoryEnableGlobal?: boolean;
  /** Persisted enable_global_hotkey state in verge.yaml. */
  persistedEnableGlobal?: boolean;
  /** Whether native hotkey::Hotkey::global().update() was called. */
  nativeRegistrationInvoked?: boolean;
  /** Whether GUI refresh was emitted for the hotkeys panel. */
  guiRefreshEmitted?: boolean;
  /** Functions that failed to register (subset of desiredMapping keys). */
  registrationFailures?: string[];
  /** Whether compensating rollback was invoked. */
  rollbackInvoked?: boolean;
  /** Whether the original mapping was successfully restored. */
  rollbackVerified?: boolean;
  /** New owner fingerprint after the write. */
  ownerFingerprint?: string;
  errorCode?: string;
  /**
   * Top-level native side-effect state. The Adapter may return "VERIFIED" only
   * after the Tauri shortcut manager confirms the complete desired mapping.
   */
  sideEffectState?: AdapterSideEffectState;
  /** Whether a GUI refresh event was queued (not the same as GUI processed). */
  guiRefreshQueued?: boolean;
  error?: string;
}

export interface AdapterProfileMetadataResponse {
  ok: boolean;
  profileUid: string;
  previous: Record<string, unknown>;
  desiredState: Record<string, unknown>;
  memoryState: Record<string, unknown>;
  persistedState: Record<string, unknown>;
  verified: boolean;
  guiRefreshEmitted: boolean;
  error?: string;
}

export interface AdapterProfileFileResponse {
  ok: boolean;
  ownerUid: string;
  kind: 'merge' | 'override' | 'rules' | 'workspace';
  previousFingerprint: string;
  persistedFingerprint: string;
  runtimeApplied: boolean;
  verified: boolean;
  guiRefreshEmitted: boolean;
  error?: string;
}

export interface AdapterProbeResult {
  configured: boolean;
  reachable: boolean;
  authenticated: boolean;
  /** v0.5-D.3: 真实协议握手结果 */
  protocolVersion: string | null;
  vergeVersion: string | null;
  adapterBuildId: string | null;
  capabilities: string[];
  currentProfileUid: string | null;
  errorCode: string | null;
}

/**
 * v0.5-D.3: 协议版本兼容矩阵
 * MCP 只接受 health 返回的 protocolVersion 在此列表中
 */
const SUPPORTED_PROTOCOL_VERSIONS = ['v1'];
const SUPPORTED_VERGE_VERSIONS = ['2.5.1'];

/**
 * v0.5-D.3: MCP 所需的 Adapter capability 列表
 * health 返回的 capabilities 必须包含所有这些项
 */
const REQUIRED_CAPABILITIES = ['profiles.list', 'profiles.activate', 'profiles.refresh'];
const LEASE_STATES = new Set(['ACTIVATING', 'PENDING_COMMIT', 'COMMITTED', 'ROLLING_BACK', 'ROLLED_BACK', 'ROLLBACK_FAILED']);
const PROXY_SELECTION_RATE_LIMIT_FALLBACK_MS = 550;

function requireLeaseObject(value: unknown, requiredIdentity: boolean): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ClashControlMcpError(ErrorCode.INTERNAL_ERROR, 'Adapter returned a malformed lease response', true);
  }
  const record = value as Record<string, unknown>;
  if (record.ok !== true
    || typeof record.operationId !== 'string'
    || record.operationId.length === 0
    || typeof record.state !== 'string'
    || !LEASE_STATES.has(record.state)) {
    throw new ClashControlMcpError(ErrorCode.INTERNAL_ERROR, 'Adapter lease response does not match protocol v1', true);
  }
  if (requiredIdentity && (
    typeof record.previousProfileUid !== 'string'
    || typeof record.targetProfileUid !== 'string'
    || !Number.isSafeInteger(record.deadline)
  )) {
    throw new ClashControlMcpError(ErrorCode.INTERNAL_ERROR, 'Adapter activation lease identity is incomplete', true);
  }
  return record;
}

function getRetryAfterMs(response: Response, parsed: unknown): number | undefined {
  const bodyValue = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>).retryAfterMs
    : undefined;
  if (typeof bodyValue === 'number' && Number.isFinite(bodyValue) && bodyValue >= 0) {
    return Math.min(Math.trunc(bodyValue), 60_000);
  }
  const header = response.headers.get('retry-after');
  if (!header) return undefined;
  const seconds = Number(header);
  return Number.isFinite(seconds) && seconds >= 0
    ? Math.min(Math.ceil(seconds * 1_000), 60_000)
    : undefined;
}

function getBusyHttpStatus(error: unknown): number | null {
  // P0-7: recognize both TRANSACTION_BUSY (409 mutation busy) and
  // ADAPTER_RATE_LIMITED (429) so existing retry paths keep working after
  // the structured error-code split.
  if (!(error instanceof ClashControlMcpError)) return null;
  if (error.code !== ErrorCode.TRANSACTION_BUSY
    && error.code !== ErrorCode.ADAPTER_RATE_LIMITED) {
    return null;
  }
  const details = error.details;
  if (!details || typeof details !== 'object' || Array.isArray(details)) return null;
  const status = (details as Record<string, unknown>).httpStatus;
  return typeof status === 'number' ? status : null;
}

function getBusyRetryAfterMs(error: unknown): number | undefined {
  if (!(error instanceof ClashControlMcpError)) return undefined;
  const details = error.details;
  if (!details || typeof details !== 'object' || Array.isArray(details)) return undefined;
  const value = (details as Record<string, unknown>).retryAfterMs;
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}

export class VergeAdapterClient {
  private readonly baseUrl: string;
  /** v0.5-D.3: health 握手缓存 */
  private cachedHealth: HealthResponse | null = null;

  constructor(private readonly config: VergeAdapterConfig) {
    const url = new URL(config.url);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (
      url.protocol !== 'http:'
      || !['127.0.0.1', 'localhost', '::1'].includes(host)
      || url.username !== ''
      || url.password !== ''
      || url.search !== ''
      || url.hash !== ''
    ) {
      throw new Error('CLASH_VERGE_ADAPTER_URL must be an HTTP loopback URL');
    }
    this.baseUrl = url.toString().replace(/\/$/, '');
  }

  get configured(): boolean {
    return this.config.token.length >= 32;
  }

  /**
   * v0.5-D.3: 真实协议握手 — 调用 GET /adapter/v1/health
   * 校验 protocolVersion、Verge version、capability 列表
   */
  async health(): Promise<HealthResponse> {
    return this.request<HealthResponse>('GET', '/adapter/v1/health');
  }

  /**
   * v0.5-D.3: probe 改为先调 health 做真实握手
   *
   * 不再用硬编码 protocolVersion: 'v1'，必须真实握手。
   * 只有 health、认证、protocol 版本、Verge 版本和 capability 列表全部匹配时
   * 才视为 authenticated=true。
   */
  async probe(): Promise<AdapterProbeResult> {
    if (!this.configured) {
      return {
        configured: false,
        reachable: false,
        authenticated: false,
        protocolVersion: null,
        vergeVersion: null,
        adapterBuildId: null,
        capabilities: [],
        currentProfileUid: null,
        errorCode: 'NOT_CONFIGURED',
      };
    }

    // 1. health 握手
    let healthResult: HealthResponse;
    try {
      healthResult = await this.health();
      this.cachedHealth = healthResult;
    } catch (error) {
      const status = error instanceof AdapterHttpError ? error.status : null;
      return {
        configured: true,
        reachable: status !== null,
        authenticated: false,
        protocolVersion: null,
        vergeVersion: null,
        adapterBuildId: null,
        capabilities: [],
        currentProfileUid: null,
        errorCode: status === 401 ? 'UNAUTHORIZED' : status === 404 ? 'NOT_SUPPORTED' : 'UNREACHABLE',
      };
    }

    if (typeof healthResult !== 'object' || healthResult === null || typeof healthResult.ok !== 'boolean') {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: null,
        vergeVersion: null,
        adapterBuildId: null,
        capabilities: [],
        currentProfileUid: null,
        errorCode: 'MALFORMED_RESPONSE',
      };
    }

    // 2. 认证校验
    if (!healthResult.ok) {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: null,
        vergeVersion: null,
        adapterBuildId: null,
        capabilities: [],
        currentProfileUid: null,
        errorCode: 'UNAUTHORIZED',
      };
    }

    if (
      typeof healthResult.protocolVersion !== 'string'
      || typeof healthResult.vergeVersion !== 'string'
      || typeof healthResult.adapterBuildId !== 'string'
      || healthResult.adapterBuildId.length === 0
      || !Array.isArray(healthResult.capabilities)
      || healthResult.capabilities.some((capability) => typeof capability !== 'string')
    ) {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: null,
        vergeVersion: null,
        adapterBuildId: null,
        capabilities: [],
        currentProfileUid: null,
        errorCode: 'MALFORMED_RESPONSE',
      };
    }

    // 3. protocolVersion 兼容校验
    if (
      !SUPPORTED_PROTOCOL_VERSIONS.includes(healthResult.protocolVersion)
      || (this.config.protocolVersion !== undefined && healthResult.protocolVersion !== this.config.protocolVersion)
    ) {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: healthResult.protocolVersion,
        vergeVersion: healthResult.vergeVersion,
        adapterBuildId: healthResult.adapterBuildId,
        capabilities: healthResult.capabilities,
        currentProfileUid: null,
        errorCode: 'PROTOCOL_VERSION_MISMATCH',
      };
    }

    if (!SUPPORTED_VERGE_VERSIONS.includes(healthResult.vergeVersion)) {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: healthResult.protocolVersion,
        vergeVersion: healthResult.vergeVersion,
        adapterBuildId: healthResult.adapterBuildId,
        capabilities: healthResult.capabilities,
        currentProfileUid: null,
        errorCode: 'VERGE_VERSION_MISMATCH',
      };
    }

    // 4. capability 校验
    const hasAllCapabilities = REQUIRED_CAPABILITIES.every((cap) =>
      healthResult.capabilities.includes(cap),
    );
    if (!hasAllCapabilities) {
      return {
        configured: true,
        reachable: true,
        authenticated: false,
        protocolVersion: healthResult.protocolVersion,
        vergeVersion: healthResult.vergeVersion,
        adapterBuildId: healthResult.adapterBuildId,
        capabilities: healthResult.capabilities,
        currentProfileUid: null,
        errorCode: 'CAPABILITY_MISMATCH',
      };
    }

    // 5. 获取当前 Profile UID
    let currentProfileUid: string | null = null;
    try {
      const profiles = await this.listProfiles();
      currentProfileUid = profiles.profiles?.current ?? null;
    } catch {
      // 获取 Profile 失败不阻断 probe，但 currentProfileUid 为 null
    }

    return {
      configured: true,
      reachable: true,
      authenticated: true,
      protocolVersion: healthResult.protocolVersion,
      vergeVersion: healthResult.vergeVersion,
      adapterBuildId: healthResult.adapterBuildId,
      capabilities: healthResult.capabilities,
      currentProfileUid,
      errorCode: null,
    };
  }

  async listProfiles(): Promise<ProfilesResponse> {
    return this.request<ProfilesResponse>('GET', '/adapter/v1/profiles');
  }

  /**
   * v0.5-D.3: 激活 Profile（租约模式）
   * POST /adapter/v1/profiles/{uid}/activate
   * 返回 operationId, previousProfileUid, targetProfileUid, deadline, state=PENDING_COMMIT
   */
  async activateProfile(uid: string, rollbackAfterMs?: number, timeoutMs?: number): Promise<ActivationLeaseResponse> {
    const body = JSON.stringify({ rollbackAfterMs: rollbackAfterMs ?? 30_000 });
    const response = await this.request<unknown>('POST', `/adapter/v1/profiles/${encodeURIComponent(uid)}/activate`, timeoutMs, body);
    return requireLeaseObject(response, true) as unknown as ActivationLeaseResponse;
  }

  async refreshProfile(uid: string, timeoutMs?: number): Promise<OperationResponse> {
    return this.request<OperationResponse>('POST', `/adapter/v1/profiles/${encodeURIComponent(uid)}/refresh`, timeoutMs);
  }

  async selectProxyPersistent(
    group: string,
    proxy: string,
    expectedProfileUid?: string | null,
  ): Promise<PersistentProxySelectionResponse> {
    const body = JSON.stringify({
      group,
      proxy,
      ...(expectedProfileUid ? { expectedProfileUid } : {}),
    });
    try {
      return await this.request<PersistentProxySelectionResponse>('POST', '/adapter/v1/proxies/select', undefined, body);
    } catch (error) {
      // The Adapter deliberately limits the same group to one mutation per
      // 500 ms. A desired-state selection is safe to retry once because a 429
      // is returned before mutation. This also keeps immediate rollback from
      // being stranded behind the cooldown.
      if (getBusyHttpStatus(error) !== 429) throw error;
      const waitMs = getBusyRetryAfterMs(error) ?? PROXY_SELECTION_RATE_LIMIT_FALLBACK_MS;
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
      return this.request<PersistentProxySelectionResponse>('POST', '/adapter/v1/proxies/select', undefined, body);
    }
  }

  async setAllowLan(value: boolean): Promise<AdapterBooleanSettingResponse> {
    return this.request<AdapterBooleanSettingResponse>(
      'POST',
      '/adapter/v1/settings/allow-lan',
      undefined,
      JSON.stringify({ value }),
    );
  }

  async setAutoCloseConnection(value: boolean): Promise<AdapterBooleanSettingResponse> {
    return this.request<AdapterBooleanSettingResponse>(
      'POST',
      '/adapter/v1/settings/auto-close-connection',
      undefined,
      JSON.stringify({ value }),
    );
  }

  async setClashSetting(setting: string, value: unknown, expectedCurrent: unknown): Promise<AdapterClashSettingResponse> {
    const body = JSON.stringify({ setting, value, expectedCurrent });
    try {
      return await this.request<AdapterClashSettingResponse>('POST', '/adapter/v1/settings/clash', undefined, body);
    } catch (error) {
      if (getBusyHttpStatus(error) !== 429) throw error;
      const waitMs = getBusyRetryAfterMs(error) ?? PROXY_SELECTION_RATE_LIMIT_FALLBACK_MS;
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
      return this.request<AdapterClashSettingResponse>('POST', '/adapter/v1/settings/clash', undefined, body);
    }
  }

  // ---- v1.1: Verge Preferences ----
  // Per v2.3.1 §6 v1.1-A line 846 + v1.1-B line 853:
  //   - Read-only memory state fetch (for inspect)
  //   - Allowlist-bound write endpoint (for set_basic / configure_theme / configure_layout)
  //   - Dedicated hotkeys endpoint (for configure_hotkeys, with native registration)
  // Adapter returns desired/memory/persisted/guiRefreshEmitted/sideEffect/effectiveTiming/verified.

  /**
   * Read Adapter memory state of Verge preferences.
   * Read-only; does not require write capability. Used by inspect tool.
   * Returns null when the endpoint/capability is missing (older Adapter or
   * Adapter unreachable). The caller falls back to verge.yaml only.
   */
  async getVergePreferences(): Promise<AdapterVergePreferencesResponse | null> {
    try {
      return await this.request<AdapterVergePreferencesResponse>('GET', '/adapter/v1/settings/verge-preferences');
    } catch {
      // Best-effort read: 404 (endpoint missing on older Adapter), 401
      // (unauthenticated), network errors, and timeouts all fall back to
      // verge.yaml. The caller surfaces this in `notes`; the user can
      // diagnose Adapter state separately via clash.capabilities.
      return null;
    }
  }

  /** Strict read used by preview/confirm. Never falls back to stale files. */
  async getVergePreferencesForWrite(): Promise<AdapterVergePreferencesResponse> {
    const response = await this.request<AdapterVergePreferencesResponse>(
      'GET',
      '/adapter/v1/settings/verge-preferences',
    );
    if (response.ok !== true
      || typeof response.ownerFingerprint !== 'string'
      || !/^[0-9a-f]{32}$/.test(response.ownerFingerprint)
      || !response.memoryState
      || typeof response.memoryState !== 'object'
      || Array.isArray(response.memoryState)) {
      throw new ClashControlMcpError(
        ErrorCode.INTERNAL_ERROR,
        'Adapter returned a malformed Verge Preferences snapshot',
        true,
      );
    }
    return response;
  }

  /**
   * Write a structured preference patch through Adapter's allowlist endpoint.
   * Per v2.3.1 §6 v1.1-B line 853: requests must deserialize into a restricted
   * Preferences DTO (NOT IVerge / arbitrary JSON mapping). The Adapter performs
   * allowlist validation, state drift detection, native patch_verge invocation,
   * GUI refresh emission, sideEffect verification, and compensating rollback.
   */
  async setVergePreferences(
    patch: Record<string, unknown>,
    expectedCurrent: Record<string, unknown>,
    expectedOwnerFingerprint: string,
  ): Promise<AdapterVergePreferencesWriteResponse> {
    const body = JSON.stringify({ patch, expectedCurrent, expectedOwnerFingerprint });
    try {
      return await this.request<AdapterVergePreferencesWriteResponse>(
        'POST',
        '/adapter/v1/settings/verge-preferences',
        undefined,
        body,
      );
    } catch (error) {
      if (error instanceof AdapterHttpError && isStructuredWriteFailure(error.body)) {
        return error.body as unknown as AdapterVergePreferencesWriteResponse;
      }
      throw error;
    }
  }

  /**
   * Write a hotkey mapping patch through Adapter's dedicated hotkeys endpoint.
   * Per v2.3.1 §6 v1.1-B line 856: hotkeys must go through native registration
   * update; conflicts or partial failures must restore original mapping.
   * The Adapter returns registration state and rollback verification.
   */
  async setVergeHotkeys(
    mapping: Record<string, string>,
    enableGlobalHotkey: boolean,
    expectedCurrentMapping: Record<string, string>,
    expectedEnableGlobal: boolean,
    expectedOwnerFingerprint: string,
  ): Promise<AdapterHotkeysWriteResponse> {
    const body = JSON.stringify({
      mapping,
      enableGlobalHotkey,
      expectedCurrentMapping,
      expectedEnableGlobal,
      expectedOwnerFingerprint,
    });
    try {
      return await this.request<AdapterHotkeysWriteResponse>(
        'POST',
        '/adapter/v1/settings/hotkeys',
        undefined,
        body,
      );
    } catch (error) {
      if (error instanceof AdapterHttpError && isStructuredWriteFailure(error.body)) {
        return error.body as unknown as AdapterHotkeysWriteResponse;
      }
      throw error;
    }
  }

  async updateProfileMetadata(
    uid: string,
    patch: Record<string, unknown>,
    expectedCurrent: Record<string, unknown>,
  ): Promise<AdapterProfileMetadataResponse> {
    const path = `/adapter/v1/profiles/${encodeURIComponent(uid)}/metadata`;
    const body = JSON.stringify({ patch, expectedCurrent });
    try {
      return await this.request<AdapterProfileMetadataResponse>('POST', path, undefined, body);
    } catch (error) {
      if (getBusyHttpStatus(error) !== 429) throw error;
      const waitMs = getBusyRetryAfterMs(error) ?? PROXY_SELECTION_RATE_LIMIT_FALLBACK_MS;
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
      return this.request<AdapterProfileMetadataResponse>('POST', path, undefined, body);
    }
  }

  async updateProfileFile(
    ownerUid: string,
    kind: 'merge' | 'override' | 'rules' | 'workspace',
    content: string,
    expectedFingerprint: string,
  ): Promise<AdapterProfileFileResponse> {
    const path = `/adapter/v1/profile-files/${encodeURIComponent(ownerUid)}`;
    const body = JSON.stringify({ kind, content, expectedFingerprint });
    try {
      return await this.request<AdapterProfileFileResponse>('POST', path, undefined, body);
    } catch (error) {
      if (getBusyHttpStatus(error) !== 429) throw error;
      const waitMs = getBusyRetryAfterMs(error) ?? 800;
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
      return this.request<AdapterProfileFileResponse>('POST', path, undefined, body);
    }
  }

  /** v0.5-D.3: 查询租约状态 */
  async getOperationStatus(operationId: string): Promise<LeaseStatusResponse> {
    const response = await this.request<unknown>('GET', `/adapter/v1/operations/${encodeURIComponent(operationId)}`);
    return requireLeaseObject(response, false) as unknown as LeaseStatusResponse;
  }

  /** v0.5-D.3: commit 租约（MCP 健康验证通过后调用） */
  async commitOperation(operationId: string): Promise<LeaseOperationResponse> {
    const response = await this.request<unknown>('POST', `/adapter/v1/operations/${encodeURIComponent(operationId)}/commit`);
    return requireLeaseObject(response, false) as unknown as LeaseOperationResponse;
  }

  /** v0.5-D.3: rollback 租约（恢复到 previousProfileUid） */
  async rollbackOperation(operationId: string): Promise<LeaseOperationResponse> {
    const response = await this.request<unknown>('POST', `/adapter/v1/operations/${encodeURIComponent(operationId)}/rollback`);
    return requireLeaseObject(response, false) as unknown as LeaseOperationResponse;
  }

  /** v0.5-D.3: 获取缓存的 health 结果（避免重复握手） */
  getCachedHealth(): HealthResponse | null {
    return this.cachedHealth;
  }

  private async request<T>(method: 'GET' | 'POST', path: string, timeoutOverride?: number, body?: string): Promise<T> {
    if (!this.configured) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Clash Verge Adapter is not configured', true);
    }
    const requestedTimeout = timeoutOverride ?? this.config.timeoutMs;
    const timeoutMs = Number.isFinite(requestedTimeout)
      ? Math.min(Math.max(Math.trunc(requestedTimeout), 1_000), 60_000)
      : 30_000;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        authorization: `Bearer ${this.config.token}`,
        accept: 'application/json',
      };
      if (body) {
        headers['content-type'] = 'application/json';
      }
      const response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body,
        signal: controller.signal,
      });
      let text: string;
      try {
        text = await readResponseTextLimited(
          response,
          MAX_RESPONSE_BYTES,
          'Adapter response',
        );
      } catch (error) {
        if (error instanceof Error && error.message.includes('exceeds')) {
          throw new ClashControlMcpError(
            ErrorCode.PAYLOAD_LIMIT_EXCEEDED,
            'Clash Verge Adapter response exceeds the 2 MiB limit',
            true,
          );
        }
        throw error;
      }
      let parsed: unknown = {};
      try {
        parsed = redactValueWithSecrets(
          text ? JSON.parse(text) : {},
          [this.config.token],
        );
      } catch {
        throw new Error('Adapter returned invalid JSON');
      }
      if (!response.ok) {
        if (response.status === 409 || response.status === 429) {
          // P0-7: preserve structured error codes from the Adapter instead of
          // flattening every 409/429 into TRANSACTION_BUSY.
          //
          //   409 + errorCode="CHANGED"  -> PREFERENCES_CHANGED (state drift;
          //                                caller must re-preview before retry)
          //   409 + no errorCode         -> TRANSACTION_BUSY (mutation busy)
          //   429                        -> ADAPTER_RATE_LIMITED (retryAfterMs)
          const body = (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
            ? parsed as Record<string, unknown>
            : {};
          const errorCode = typeof body.errorCode === 'string' ? body.errorCode : null;
          const retryAfterMs = response.status === 429
            ? getRetryAfterMs(response, parsed)
            : undefined;
          if (response.status === 429) {
            throw new ClashControlMcpError(
              ErrorCode.ADAPTER_RATE_LIMITED,
              'Clash Verge Adapter rate limit is active; retry later.',
              true,
              {
                httpStatus: response.status,
                ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
              },
            );
          }
          // 409: distinguish state drift (CHANGED) from mutation busy
          if (errorCode === 'CHANGED') {
            throw new ClashControlMcpError(
              ErrorCode.PREFERENCES_CHANGED,
              'Clash Verge Adapter detected state drift since preview; re-preview before retrying.',
              true,
              {
                httpStatus: response.status,
                errorCode,
                ...(typeof body.error === 'string' ? { adapterError: body.error } : {}),
              },
            );
          }
          throw new ClashControlMcpError(
            ErrorCode.TRANSACTION_BUSY,
            'Clash Verge Adapter is processing another mutation; retry later.',
            true,
            {
              httpStatus: response.status,
            },
          );
        }
        throw new AdapterHttpError(response.status, `Adapter request failed with HTTP ${response.status}`, parsed);
      }
      return parsed as T;
    } catch (error) {
      if (controller.signal.aborted) {
        throw new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, `Clash Verge Adapter timed out after ${timeoutMs}ms`, true);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
}

class AdapterHttpError extends Error {
  constructor(readonly status: number, message: string, readonly body?: unknown) {
    super(message);
  }
}

function isStructuredWriteFailure(value: unknown): value is Record<string, unknown> {
  return !!value
    && typeof value === 'object'
    && !Array.isArray(value)
    && (value as Record<string, unknown>).ok === false
    && typeof (value as Record<string, unknown>).errorCode === 'string';
}
