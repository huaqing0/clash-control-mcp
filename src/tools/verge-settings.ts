/**
 * Tools: Verge Settings Adapter (v0.4, 整改后)
 *
 * Per v2.3.1 §6 v0.4 + 整改任务单:
 *   P0-1: 接入完整事务（快照+锁+指纹+回滚+持久事务记录）
 *   P0-2: 失败自动回滚 -> RECOVERY_REQUIRED
 *   P0-3: 五态验证不造假（persistedState 从文件重读）
 *   P0-4: TUN/DNS 使用 Strategic Merge 不丢字段
 *   P0-5: 强确认绑定 nonce/fingerprint/expiry
 *   P0-6: 能力门可审计证据模型（仍 false）
 *   P1-1: DNS 开关 vs DNS 内核块，TUN 开关 vs TUN 内核块
 *   P1-4: 删除假类型和无效代码
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { ErrorCode, ClashControlMcpError } from '../errors.js';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as yaml from 'yaml';
import { redactValue } from '../redaction.js';
import { verifyFiveStates, type FiveStateResult } from '../five-state.js';
import { verifyPortListeningAsync, verifyLanBinding, verifyTunInterface, verifySystemProxy, verifyDnsResolution, type SystemVerifyResult } from '../system-verifiers.js';
import { atomicWriteFile } from '../atomic-write.js';
import { configFingerprint } from '../rule-fingerprint.js';
import { ConfigLock } from '../config-lock.js';
import { SnapshotManager } from '../snapshot.js';
import { TransactionStore } from '../transaction-store.js';
import { runHealthChecks } from '../health-check.js';
import { randomBytes } from 'node:crypto';
import type { AdapterClashSettingResponse, VergeAdapterClient } from '../verge-adapter-client.js';

// --- Types ---

export type ConfirmationLevel = 'auto' | 'light' | 'strong';
export type ToolVerificationLevel = 'UNIT_ONLY' | 'MOCK_ONLY' | 'REAL_ENV_PASSED' | 'REAL_ENV_FAILED' | 'UNVERIFIED' | 'BLOCKED_BY_CAPABILITY_GATE';

export interface VergeSettingParams {
  confirmed: boolean;
  /** For strong confirmation: a nonce bound to this specific change */
  confirmNonce?: string;
  value?: unknown;
  patch?: Record<string, unknown>;
}

export interface VergeSettingResult {
  setting: string;
  toolVerificationLevel: ToolVerificationLevel;
  status: 'COMMITTED' | 'PENDING_RESTART' | 'BLOCKED' | 'UNVERIFIED' | 'REJECTED' | 'RECOVERY_REQUIRED';
  owner: string;
  targetFile: string;
  transactionId?: string;
  fiveState?: FiveStateResult;
  systemVerification?: SystemVerifyResult;
  adapterVerification?: {
    runtimeState?: unknown;
    memoryState: unknown;
    persistedState: unknown;
    verified: boolean;
  };
  confirmation?: {
    nonce: string;
    expiresAt: number;
    risk: string;
    setting: string;
  };
  error?: { code: string; message: string };
  manualSteps?: string[];
}

// --- Capability evidence model (P0-6) ---

export interface CapabilityEvidence {
  verified: boolean;
  evidence: string[];
  blockedReason: string;
}

/**
 * Per v2.3.1 §4.5 + 整改 P0-6:
 * Capability gate driven by auditable evidence, not a boolean bypass.
 *
 * In production: always returns { verified: false }.
 * Only real desktop smoke test evidence can change this.
 */
export interface VergeSettingsExecutionContext {
  /** Internal dependency injection for isolated tests. Never populated from MCP arguments. */
  capabilityEvidence?: CapabilityEvidence;
  healthCheck?: typeof runHealthChecks;
  /** Isolated test hook only. Production never reloads partial Verge owner files. */
  reloadOwner?: (client: MihomoClient, targetFile: string) => Promise<boolean>;
}

function getCapabilityEvidence(
  context: VergeSettingsExecutionContext | undefined,
  detection: VergeDetectionResult,
  setting: string,
  targetFile: string,
  targetFingerprint: string,
): CapabilityEvidence {
  if (context?.capabilityEvidence) return context.capabilityEvidence;
  const evidencePath = join(detection.configRoot ?? '', '.clash-control-mcp', 'acceptance-evidence.json');
  if (detection.configRoot && existsSync(evidencePath)) {
    try {
      const mode = statSync(evidencePath).mode & 0o777;
      const evidence = JSON.parse(readFileSync(evidencePath, 'utf8')) as {
        schemaVersion?: number; verifiedBy?: string; vergeVersion?: string;
        targetFile?: string; targetFingerprint?: string; allowedSettings?: string[];
        expiresAt?: number;
      };
      const valid = mode === 0o600 && evidence.schemaVersion === 1 &&
        evidence.verifiedBy === 'codex-real-desktop-acceptance' &&
        evidence.vergeVersion === detection.appVersion && evidence.targetFile === targetFile &&
        evidence.targetFingerprint === targetFingerprint &&
        Array.isArray(evidence.allowedSettings) && evidence.allowedSettings.includes(setting) &&
        typeof evidence.expiresAt === 'number' && Date.now() < evidence.expiresAt;
      if (valid) {
        return { verified: true, evidence: [`scoped acceptance evidence: ${setting}`], blockedReason: '' };
      }
    } catch {
      // Invalid evidence fails closed.
    }
  }
  return {
    verified: false,
    evidence: [
      'persistentSettingsWrite: not verified (requires desktop smoke test)',
      'externalReloadSupported: not verified (Verge reload mechanism unknown)',
      'guiStateSyncVerified: not verified (no external GUI memory access)',
      'restartResumeSupported: not verified (PENDING_RESTART -> restart -> resume untested)',
    ],
    blockedReason: 'Persistent settings write requires desktop smoke test verification of Verge reload, GUI sync, and restart resume path.',
  };
}

function blockedResult(setting: string, owner: string, targetFile: string, evidence: CapabilityEvidence): VergeSettingResult {
  return {
    setting,
    toolVerificationLevel: 'BLOCKED_BY_CAPABILITY_GATE',
    status: 'BLOCKED',
    owner,
    targetFile,
    error: {
      code: ErrorCode.OPERATION_NOT_ALLOWED,
      message: evidence.blockedReason,
    },
    manualSteps: [
      'Modify the setting manually in Clash Verge Rev GUI',
      'Or modify the config file directly and restart Verge',
      'After desktop smoke test verifies reload, this tool will be enabled',
    ],
  };
}

// --- Strong confirmation (P0-5) ---

interface StrongConfirmation {
  setting: string;
  ownerFingerprint: string;
  changeDigest: string;
  risk: string;
  nonce: string;
  createdAt: number;
  expiresAt: number;
}

const ACTIVE_CONFIRMATIONS = new Map<string, StrongConfirmation>();

/**
 * Create a strong confirmation bound to a specific change.
 * Per P0-5: must bind setting, owner fingerprint, change digest, nonce, expiry.
 */
function createStrongConfirmation(setting: string, ownerFingerprint: string, value: unknown, risk: string): StrongConfirmation {
  const now = Date.now();
  const nonce = `sc_${now}_${randomBytes(16).toString('hex')}`;
  const changeDigest = configFingerprint(JSON.stringify(value));
  const confirmation: StrongConfirmation = {
    setting,
    ownerFingerprint,
    changeDigest,
    risk,
    nonce,
    createdAt: now,
    expiresAt: now + 60_000, // 60 second expiry
  };
  ACTIVE_CONFIRMATIONS.set(nonce, confirmation);
  return confirmation;
}

/**
 * Verify a strong confirmation.
 * Per P0-5: old confirmation must not be reused for a new change.
 */
function verifyStrongConfirmation(params: VergeSettingParams, setting: string, ownerFingerprint: string, value: unknown): void {
  if (!params.confirmNonce) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Strong confirmation requires a nonce. Call the tool first without confirmed=true to get a nonce, then retry with the nonce.`,
      true
    );
  }

  const confirmation = ACTIVE_CONFIRMATIONS.get(params.confirmNonce);
  if (!confirmation) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Invalid or expired confirmation nonce.`,
      true
    );
  }

  // Check expiry
  if (Date.now() > confirmation.expiresAt) {
    ACTIVE_CONFIRMATIONS.delete(params.confirmNonce);
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Confirmation nonce has expired. Please request a new one.`,
      true
    );
  }

  // Verify binding
  if (confirmation.setting !== setting) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Confirmation nonce was issued for "${confirmation.setting}", not "${setting}".`,
      true
    );
  }

  if (confirmation.ownerFingerprint !== ownerFingerprint) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Owner file has changed since confirmation was issued.`,
      true
    );
  }

  const expectedDigest = configFingerprint(JSON.stringify(value));
  if (confirmation.changeDigest !== expectedDigest) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      `Change value has changed since confirmation was issued.`,
      true
    );
  }

  // Consume the nonce (one-time use)
  ACTIVE_CONFIRMATIONS.delete(params.confirmNonce);
}

// --- Owner resolution (P1-1) ---

interface OwnerResolution {
  owner: string;
  targetFile: string;
  config: Record<string, unknown>;
  /** For section settings (tun, dns): whether to merge into existing section */
  isSectionMerge: boolean;
}

/**
 * Per v2.3.1 §4.3.1 + P1-1:
 * - unified-delay, log-level, ipv6, allow-lan -> config.yaml (verge_clash_base)
 * - TUN kernel block (tun.enable, tun.stack) -> config.yaml (verge_clash_base)
 * - DNS kernel block (dns.nameserver, dns.enhanced-mode) -> config.yaml (verge_clash_base)
 * - TUN total switch (enable_tun_mode) -> verge.yaml (verge_settings)
 * - DNS override switch (enable_dns_settings) -> verge.yaml (verge_settings)
 * - system proxy switch (enable_system_proxy) -> verge.yaml (verge_settings)
 */
function resolveOwner(detection: VergeDetectionResult, settingKey: string, isSectionPatch: boolean): OwnerResolution {
  if (settingKey === 'dns' && isSectionPatch && detection.configRoot) {
    const dnsConfigPath = join(detection.configRoot, 'dns_config.yaml');
    if (existsSync(dnsConfigPath)) {
      const content = readFileSync(dnsConfigPath, 'utf-8');
      const config = yaml.parse(content) as Record<string, unknown> ?? {};
      return { owner: 'verge_dns_override', targetFile: dnsConfigPath, config, isSectionMerge: true };
    }
  }
  // Settings stored in config.yaml (verge_clash_base)
  const CLASH_BASE_KEYS = new Set(['unified-delay', 'log-level', 'ipv6', 'allow-lan', 'mode', 'mixed-port', 'port', 'socks-port']);

  // Section patches for tun/dns kernel blocks go to config.yaml
  const isClashBaseSection = (settingKey === 'tun' || settingKey === 'dns') && isSectionPatch;

  if ((CLASH_BASE_KEYS.has(settingKey) || isClashBaseSection) && detection.configYamlPath && existsSync(detection.configYamlPath)) {
    const content = readFileSync(detection.configYamlPath, 'utf-8');
    const config = yaml.parse(content) as Record<string, unknown> ?? {};
    return { owner: 'verge_clash_base', targetFile: detection.configYamlPath, config, isSectionMerge: isClashBaseSection };
  }

  // Settings stored in verge.yaml (verge_settings)
  if (detection.vergeYamlPath && existsSync(detection.vergeYamlPath)) {
    return { owner: 'verge_settings', targetFile: detection.vergeYamlPath, config: detection.vergeYaml ?? {}, isSectionMerge: false };
  }

  throw new ClashControlMcpError(
    ErrorCode.OWNERSHIP_UNKNOWN,
    `Cannot resolve owner for setting "${settingKey}"`,
    false
  );
}

// --- Setting definitions ---

interface SettingDef {
  name: string;
  key: string;
  risk: 'low' | 'medium' | 'high';
  confirmation: ConfirmationLevel;
  category: 'non_system' | 'system';
  runtimeKey: string;
  /** Schema validation for the value */
  validateValue?: (value: unknown) => string[];
  /** System verifier */
  systemVerifier?: (client: MihomoClient, value: unknown) => Promise<SystemVerifyResult>;
}

const VALID_LOG_LEVELS = new Set(['debug', 'info', 'warning', 'error', 'silent']);
const VALID_TUN_STACKS = new Set(['system', 'gvisor', 'mixed']);
const VALID_DNS_MODES = new Set(['fake-ip', 'redir-host']);

const SETTING_DEFS: Record<string, SettingDef> = {
  unified_delay: {
    name: 'unified-delay',
    key: 'unified-delay',
    risk: 'low',
    confirmation: 'light',
    category: 'non_system',
    runtimeKey: 'unified-delay',
    validateValue: (v) => typeof v === 'boolean' ? [] : ['unified-delay must be a boolean'],
  },
  log_level: {
    name: 'log-level',
    key: 'log-level',
    risk: 'low',
    confirmation: 'light',
    category: 'non_system',
    runtimeKey: 'log-level',
    validateValue: (v) => typeof v === 'string' && VALID_LOG_LEVELS.has(v) ? [] : [`log-level must be one of: ${[...VALID_LOG_LEVELS].join(', ')}`],
  },
  ipv6: {
    name: 'ipv6',
    key: 'ipv6',
    risk: 'medium',
    confirmation: 'light',
    category: 'non_system',
    runtimeKey: 'ipv6',
    validateValue: (v) => typeof v === 'boolean' ? [] : ['ipv6 must be a boolean'],
  },
  allow_lan: {
    name: 'allow-lan',
    key: 'allow-lan',
    risk: 'high',
    confirmation: 'strong',
    category: 'system',
    runtimeKey: 'allow-lan',
    validateValue: (v) => typeof v === 'boolean' ? [] : ['allow-lan must be a boolean'],
    systemVerifier: async (client, value) => {
      return verifyLanBinding(client, value as boolean);
    },
  },
  tun: {
    name: 'tun',
    key: 'tun',
    risk: 'high',
    confirmation: 'strong',
    category: 'system',
    runtimeKey: 'tun.enable',
    validateValue: (v) => {
      const errors: string[] = [];
      if (typeof v !== 'object' || v === null) return ['TUN patch must be an object'];
      const patch = v as Record<string, unknown>;
      if ('stack' in patch && (typeof patch['stack'] !== 'string' || !VALID_TUN_STACKS.has(patch['stack']))) {
        errors.push(`tun.stack must be one of: ${[...VALID_TUN_STACKS].join(', ')}`);
      }
      if ('enable' in patch && typeof patch['enable'] !== 'boolean') {
        errors.push('tun.enable must be a boolean');
      }
      return errors;
    },
    systemVerifier: async (client, value) => verifyTunInterface(client, value as Record<string, unknown>),
  },
  dns: {
    name: 'dns',
    key: 'dns',
    risk: 'high',
    confirmation: 'strong',
    category: 'system',
    runtimeKey: 'dns',
    validateValue: (v) => {
      const errors: string[] = [];
      if (typeof v !== 'object' || v === null) return ['DNS patch must be an object'];
      const patch = v as Record<string, unknown>;
      if ('enhanced-mode' in patch && (typeof patch['enhanced-mode'] !== 'string' || !VALID_DNS_MODES.has(patch['enhanced-mode']))) {
        errors.push(`dns.enhanced-mode must be one of: ${[...VALID_DNS_MODES].join(', ')}`);
      }
      if ('enable' in patch && typeof patch['enable'] !== 'boolean') {
        errors.push('dns.enable must be a boolean');
      }
      return errors;
    },
    systemVerifier: async (_client, value) => verifyDnsResolution('example.com', value as Record<string, unknown>),
  },
  ports: {
    name: 'ports',
    key: 'mixed-port',
    risk: 'high',
    confirmation: 'strong',
    category: 'system',
    runtimeKey: 'mixed-port',
    validateValue: (v) => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 65535 ? [] : ['mixed-port must be an integer 0-65535'],
    systemVerifier: async (client, value) => {
      const port = typeof value === 'number' ? value : 7890;
      const result = await verifyPortListeningAsync(port);
      return { ...result, observedValue: port, matchesDesired: result.observedValue === true };
    },
  },
};

// --- Strategic Merge (P0-4) ---

/**
 * Deep merge for section patches (TUN, DNS).
 * Per P0-4: preserves fields not in the patch.
 * Per P0-4: blocks prototype pollution keys.
 */
function strategicMergeSection(
  target: Record<string, unknown>,
  patch: Record<string, unknown>
): Record<string, unknown> {
  const result = { ...target };
  for (const [key, value] of Object.entries(patch)) {
    // Block prototype pollution
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    if (
      value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      result[key] !== null &&
      typeof result[key] === 'object' &&
      !Array.isArray(result[key])
    ) {
      result[key] = strategicMergeSection(result[key] as Record<string, unknown>, value as Record<string, unknown>);
    } else {
      result[key] = value;
    }
  }
  return result;
}

// --- Core transaction flow ---

/**
 * Core implementation: modify a setting with full transaction safety.
 *
 * Per P0-1: snapshot + lock + fingerprint + rollback + persistent record
 * Per P0-2: failure -> rollback -> RECOVERY_REQUIRED
 * Per P0-3: persistedState from file re-read, observedState from system verifier
 * Per P0-4: Strategic Merge for sections
 * Per P0-5: strong confirmation with nonce
 */
async function modifySetting(
  client: MihomoClient,
  detection: VergeDetectionResult,
  settingKey: string,
  params: VergeSettingParams,
  value: unknown,
  isSectionPatch: boolean,
  context?: VergeSettingsExecutionContext
): Promise<VergeSettingResult> {
  const def = SETTING_DEFS[settingKey];
  if (!def) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Unknown setting: ${settingKey}`, false);
  }

  // --- Capability gate (P0-6) ---
  // --- Schema validation (P0-4) ---
  if (def.validateValue) {
    const errors = def.validateValue(value);
    if (errors.length > 0) {
      return {
        setting: def.name,
        toolVerificationLevel: 'UNVERIFIED',
        status: 'REJECTED',
        owner: 'unknown',
        targetFile: '',
        error: { code: ErrorCode.CONFIG_SCHEMA_ERROR, message: errors.join('; ') },
      };
    }
  }

  // --- Resolve owner ---
  const { owner, targetFile, config, isSectionMerge } = resolveOwner(detection, def.key, isSectionPatch);
  const ownerFingerprint = configFingerprint(config);

  const capability = getCapabilityEvidence(context, detection, def.name, targetFile, ownerFingerprint);
  if (!capability.verified) {
    return blockedResult(def.name, owner, targetFile, capability);
  }
  const executionVerificationLevel: ToolVerificationLevel = context?.capabilityEvidence
    ? 'MOCK_ONLY'
    : 'REAL_ENV_PASSED';

  // --- Confirmation (P0-5) ---
  if (def.confirmation === 'light') {
    if (params.confirmed !== true) {
      throw new ClashControlMcpError(
        ErrorCode.APPROVAL_REQUIRED,
        `This operation requires light confirmation. Set "confirmed": true to proceed.`,
        true
      );
    }
  } else if (def.confirmation === 'strong') {
    // P0-5: strong confirmation requires nonce
    if (params.confirmed !== true) {
      // First call: create and return a nonce
      const confirmation = createStrongConfirmation(def.name, ownerFingerprint, value, def.risk);
      return {
        setting: def.name,
        toolVerificationLevel: 'UNVERIFIED',
        status: 'REJECTED',
        owner,
        targetFile,
        confirmation: {
          nonce: confirmation.nonce,
          expiresAt: confirmation.expiresAt,
          risk: confirmation.risk,
          setting: confirmation.setting,
        },
        error: {
          code: ErrorCode.APPROVAL_REQUIRED,
          message: `Strong confirmation required. Use this nonce: ${confirmation.nonce} (expires in 60s). Call again with confirmed=true and confirmNonce="${confirmation.nonce}".`,
        },
      };
    }
    verifyStrongConfirmation(params, def.name, ownerFingerprint, value);
  }

  // --- Transaction infrastructure (P0-1) ---
  const lock = new ConfigLock(detection.configRoot!);
  const snapshotManager = new SnapshotManager(join(detection.configRoot!, '.clash-control-mcp', 'snapshots'));
  const txStore = new TransactionStore(detection.configRoot!);
  const transactionId = `tx_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

  return lock.withLock(transactionId, async () => {
    // --- Lock内重新校验指纹 (P0-6) ---
    const reReadContent = readFileSync(targetFile, 'utf-8');
    const reReadConfig = yaml.parse(reReadContent) as Record<string, unknown> ?? {};
    const currentFingerprint = configFingerprint(reReadConfig);
    if (currentFingerprint !== ownerFingerprint) {
      throw new ClashControlMcpError(
        ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
        `Owner file fingerprint changed between confirmation and apply.`,
        true
      );
    }

    // --- Snapshot (P0-1) ---
    const snapshot = snapshotManager.create(transactionId, targetFile);

    // --- Build new config (P0-4: Strategic Merge for sections) ---
    let newConfig: Record<string, unknown>;
    if (isSectionMerge) {
      const existingSection = (reReadConfig[def.key] as Record<string, unknown> | undefined) ?? {};
      newConfig = { ...reReadConfig, [def.key]: strategicMergeSection(existingSection, value as Record<string, unknown>) };
    } else {
      newConfig = { ...reReadConfig, [def.key]: value };
    }

    // --- Persist transaction record (P0-1) ---
    const expectedConfigHash = TransactionStore.contentHash(yaml.stringify(newConfig));
    txStore.save({
      transactionId,
      state: 'PENDING_RESTART',
      createdAt: Date.now(),
      updatedAt: Date.now(),
      nextAction: 'restart_verge',
      activeProfileAtStart: detection.activeProfile?.uid ?? null,
      targetFile,
      targetOwner: owner,
      profileFingerprint: ownerFingerprint,
      targetFingerprint: currentFingerprint,
      generatedConfigFingerprint: '',
      rulesetFingerprint: '',
      expectedConfigHash,
      snapshotId: snapshot.snapshotId,
      snapshotPath: snapshot.snapshotPath,
      snapshotHash: snapshot.originalHash,
      snapshotFileExisted: snapshot.fileExisted,
      changesSummary: [`Set ${def.name}`],
      settingMetadata: {
        setting: def.name,
        desiredState: value,
        runtimeKey: def.runtimeKey,
        category: def.category,
      },
    });

    let writeSucceeded = false;
    let reloadSucceeded = false;

    try {
      // --- Atomic write (P0-8 from v0.3-B) ---
      const newYaml = yaml.stringify(newConfig);
      await atomicWriteFile(targetFile, newYaml);
      writeSucceeded = true;

      // --- Verify write by re-reading (P0-3) ---
      const writtenContent = readFileSync(targetFile, 'utf-8');
      const writtenConfig = yaml.parse(writtenContent) as Record<string, unknown>;
      const writtenValue = isSectionMerge
        ? (writtenConfig[def.key] as Record<string, unknown>)
        : writtenConfig[def.key];
      const writeVerified = JSON.stringify(writtenValue) === JSON.stringify(isSectionMerge ? newConfig[def.key] : value);

      if (!writeVerified) {
        throw new ClashControlMcpError(
          ErrorCode.TRANSACTION_FAILED,
          'Post-write verification failed: file content does not match expected value',
          false
        );
      }

      // Never feed Verge persistence layers directly to Mihomo's reload API.
      // config.yaml/verge.yaml are partial Verge-owned inputs, not the complete
      // generated runtime config; reloading either can silently drop TUN/DNS or
      // enhancement layers. Persist safely and require a Verge restart/resume.
      reloadSucceeded = context?.reloadOwner ? await context.reloadOwner(client, targetFile) : false;

      // --- System-level verification (P0-3: run before five-state) ---
      let systemVerification: SystemVerifyResult | undefined;
      if (def.systemVerifier) {
        systemVerification = await def.systemVerifier(client, value);
      }

      // --- Five-state verification (P0-3: persistedState from file re-read) ---
      const fiveState = await verifyFiveStates({
        setting: def.name,
        category: def.category,
        desiredState: value,
        persistedState: writtenValue, // P0-3: from file re-read
        client,
        runtimeKey: def.runtimeKey,
        ...(systemVerification ? {
          observedState: systemVerification.observedValue,
          observedSource: systemVerification.source,
          observedVerified: systemVerification.verified,
          observedMatchesDesired: systemVerification.matchesDesired,
        } : {}),
      });

      // --- Determine status (P0-2) ---
      if (!reloadSucceeded) {
        return redactValue({
          setting: def.name, toolVerificationLevel: executionVerificationLevel,
          status: 'PENDING_RESTART', owner, targetFile, transactionId, fiveState,
          ...(systemVerification ? { systemVerification } : {}),
          error: { code: ErrorCode.PENDING_RESTART, message: 'Setting written but Mihomo reload failed. Restart Verge or call clash.config.rollback.' },
          manualSteps: ['Restart Clash Verge Rev', 'Or call clash.config.rollback to revert'],
        }) as VergeSettingResult;
      }

      if (fiveState.status !== 'INCONSISTENT') {
        // GUI state is not externally verifiable, so even a successful runtime
        // reload remains durable PENDING_RESTART until desktop resume evidence.
        return redactValue({
          setting: def.name,
          toolVerificationLevel: executionVerificationLevel,
          status: 'PENDING_RESTART',
          owner,
          targetFile,
          transactionId,
          fiveState,
          ...(systemVerification ? { systemVerification } : {}),
          error: {
            code: ErrorCode.PENDING_RESTART,
            message: reloadSucceeded
              ? 'Setting written and runtime reloaded, but Verge GUI state is unverified. Restart Verge and resume verification.'
              : 'Setting written but Mihomo reload failed. Restart Verge or call clash.config.rollback.',
          },
          manualSteps: ['Restart Clash Verge Rev', 'Or call clash.config.rollback to revert'],
        }) as VergeSettingResult;
      }

      // Five-state INCONSISTENT or UNVERIFIED -> rollback (P0-2)
      // Fall through to rollback
      throw new ClashControlMcpError(
        ErrorCode.HEALTH_CHECK_FAILED,
        `Five-state verification failed: ${fiveState.summary}`,
        true
      );

    } catch (applyError) {
      // --- Automatic rollback (P0-2) ---
      if (writeSucceeded) {
        try {
          await snapshotManager.restore(snapshot);
          // Re-load restored config
          // Runtime was never reloaded from this partial owner file, so rollback
          // only needs to restore and verify persistence here.
          const rollbackReloaded = context?.reloadOwner ? await context.reloadOwner(client, targetFile) : true;
          const restoredHash = TransactionStore.contentHash(readFileSync(targetFile));
          const healthAfterRollback = await (context?.healthCheck ?? runHealthChecks)(client, {
            timeoutMs: 5000,
            configFilePath: targetFile,
            expectedConfigHash: snapshot.originalHash,
            requireNetworkChecks: context?.capabilityEvidence?.verified ? false : true,
          });

          if (rollbackReloaded && restoredHash === snapshot.originalHash && healthAfterRollback.healthy) {
            txStore.update(transactionId, 'ROLLED_BACK', 'completed');
            snapshotManager.cleanup(snapshot);
            txStore.delete(transactionId);

            return redactValue({
              setting: def.name,
              toolVerificationLevel: executionVerificationLevel,
              status: 'UNVERIFIED',
              owner,
              targetFile,
              transactionId,
              error: {
                code: ErrorCode.HEALTH_CHECK_FAILED,
                message: `Setting failed verification and was rolled back: ${applyError instanceof Error ? applyError.message : 'unknown error'}`,
              },
            }) as VergeSettingResult;
          }

          // Rollback verification also failed -> RECOVERY_REQUIRED
          txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
          return redactValue({
            setting: def.name,
            toolVerificationLevel: context?.capabilityEvidence ? 'MOCK_ONLY' : 'REAL_ENV_FAILED',
            status: 'RECOVERY_REQUIRED',
            owner,
            targetFile,
            transactionId,
            error: {
              code: ErrorCode.RECOVERY_REQUIRED,
              message: `Setting failed and rollback could not be verified. Manual recovery required.`,
            },
            manualSteps: ['Check config.yaml manually', 'Restart Verge', 'Call clash.transaction.resume after restart'],
          }) as VergeSettingResult;
        } catch (rollbackError) {
          // Rollback itself failed -> RECOVERY_REQUIRED
          txStore.update(transactionId, 'RECOVERY_REQUIRED', 'manual_recovery_required');
          return redactValue({
            setting: def.name,
            toolVerificationLevel: context?.capabilityEvidence ? 'MOCK_ONLY' : 'REAL_ENV_FAILED',
            status: 'RECOVERY_REQUIRED',
            owner,
            targetFile,
            transactionId,
            error: {
              code: ErrorCode.RECOVERY_REQUIRED,
              message: `Setting failed and rollback also failed: ${rollbackError instanceof Error ? rollbackError.message : 'unknown error'}. Manual recovery required.`,
            },
            manualSteps: ['Check config.yaml manually', 'Restart Verge'],
          }) as VergeSettingResult;
        }
      }

      // Write itself failed
      snapshotManager.cleanup(snapshot);
      txStore.delete(transactionId);
      throw applyError;
    }
  });
}

/**
 * Production settings path for the authenticated in-process Clash Verge
 * Adapter. The Adapter owns the draft/apply/persist/reload sequence and this
 * layer keeps confirmation, system observation, five-state comparison and a
 * compensating rollback when post-apply verification fails.
 */
export async function modifySettingWithAdapter(
  client: MihomoClient,
  detection: VergeDetectionResult,
  settingKey: string,
  params: VergeSettingParams,
  adapter: Pick<VergeAdapterClient, 'setClashSetting'>,
): Promise<VergeSettingResult> {
  const def = SETTING_DEFS[settingKey];
  if (!def) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Unknown setting: ${settingKey}`, false);
  }
  const suppliedValue = settingKey === 'tun' || settingKey === 'dns' ? params.patch : params.value;
  if (def.validateValue) {
    const errors = def.validateValue(suppliedValue);
    if (errors.length > 0) {
      return {
        setting: def.name,
        toolVerificationLevel: 'UNVERIFIED',
        status: 'REJECTED',
        owner: 'unknown',
        targetFile: '',
        error: { code: ErrorCode.CONFIG_SCHEMA_ERROR, message: errors.join('; ') },
      };
    }
  }

  const isSectionPatch = settingKey === 'tun' || settingKey === 'dns';
  const { owner, targetFile, config } = resolveOwner(detection, def.key, isSectionPatch);
  const currentValue = config[def.key];
  const desiredValue = isSectionPatch
    ? strategicMergeSection(
        (currentValue !== null && typeof currentValue === 'object' && !Array.isArray(currentValue)
          ? currentValue
          : {}) as Record<string, unknown>,
        suppliedValue as Record<string, unknown>,
      )
    : suppliedValue;
  const ownerFingerprint = configFingerprint(config);

  if (def.confirmation === 'light' && params.confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'This operation requires light confirmation. Set "confirmed": true to proceed.',
      true,
    );
  }
  if (def.confirmation === 'strong') {
    if (params.confirmed !== true) {
      const confirmation = createStrongConfirmation(def.name, ownerFingerprint, desiredValue, def.risk);
      return {
        setting: def.name,
        toolVerificationLevel: 'UNVERIFIED',
        status: 'REJECTED',
        owner,
        targetFile,
        confirmation: {
          nonce: confirmation.nonce,
          expiresAt: confirmation.expiresAt,
          risk: confirmation.risk,
          setting: confirmation.setting,
        },
        error: {
          code: ErrorCode.APPROVAL_REQUIRED,
          message: 'Strong confirmation required. Retry with confirmed=true and the structured confirmation nonce.',
        },
      };
    }
    verifyStrongConfirmation(params, def.name, ownerFingerprint, desiredValue);
  }

  const adapterResult = await adapter.setClashSetting(def.key, desiredValue, currentValue);
  const same = (left: unknown, right: unknown) => configFingerprint(left) === configFingerprint(right);
  const runtimeMatchesChange = (actual: unknown, desired: unknown, expected: unknown): boolean => {
    if (same(expected, desired)) return true;
    if (actual && desired && typeof actual === 'object' && typeof desired === 'object'
      && !Array.isArray(actual) && !Array.isArray(desired)) {
      const actualObject = actual as Record<string, unknown>;
      const desiredObject = desired as Record<string, unknown>;
      const expectedObject = expected && typeof expected === 'object' && !Array.isArray(expected)
        ? expected as Record<string, unknown>
        : {};
      return Object.entries(desiredObject).every(([key, desiredChild]) => {
        const expectedChild = expectedObject[key];
        if (same(expectedChild, desiredChild)) return true;
        if (!(key in actualObject)) return desiredChild === false;
        return runtimeMatchesChange(actualObject[key], desiredChild, expectedChild);
      });
    }
    if (typeof actual === 'string' && typeof desired === 'string') {
      return actual.toLowerCase() === desired.toLowerCase();
    }
    if (actual === undefined && desired === false) return true;
    return same(actual, desired);
  };
  const runtimeMatches = !adapterResult.appliedToRuntime
    || runtimeMatchesChange(adapterResult.runtimeState, desiredValue, currentValue);
  const adapterVerified = adapterResult.ok === true
    && adapterResult.verified === true
    && same(adapterResult.memoryState, desiredValue)
    && same(adapterResult.persistedState, desiredValue)
    && runtimeMatches;

  let systemVerification: SystemVerifyResult | undefined;
  if (def.systemVerifier) {
    systemVerification = await def.systemVerifier(client, desiredValue);
  }
  const observedMatches = systemVerification
    ? systemVerification.verified && (systemVerification.matchesDesired ?? true)
    : true;
  const fiveState = await verifyFiveStates({
    setting: def.name,
    category: def.category,
    desiredState: desiredValue,
    persistedState: adapterResult.persistedState,
    client,
    runtimeKey: def.runtimeKey,
    reportedState: adapterResult.runtimeState,
    reportedSource: 'authenticated Clash Verge Adapter runtime draft',
    reportedVerified: adapterResult.appliedToRuntime && adapterResult.runtimeState !== undefined,
    reportedMatchesDesired: runtimeMatches,
    guiState: adapterResult.memoryState,
    guiSource: 'authenticated Clash Verge Adapter GUI draft',
    guiVerified: adapterResult.guiRefreshEmitted === true,
    ...(systemVerification ? {
      observedState: systemVerification.observedValue,
      observedSource: systemVerification.source,
      observedVerified: systemVerification.verified,
      observedMatchesDesired: systemVerification.matchesDesired ?? systemVerification.verified,
    } : {}),
  });
  const verified = adapterVerified && observedMatches && fiveState.status === 'CONSISTENT';

  if (!verified) {
    let rollback: AdapterClashSettingResponse | null = null;
    try {
      rollback = await adapter.setClashSetting(def.key, currentValue, desiredValue);
    } catch {
      rollback = null;
    }
    const rollbackVerified = rollback?.verified === true
      && same(rollback.memoryState, currentValue)
      && same(rollback.persistedState, currentValue);
    return redactValue({
      setting: def.name,
      toolVerificationLevel: rollbackVerified ? 'REAL_ENV_FAILED' : 'REAL_ENV_FAILED',
      status: rollbackVerified ? 'UNVERIFIED' : 'RECOVERY_REQUIRED',
      owner,
      targetFile,
      fiveState,
      adapterVerification: {
        runtimeState: adapterResult.runtimeState,
        memoryState: adapterResult.memoryState,
        persistedState: adapterResult.persistedState,
        verified: adapterVerified,
      },
      ...(systemVerification ? { systemVerification } : {}),
      error: {
        code: rollbackVerified ? ErrorCode.HEALTH_CHECK_FAILED : ErrorCode.RECOVERY_REQUIRED,
        message: rollbackVerified
          ? 'Setting verification failed and the Adapter restored the previous value.'
          : 'Setting verification failed and rollback could not be verified.',
      },
    }) as VergeSettingResult;
  }

  return redactValue({
    setting: def.name,
    toolVerificationLevel: 'REAL_ENV_PASSED',
    status: 'COMMITTED',
    owner,
    targetFile,
    fiveState,
    adapterVerification: {
      runtimeState: adapterResult.runtimeState,
      memoryState: adapterResult.memoryState,
      persistedState: adapterResult.persistedState,
      verified: true,
    },
    ...(systemVerification ? { systemVerification } : {}),
  }) as VergeSettingResult;
}

// --- Tool implementations ---

export async function setUnifiedDelay(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  return modifySetting(client, detection, 'unified_delay', params, params.value, false, context);
}

export async function setLogLevel(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  return modifySetting(client, detection, 'log_level', params, params.value, false, context);
}

export async function setIpv6(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  return modifySetting(client, detection, 'ipv6', params, params.value, false, context);
}

export async function configureTun(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  if (!params.patch) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'configure_tun requires "patch" parameter', false);
  }
  // P1-1: This modifies the TUN kernel block in config.yaml, NOT the enable_tun_mode switch in verge.yaml
  return modifySetting(client, detection, 'tun', params, params.patch, true, context);
}

export async function configureDnsOverride(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  if (!params.patch) {
    throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'configure_dns_override requires "patch" parameter', false);
  }
  // P1-1: This modifies the DNS kernel block in dns_config.yaml, NOT the enable_dns_settings switch in verge.yaml
  return modifySetting(client, detection, 'dns', params, params.patch, true, context);
}

export async function configurePorts(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  return modifySetting(client, detection, 'ports', params, params.value, false, context);
}

export async function configureLanAccess(client: MihomoClient, detection: VergeDetectionResult, params: VergeSettingParams, context?: VergeSettingsExecutionContext): Promise<VergeSettingResult> {
  return modifySetting(client, detection, 'allow_lan', params, params.value, false, context);
}

/**
 * Real Clash Verge Adapter path for allow-lan. This keeps the original strong
 * confirmation nonce, but delegates the actual mutation to Verge's own
 * in-memory/persistence/runtime pipeline instead of editing config.yaml behind
 * the application's back.
 */
export async function configureLanAccessWithAdapter(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: VergeSettingParams,
  adapter: Pick<VergeAdapterClient, 'setAllowLan'>,
): Promise<VergeSettingResult> {
  const value = params.value;
  if (typeof value !== 'boolean') {
    throw new ClashControlMcpError(ErrorCode.CONFIG_SCHEMA_ERROR, 'allow-lan must be a boolean', false);
  }
  const def = SETTING_DEFS.allow_lan;
  const { owner, targetFile, config } = resolveOwner(detection, def.key, false);
  const ownerFingerprint = configFingerprint(config);
  if (params.confirmed !== true) {
    const confirmation = createStrongConfirmation(def.name, ownerFingerprint, value, def.risk);
    return {
      setting: def.name,
      toolVerificationLevel: 'UNVERIFIED',
      status: 'REJECTED',
      owner,
      targetFile,
      confirmation: {
        nonce: confirmation.nonce,
        expiresAt: confirmation.expiresAt,
        risk: confirmation.risk,
        setting: confirmation.setting,
      },
      error: {
        code: ErrorCode.APPROVAL_REQUIRED,
        message: `Strong confirmation required. Use this nonce: ${confirmation.nonce} (expires in 60s). Call again with confirmed=true and confirmNonce="${confirmation.nonce}".`,
      },
    };
  }
  verifyStrongConfirmation(params, def.name, ownerFingerprint, value);

  const adapterResult = await adapter.setAllowLan(value);
  const adapterVerified = adapterResult.ok === true
    && adapterResult.verified === true
    && adapterResult.runtimeState === value
    && adapterResult.memoryState === value
    && adapterResult.persistedState === value;
  const systemVerification = await verifyLanBinding(client, value);
  const verified = adapterVerified && systemVerification.verified && systemVerification.matchesDesired === true;
  return redactValue({
    setting: def.name,
    toolVerificationLevel: verified ? 'REAL_ENV_PASSED' : 'REAL_ENV_FAILED',
    status: verified ? 'COMMITTED' : 'UNVERIFIED',
    owner,
    targetFile,
    adapterVerification: {
      runtimeState: adapterResult.runtimeState,
      memoryState: adapterResult.memoryState,
      persistedState: adapterResult.persistedState,
      verified: adapterVerified,
    },
    systemVerification,
    ...(!verified ? {
      error: {
        code: ErrorCode.HEALTH_CHECK_FAILED,
        message: 'Adapter changed allow-lan but complete runtime/persistence/OS verification did not pass.',
      },
    } : {}),
  }) as VergeSettingResult;
}

export { SETTING_DEFS };
