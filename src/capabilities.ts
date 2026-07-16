/**
 * Capabilities - Aggregate environment capabilities for Agent discovery.
 *
 * Per v2.3.1 §7: Agent must call capabilities before calling write tools.
 * Per v2.3.1 §7.1: must return version compatibility info.
 * Per v2.3.1 §7.2: must detect pending transactions (PENDING_RESTART).
 *
 * Per v2.3.1 §7 (updated): settingsWrite must NOT be a single boolean.
 * Must independently report:
 *   runtimeSettingsWrite    - can modify Mihomo runtime config via API
 *   persistentSettingsWrite - can modify persistent config files
 *   vergeMemorySync        - Verge GUI memory sync verified
 *   restartResumeSupported - PENDING_RESTART -> restart -> resume verified
 *   systemStateVerification - can verify OS-level state (ports, DNS, TUN)
 *
 * In v0.4: all write capabilities remain false until desktop smoke test verifies.
 */

import type { VergeDetectionResult } from './verge-detector.js';
import type { SettingsDiscoveryResult } from './settings-discovery.js';
import type { MihomoVersion } from './mihomo/types.js';
import { redactValue } from './redaction.js';
import { TransactionStore } from './transaction-store.js';
// v0.5-B P1-2: single source of truth for write capability flags
import { getV05BWriteCapabilities } from './tools/profile-write.js';
import type { AdapterProbeResult } from './verge-adapter-client.js';

export interface CapabilitiesResult {
  version: string;
  mihomo: {
    detected: boolean;
    version: string | null;
    controller: boolean;
    controllerUrl: string | null; // redacted - no secret
  };
  verge: {
    detected: boolean;
    version: string | null;
    minimumSupportedVersion: string;
    testedVersions: string[];
    compatibility: string;
    settingsReadable: boolean;
    profileReadable: boolean;
    persistentWriteSupported: boolean;
    externalReloadSupported: boolean;
    guiStateSyncVerified: boolean;
    requiresGuiRestart: boolean;
    reloadMethod: string;
    privilegedServiceAvailable: boolean;
    writeFeaturesEnabled: boolean;
    adapter: {
      configured: boolean;
      reachable: boolean;
      authenticated: boolean;
      /** v0.5-D.3: 真实协议握手获取的 protocolVersion（不再硬编码） */
      protocolVersion: string | null;
      /** v0.5-D.3: Adapter 报告的 Verge 版本 */
      vergeVersion: string | null;
      /** v0.5-D.3: Adapter build ID */
      adapterBuildId: string | null;
      /** v0.5-D.3: Adapter 支持的 capability 列表 */
      capabilities: string[];
    };
  };
  features: {
    runtimeControl: boolean;
    configWorkspace: boolean;
    diffPreview: boolean;
    validationEngine: boolean;
    // Per v2.3.1 §7 (updated): 6 independent feature flags
    runtimeSettingsWrite: boolean;       // can modify Mihomo runtime via API
    persistentSettingsWrite: boolean;     // can modify persistent config files
    vergeMemorySync: boolean;            // Verge GUI memory sync verified
    restartResumeSupported: boolean;      // PENDING_RESTART -> restart -> resume verified
    systemStateVerification: boolean;     // can verify OS-level state
    // Legacy flags (kept for backward compatibility)
    settingsWrite: boolean;               // alias for persistentSettingsWrite
    profileWrite: boolean;
    transactions: boolean;
    recovery: boolean;
    // Runtime control tools
    testProxyDelaySupported: boolean;
    selectProxySupported: boolean;
    selectProxyPersistentSupported: boolean;
    allowLanAdapterWriteSupported: boolean;
    autoCloseConnectionWriteSupported: boolean;
    refreshProxyProviderSupported: boolean;
    refreshRuleProviderSupported: boolean;
    closeConnectionSupported: boolean;
    // v0.5-A: profile/subscription inspect + fail-closed refresh
    profileChainInspect: boolean;      // read-only chain/merge/override/rules inspect
    profileRefresh: boolean;           // remote subscription refresh (capability fail-closed in v0.5-A)
    profileActivate: boolean;
    // v0.5-B: 5 separately-gated profile write capabilities (all fail-closed)
    profileMetadataWrite: boolean;     // clash.profiles.update_metadata
    mergeWrite: boolean;               // clash.merge.update
    overrideWrite: boolean;            // clash.override.update (YAML only; JS Script blocked)
    rulesAdd: boolean;                 // clash.rules.add
    rulesRemove: boolean;              // clash.rules.remove
    // v1.1: Verge Preferences — 3 independent flags per v2.3.1 §6 v1.1-C line 867
    // (no global boolean; preferences read/write/hotkeys are independently fail-closed)
    vergePreferencesRead: boolean;     // clash.verge.preferences.inspect
    vergePreferencesWrite: boolean;    // set_basic / configure_theme / configure_layout
    vergeHotkeysWrite: boolean;        // configure_hotkeys (strong confirmation)
  };
  pendingTransactions: PendingTransaction[];
}

interface PendingTransaction {
  transactionId: string;
  state: string;
  nextAction: string;
  resumeAvailable: boolean;
  resumeRecommended: boolean;
}

export const VERSION = '1.0.0-rc.1';

/**
 * Build capabilities response from detection results.
 *
 * Per v2.3.1 §4.5: all write capabilities remain false until desktop smoke test
 * verifies Verge reload mechanism, GUI state sync, and restart resume path.
 *
 * Per v2.3.1 §8.4: five-state verification required for settings writes.
 * Per v2.3.1 §18.5: each tool must be marked with verification level.
 */
export function buildCapabilities(
  detection: VergeDetectionResult,
  settings: SettingsDiscoveryResult | null,
  mihomoVersion: MihomoVersion | null,
  controllerReachable: boolean
  , adapterProbe: AdapterProbeResult | null = null
): CapabilitiesResult {
  const adapterCapability = (capability: string): boolean => adapterProbe?.authenticated === true
    && detection.appVersion === '2.5.1'
    && adapterProbe.capabilities.includes(capability);
  const fixtureProfileWrite = getV05BWriteCapabilities();
  const adapterSettingsWrite = adapterProbe?.authenticated === true
    && detection.appVersion === '2.5.1'
    && adapterProbe.capabilities.includes('settings.clash-patch');
  // Per §7.2: read pending transactions from persistent store
  const pendingTransactions = detection.configRoot
    ? new TransactionStore(detection.configRoot, false).getPendingTransactions()
    : [];
  const recoveryRequired = pendingTransactions.some((transaction) =>
    transaction.state === 'ROLLBACK_FAILED' || transaction.state === 'RECOVERY_REQUIRED'
  );

  return redactValue({
    version: VERSION,
    mihomo: {
      detected: mihomoVersion !== null,
      version: mihomoVersion?.version ?? null,
      controller: controllerReachable,
      controllerUrl: controllerReachable ? '(connected)' : null,
    },
    verge: {
      detected: detection.detected,
      version: detection.appVersion,
      minimumSupportedVersion: detection.minimumSupportedVersion,
      testedVersions: detection.testedVersions,
      compatibility: detection.compatibility,
      settingsReadable: settings?.detected ?? false,
      profileReadable: detection.profilesYaml !== null,
      // Per §4.5: all false until desktop smoke test verifies
      persistentWriteSupported: adapterSettingsWrite,
      externalReloadSupported: adapterSettingsWrite,
      guiStateSyncVerified: adapterSettingsWrite,
      requiresGuiRestart: !adapterSettingsWrite,
      reloadMethod: adapterSettingsWrite ? 'authenticated_verge_adapter' : 'restart_required',
      privilegedServiceAvailable: detection.privilegedServiceInstalled,
      writeFeaturesEnabled: adapterSettingsWrite,
      adapter: {
        configured: adapterProbe?.configured ?? false,
        reachable: adapterProbe?.reachable ?? false,
        authenticated: adapterProbe?.authenticated ?? false,
        // v0.5-D.3: 从 health 响应获取，不再硬编码 'v1'
        protocolVersion: adapterProbe?.protocolVersion ?? null,
        vergeVersion: adapterProbe?.vergeVersion ?? null,
        adapterBuildId: adapterProbe?.adapterBuildId ?? null,
        capabilities: adapterProbe?.capabilities ?? [],
      },
    },
    features: {
      // v0.1: runtime control (read-only)
      runtimeControl: controllerReachable,
      // v0.2: runtime control tools
      testProxyDelaySupported: controllerReachable,
      selectProxySupported: controllerReachable,
      selectProxyPersistentSupported: controllerReachable
        && adapterProbe?.authenticated === true
        && adapterProbe.capabilities.includes('proxies.select-persistent'),
      allowLanAdapterWriteSupported: controllerReachable
        && adapterProbe?.authenticated === true
        && adapterProbe.capabilities.includes('settings.allow-lan'),
      autoCloseConnectionWriteSupported: adapterProbe?.authenticated === true
        && adapterProbe.capabilities.includes('settings.auto-close-connection'),
      refreshProxyProviderSupported: controllerReachable,
      refreshRuleProviderSupported: controllerReachable,
      closeConnectionSupported: controllerReachable,
      // v0.5-A: read-only profile chain inspect is always available when Verge is detected.
      // Refresh is fail-closed: false until a verified Verge external refresh IPC is desktop-verified.
      profileChainInspect: detection.detected && !!detection.profilesYaml,
      profileRefresh: adapterCapability('profiles.refresh'),
      profileActivate: adapterCapability('profiles.activate'),
      // v0.5-B P1-2: 5 profile write capabilities — single source of truth from profile-write.ts.
      // Per v2.3.1 §6 v0.5-B line 559: each tool must complete separate controlled
      // desktop smoke test before opening per tool, owner type, and Verge version range.
      // Unit tests/fixtures only prove implementation basis; never auto-enable real writes.
      // No env var / config bypass is exposed to users.
      profileMetadataWrite: fixtureProfileWrite.profileMetadataWrite
        || adapterCapability('profiles.metadata-update'),
      mergeWrite: fixtureProfileWrite.mergeWrite
        || adapterCapability('profiles.merge-update'),
      overrideWrite: fixtureProfileWrite.overrideWrite
        || adapterCapability('profiles.override-update'),
      rulesAdd: fixtureProfileWrite.rulesAdd
        || adapterCapability('profiles.rules-add'),
      rulesRemove: fixtureProfileWrite.rulesRemove
        || adapterCapability('profiles.rules-remove'),
      // v1.1: Verge Preferences — independently gated, fail-closed per category.
      // Per v2.3.1 §6 v1.1-A line 849: read tool must NOT require Adapter write capability.
      // Per v2.3.1 §6 v1.1-C line 864: write tools require authenticated Adapter + protocol/version
      // compatible + settings.verge-preferences capability. Hotkeys require additional
      // settings.verge-hotkeys-write capability (line 856).
      vergePreferencesRead: detection.detected
        && (detection.vergeYaml !== null || adapterCapability('settings.verge-preferences-read')),
      vergePreferencesWrite: adapterCapability('settings.verge-preferences')
        && adapterCapability('settings.verge-preferences-write'),
      vergeHotkeysWrite: adapterCapability('settings.verge-preferences')
        && adapterCapability('settings.verge-hotkeys-write'),
      // v0.3-A: config workspace, diff preview, validation (no persistent writes)
      configWorkspace: true,
      diffPreview: true,
      validationEngine: true,
      // v0.3-B: transactions NOT enabled until desktop smoke test verifies reload
      transactions: adapterCapability('config.workspace-apply'),
      // v0.4: 6 independent feature flags per v2.3.1 §7 (updated)
      // All false until real desktop verification
      runtimeSettingsWrite: adapterSettingsWrite,        // verified Adapter runtime update
      persistentSettingsWrite: adapterSettingsWrite,     // verified Adapter persistence
      vergeMemorySync: adapterSettingsWrite,              // verified Adapter GUI draft
      restartResumeSupported: false,      // PENDING_RESTART -> restart -> resume
      systemStateVerification: adapterSettingsWrite,     // OS-level verifiers are run per setting
      // Legacy alias
      settingsWrite: adapterSettingsWrite,
      profileWrite: adapterCapability('profiles.metadata-update')
        && adapterCapability('profiles.merge-update')
        && adapterCapability('profiles.override-update')
        && adapterCapability('profiles.rules-add')
        && adapterCapability('profiles.rules-remove'),
      recovery: recoveryRequired,
    },
    pendingTransactions,
  }) as CapabilitiesResult;
}
