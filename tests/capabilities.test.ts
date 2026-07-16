import { describe, it, expect } from 'vitest';
import { buildCapabilities } from '../src/capabilities.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import type { SettingsDiscoveryResult } from '../src/settings-discovery.js';

const mockDetection: VergeDetectionResult = {
  detected: true,
  appVersion: '2.5.1',
  mihomoVersion: 'v1.19.25',
  executablePath: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
  configRoot: '/path/to/config',
  isPortable: false,
  profilesYaml: { current: 'test', items: [] },
  activeProfile: null,
  activeProfilePath: null,
  vergeYamlPath: '/path/to/verge.yaml',
  vergeYaml: {},
  generatedConfigPath: '/path/to/clash-verge.yaml',
  configYamlPath: '/path/to/config.yaml',
  clashCore: 'verge-mihomo',
  unixSocket: '/tmp/verge/verge-mihomo.sock',
  privilegedServiceInstalled: true,
  privilegedServiceName: 'test.service',
  hasMultipleInstallations: false,
  compatibility: 'tested',
  testedVersions: ['2.5.1'],
  minimumSupportedVersion: '2.0.0',
  notes: [],
};

const mockSettings: SettingsDiscoveryResult = {
  detected: true,
  configRoot: '/path/to/config',
  vergeYamlPath: '/path/to/verge.yaml',
  vergeYamlKeys: ['enable_system_proxy'],
  settings: [],
  unmatchedDefinitions: [],
  profileSettings: [],
  totalDefinitionsChecked: 35,
  totalPresent: 1,
  totalUnknown: 34,
  totalProfileSettings: 0,
  totalUnmatched: 34,
  mappingComplete: false,
  notes: [],
};

describe('capabilities', () => {
  it('returns v0.5-B capabilities with correct feature flags', () => {
    const result = buildCapabilities(mockDetection, mockSettings, { meta: true, version: 'v1.19.25' }, true);
    expect(result.version).toBe('1.0.0-rc.1');
    expect(result.mihomo.detected).toBe(true);
    expect(result.mihomo.version).toBe('v1.19.25');
    expect(result.mihomo.controller).toBe(true);
    expect(result.verge.detected).toBe(true);
    expect(result.verge.version).toBe('2.5.1');
    expect(result.verge.compatibility).toBe('tested');
    expect(result.verge.persistentWriteSupported).toBe(false);
    expect(result.verge.externalReloadSupported).toBe(false);
    expect(result.verge.guiStateSyncVerified).toBe(false);
    expect(result.verge.requiresGuiRestart).toBe(true);
    expect(result.verge.reloadMethod).toBe('restart_required');
    expect(result.verge.writeFeaturesEnabled).toBe(false);
    expect(result.features.runtimeControl).toBe(true);
    expect(result.features.testProxyDelaySupported).toBe(true);
    expect(result.features.selectProxySupported).toBe(true);
    expect(result.features.selectProxyPersistentSupported).toBe(false);
    expect(result.features.allowLanAdapterWriteSupported).toBe(false);
    expect(result.features.autoCloseConnectionWriteSupported).toBe(false);
    expect(result.features.refreshProxyProviderSupported).toBe(true);
    expect(result.features.refreshRuleProviderSupported).toBe(true);
    expect(result.features.closeConnectionSupported).toBe(true);
    expect(result.features.configWorkspace).toBe(true);
    expect(result.features.diffPreview).toBe(true);
    expect(result.features.validationEngine).toBe(true);
    expect(result.features.transactions).toBe(false);
    // v0.4: 6 independent feature flags per v2.3.1 §7 (updated)
    expect(result.features.runtimeSettingsWrite).toBe(false);
    expect(result.features.persistentSettingsWrite).toBe(false);
    expect(result.features.vergeMemorySync).toBe(false);
    expect(result.features.restartResumeSupported).toBe(false);
    expect(result.features.systemStateVerification).toBe(false);
    // v0.5-A: profile chain inspect available (read-only), refresh fail-closed
    expect(result.features.profileChainInspect).toBe(true);
    expect(result.features.profileRefresh).toBe(false);
    expect(result.features.profileActivate).toBe(false);
    // v0.5-B: 5 profile write capabilities — all separately fail-closed
    expect(result.features.profileMetadataWrite).toBe(false);
    expect(result.features.mergeWrite).toBe(false);
    expect(result.features.overrideWrite).toBe(false);
    expect(result.features.rulesAdd).toBe(false);
    expect(result.features.rulesRemove).toBe(false);
    // Legacy
    expect(result.features.settingsWrite).toBe(false);
    expect(result.features.profileWrite).toBe(false);
    expect(result.features.recovery).toBe(false);
    expect(result.pendingTransactions).toEqual([]);
  });

  it('enables only Adapter-backed Profile operations after authenticated 2.5.1 evidence', () => {
    const result = buildCapabilities(mockDetection, mockSettings, { meta: true, version: 'v1.19.25' }, true, {
      configured: true,
      reachable: true,
      authenticated: true,
      protocolVersion: 'v1',
      vergeVersion: '2.5.1',
      adapterBuildId: 'poc-61e40ba',
      capabilities: [
        'profiles.list',
        'profiles.activate',
        'profiles.refresh',
        'proxies.select-persistent',
        'settings.allow-lan',
        'settings.auto-close-connection',
      ],
      currentProfileUid: 'test',
      errorCode: null,
    });
    expect(result.features.profileRefresh).toBe(true);
    expect(result.features.profileActivate).toBe(true);
    expect(result.verge.adapter).toEqual({
      configured: true,
      reachable: true,
      authenticated: true,
      protocolVersion: 'v1',
      vergeVersion: '2.5.1',
      adapterBuildId: 'poc-61e40ba',
      capabilities: [
        'profiles.list',
        'profiles.activate',
        'profiles.refresh',
        'proxies.select-persistent',
        'settings.allow-lan',
        'settings.auto-close-connection',
      ],
    });
    expect(result.features.selectProxyPersistentSupported).toBe(true);
    expect(result.features.allowLanAdapterWriteSupported).toBe(true);
    expect(result.features.autoCloseConnectionWriteSupported).toBe(true);
    expect(result.features.profileMetadataWrite).toBe(false);
  });

  it('opens each verified write capability only when advertised by the authenticated Adapter', () => {
    const result = buildCapabilities(mockDetection, mockSettings, { meta: true, version: 'v1.19.25' }, true, {
      configured: true,
      reachable: true,
      authenticated: true,
      protocolVersion: 'v1',
      vergeVersion: '2.5.1',
      adapterBuildId: 'v1.0.0-rc.1-qa-owner-v2',
      capabilities: [
        'profiles.list',
        'profiles.activate',
        'profiles.refresh',
        'profiles.metadata-update',
        'profiles.merge-update',
        'profiles.override-update',
        'profiles.rules-add',
        'profiles.rules-remove',
        'config.workspace-apply',
        'settings.clash-patch',
      ],
      currentProfileUid: 'test',
      errorCode: null,
    });

    expect(result.features.profileMetadataWrite).toBe(true);
    expect(result.features.mergeWrite).toBe(true);
    expect(result.features.overrideWrite).toBe(true);
    expect(result.features.rulesAdd).toBe(true);
    expect(result.features.rulesRemove).toBe(true);
    expect(result.features.profileWrite).toBe(true);
    expect(result.features.transactions).toBe(true);
    expect(result.features.persistentSettingsWrite).toBe(true);
    expect(result.features.runtimeSettingsWrite).toBe(true);
    expect(result.features.vergeMemorySync).toBe(true);
    expect(result.features.systemStateVerification).toBe(true);
  });

  it('returns controller not reached when mihomo version is null', () => {
    const result = buildCapabilities(mockDetection, null, null, false);
    expect(result.mihomo.detected).toBe(false);
    expect(result.mihomo.controller).toBe(false);
    expect(result.features.runtimeControl).toBe(false);
  });

  it('disables profileChainInspect when Verge not detected', () => {
    const notDetected: VergeDetectionResult = {
      ...mockDetection,
      detected: false,
      profilesYaml: null,
      configRoot: null,
    };
    const result = buildCapabilities(notDetected, null, null, false);
    expect(result.features.profileChainInspect).toBe(false);
    expect(result.features.profileRefresh).toBe(false);
  });

  it('does not expose secret in response', () => {
    const result = buildCapabilities(mockDetection, mockSettings, { meta: true, version: 'v1.19.25' }, true);
    const json = JSON.stringify(result);
    expect(json).not.toContain('secret');
    expect(json).not.toContain('Bearer');
  });
});
