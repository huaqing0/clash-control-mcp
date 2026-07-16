/**
 * Settings Discovery - Discover Verge settings and their candidate storage locations.
 *
 * Per v2.3.1 §19.1: must depend on verge-detector, never duplicate
 * process/version/path/portable detection.
 *
 * Per v2.3.1 §23 execution requirement 22:
 *   v0.1 only does Settings Discovery, not complete write mapping.
 *
 * Per review: all fields are CANDIDATES, not verified conclusions.
 * Only write_verified status (future) allows write operations.
 */

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import * as yaml from 'yaml';
import { redactValue, redactString } from './redaction.js';
import type { VergeDetectionResult } from './verge-detector.js';

export type CandidateOwner =
  | 'verge_settings'
  | 'verge_clash_base'
  | 'verge_profile'
  | 'verge_merge'
  | 'verge_override'
  | 'mihomo_runtime'
  | 'generated_runtime_config'
  | 'unknown';

export type CandidateRisk = 'low' | 'medium' | 'high';
export type SettingsMappingStatus = 'discovered' | 'unknown' | 'write_verified';

export interface DiscoveredSetting {
  uiLabel: string;
  candidateOwner: CandidateOwner;
  candidateStorage: string | null;
  candidateRuntimeKey?: string;
  candidateRisk: CandidateRisk;
  currentValue: unknown;
  present: boolean;
  mappingStatus: SettingsMappingStatus;
  readOnly: boolean;
}

export interface UnmatchedDefinition {
  uiLabel: string;
  checkedKey: string;
  candidateRisk: CandidateRisk;
  reason: string;
}

export interface SettingsDiscoveryResult {
  detected: boolean;
  configRoot: string | null;
  vergeYamlPath: string | null;
  vergeYamlKeys: string[];

  settings: DiscoveredSetting[];          // only present settings
  unmatchedDefinitions: UnmatchedDefinition[]; // probed but not found
  profileSettings: DiscoveredSetting[];

  totalDefinitionsChecked: number;
  totalPresent: number;
  totalUnknown: number;
  totalProfileSettings: number;
  totalUnmatched: number;

  mappingComplete: boolean; // false in v0.1 - only discovery
  notes: string[];
}

/**
 * Normalize error into a safe redacted string.
 */
function normalizeError(err: unknown): string {
  if (err instanceof Error) return redactString(err.message);
  if (typeof err === 'string') return redactString(err);
  return redactString(String(err ?? 'unknown error'));
}

// --- Definition tables ---

interface SettingDefinition {
  key: string;
  uiLabel: string;
  candidateRisk: CandidateRisk;
  candidateRuntimeKey?: string;
}

const NETWORK_SETTINGS: SettingDefinition[] = [
  { key: 'enable_system_proxy', uiLabel: 'System Proxy', candidateRisk: 'high', candidateRuntimeKey: 'system_proxy' },
  { key: 'enable_tun_mode', uiLabel: 'TUN Mode', candidateRisk: 'high', candidateRuntimeKey: 'tun.enable' },
  { key: 'enable_dns_settings', uiLabel: 'DNS Override', candidateRisk: 'high', candidateRuntimeKey: 'dns' },
  { key: 'ipv6', uiLabel: 'IPv6', candidateRisk: 'medium', candidateRuntimeKey: 'ipv6' },
  { key: 'unified_delay', uiLabel: 'Unified Delay', candidateRisk: 'low', candidateRuntimeKey: 'unified-delay' },
  { key: 'verge_mixed_port', uiLabel: 'Mixed Port', candidateRisk: 'high', candidateRuntimeKey: 'mixed-port' },
  { key: 'verge_socks_port', uiLabel: 'SOCKS Port', candidateRisk: 'high', candidateRuntimeKey: 'socks-port' },
  { key: 'verge_port', uiLabel: 'HTTP Port', candidateRisk: 'high', candidateRuntimeKey: 'port' },
  { key: 'verge_redir_port', uiLabel: 'Redirect Port', candidateRisk: 'medium', candidateRuntimeKey: 'redir-port' },
  { key: 'verge_socks_enabled', uiLabel: 'SOCKS Enabled', candidateRisk: 'medium' },
  { key: 'verge_http_enabled', uiLabel: 'HTTP Enabled', candidateRisk: 'medium' },
  { key: 'verge_redir_enabled', uiLabel: 'Redirect Enabled', candidateRisk: 'medium' },
  { key: 'enable_external_controller', uiLabel: 'External Controller', candidateRisk: 'high' },
  { key: 'clash_core', uiLabel: 'Clash Core', candidateRisk: 'high' },
  { key: 'proxy_host', uiLabel: 'Proxy Host', candidateRisk: 'medium' },
  { key: 'enable_proxy_guard', uiLabel: 'Proxy Guard', candidateRisk: 'medium' },
  { key: 'proxy_guard_duration', uiLabel: 'Proxy Guard Duration', candidateRisk: 'medium' },
  { key: 'proxy_auto_config', uiLabel: 'PAC Mode', candidateRisk: 'medium' },
  { key: 'enable_bypass_check', uiLabel: 'Bypass Check', candidateRisk: 'medium' },
  { key: 'use_default_bypass', uiLabel: 'Use Default Bypass', candidateRisk: 'medium' },
  { key: 'system_proxy_bypass', uiLabel: 'System Proxy Bypass', candidateRisk: 'medium' },
  { key: 'enable_allow_lan', uiLabel: 'Allow LAN', candidateRisk: 'high', candidateRuntimeKey: 'allow-lan' },
];

const RUNTIME_SETTINGS: SettingDefinition[] = [
  { key: 'auto_log_clean', uiLabel: 'Auto Log Clean', candidateRisk: 'low' },
  { key: 'auto_check_update', uiLabel: 'Auto Check Update', candidateRisk: 'low' },
  { key: 'auto_close_connection', uiLabel: 'Auto Close Connection', candidateRisk: 'low' },
  { key: 'enable_auto_backup_schedule', uiLabel: 'Auto Backup Schedule', candidateRisk: 'low' },
  { key: 'auto_backup_interval_hours', uiLabel: 'Auto Backup Interval', candidateRisk: 'low' },
  { key: 'auto_backup_on_change', uiLabel: 'Auto Backup On Change', candidateRisk: 'low' },
  { key: 'enable_auto_launch', uiLabel: 'Auto Launch', candidateRisk: 'low' },
  { key: 'enable_silent_start', uiLabel: 'Silent Start', candidateRisk: 'low' },
  { key: 'enable_auto_delay_detection', uiLabel: 'Auto Delay Detection', candidateRisk: 'low' },
  { key: 'auto_delay_detection_interval_minutes', uiLabel: 'Delay Detection Interval', candidateRisk: 'low' },
  { key: 'default_latency_test', uiLabel: 'Default Latency Test URL', candidateRisk: 'medium' },
  { key: 'default_latency_timeout', uiLabel: 'Default Latency Timeout', candidateRisk: 'low' },
  { key: 'enable_builtin_enhanced', uiLabel: 'Builtin Enhanced', candidateRisk: 'medium' },
];

// Per v2.3.1 §4.3.1: Clash Verge Rev 2.5.1 实操修订
// These settings are persisted in config.yaml (verge_clash_base owner),
// NOT in verge.yaml. Verified on macOS + Verge 2.5.1 + Mihomo v1.19.25.
const CLASH_BASE_SETTINGS: SettingDefinition[] = [
  { key: 'unified-delay', uiLabel: 'Unified Delay', candidateRisk: 'low', candidateRuntimeKey: 'unified-delay' },
  { key: 'log-level', uiLabel: 'Log Level', candidateRisk: 'low', candidateRuntimeKey: 'log-level' },
  { key: 'ipv6', uiLabel: 'IPv6', candidateRisk: 'medium', candidateRuntimeKey: 'ipv6' },
  { key: 'allow-lan', uiLabel: 'Allow LAN', candidateRisk: 'high', candidateRuntimeKey: 'allow-lan' },
  { key: 'mode', uiLabel: 'Mode', candidateRisk: 'medium', candidateRuntimeKey: 'mode' },
  { key: 'mixed-port', uiLabel: 'Mixed Port', candidateRisk: 'high', candidateRuntimeKey: 'mixed-port' },
  { key: 'port', uiLabel: 'HTTP Port', candidateRisk: 'high', candidateRuntimeKey: 'port' },
  { key: 'socks-port', uiLabel: 'SOCKS Port', candidateRisk: 'high', candidateRuntimeKey: 'socks-port' },
];

export async function discoverSettings(detection: VergeDetectionResult): Promise<SettingsDiscoveryResult> {
  const notes: string[] = [];
  const settings: DiscoveredSetting[] = [];
  const unmatched: UnmatchedDefinition[] = [];

  if (!detection.detected || !detection.vergeYaml || !detection.configRoot) {
    notes.push('Verge not detected or verge.yaml not readable - cannot discover settings');
    return {
      detected: false,
      configRoot: detection.configRoot,
      vergeYamlPath: detection.vergeYamlPath,
      vergeYamlKeys: [],
      settings: [],
      unmatchedDefinitions: [],
      profileSettings: [],
      totalDefinitionsChecked: 0,
      totalPresent: 0,
      totalUnknown: 0,
      totalProfileSettings: 0,
      totalUnmatched: 0,
      mappingComplete: false,
      notes,
    };
  }

  const vergeYaml = detection.vergeYaml;
  const vergeYamlKeys = Object.keys(vergeYaml);

  // Helper to check a definition against a source
  function checkDefinition(
    def: SettingDefinition,
    source: Record<string, unknown>,
    sourcePath: string | null,
    owner: CandidateOwner
  ): DiscoveredSetting | UnmatchedDefinition {
    const hasKey = def.key in source;
    if (hasKey) {
      return {
        uiLabel: def.uiLabel,
        candidateOwner: owner,
        candidateStorage: sourcePath,
        candidateRuntimeKey: def.candidateRuntimeKey,
        candidateRisk: def.candidateRisk,
        currentValue: redactValue(source[def.key]),
        present: true,
        mappingStatus: 'discovered',
        readOnly: true,
      };
    }
    return {
      uiLabel: def.uiLabel,
      checkedKey: def.key,
      candidateRisk: def.candidateRisk,
      reason: 'Key not present in current config file',
    };
  }

  // Check network + runtime settings against verge.yaml
  for (const def of NETWORK_SETTINGS) {
    const result = checkDefinition(def, vergeYaml, detection.vergeYamlPath, 'verge_settings');
    if ('present' in result) {
      settings.push(result);
    } else {
      unmatched.push(result);
    }
  }

  for (const def of RUNTIME_SETTINGS) {
    const result = checkDefinition(def, vergeYaml, detection.vergeYamlPath, 'verge_settings');
    if ('present' in result) {
      settings.push(result);
    } else {
      unmatched.push(result);
    }
  }

  // --- Clash Base settings (config.yaml) ---
  // Per v2.3.1 §4.3.1: unified-delay, ipv6, log-level, allow-lan, etc.
  // are persisted in config.yaml (verge_clash_base owner), not verge.yaml.
  // Verified on macOS + Verge 2.5.1 + Mihomo v1.19.25.
  const configYamlPath = detection.configYamlPath;
  if (configYamlPath && existsSync(configYamlPath)) {
    try {
      const clashBaseContent = readFileSync(configYamlPath, 'utf-8');
      const clashBaseConfig = yaml.parse(clashBaseContent) as Record<string, unknown> | null;

      if (clashBaseConfig) {
        for (const def of CLASH_BASE_SETTINGS) {
          const result = checkDefinition(def, clashBaseConfig, configYamlPath, 'verge_clash_base');
          if ('present' in result) {
            settings.push(result);
          } else {
            unmatched.push(result);
          }
        }

        // TUN block in config.yaml
        if (clashBaseConfig['tun'] && typeof clashBaseConfig['tun'] === 'object') {
          settings.push({
            uiLabel: 'TUN (Clash Base)',
            candidateOwner: 'verge_clash_base',
            candidateStorage: configYamlPath,
            candidateRuntimeKey: 'tun',
            candidateRisk: 'high',
            currentValue: redactValue(clashBaseConfig['tun']),
            present: true,
            mappingStatus: 'discovered',
            readOnly: true,
          });
        }

        // DNS block in config.yaml
        if (clashBaseConfig['dns'] && typeof clashBaseConfig['dns'] === 'object') {
          settings.push({
            uiLabel: 'DNS (Clash Base)',
            candidateOwner: 'verge_clash_base',
            candidateStorage: configYamlPath,
            candidateRuntimeKey: 'dns',
            candidateRisk: 'high',
            currentValue: redactValue(clashBaseConfig['dns']),
            present: true,
            mappingStatus: 'discovered',
            readOnly: true,
          });
        }
      }
    } catch (err) {
      notes.push(redactString(`Failed to read config.yaml: ${normalizeError(err)}`));
    }
  }

  // --- Profile-level settings ---
  const profileSettings: DiscoveredSetting[] = [];
  if (detection.activeProfile && detection.activeProfilePath) {
    try {
      const profileContent = readFileSync(detection.activeProfilePath, 'utf-8');
      const profileConfig = yaml.parse(profileContent) as Record<string, unknown> | null;

      if (profileConfig) {
        const profileDefs: SettingDefinition[] = [
          { key: 'mode', uiLabel: 'mode', candidateRisk: 'medium', candidateRuntimeKey: 'mode' },
          { key: 'mixed-port', uiLabel: 'mixed-port', candidateRisk: 'medium', candidateRuntimeKey: 'mixed-port' },
          { key: 'allow-lan', uiLabel: 'allow-lan', candidateRisk: 'high', candidateRuntimeKey: 'allow-lan' },
          { key: 'bind-address', uiLabel: 'bind-address', candidateRisk: 'high', candidateRuntimeKey: 'bind-address' },
          { key: 'ipv6', uiLabel: 'ipv6', candidateRisk: 'medium', candidateRuntimeKey: 'ipv6' },
          { key: 'log-level', uiLabel: 'log-level', candidateRisk: 'medium', candidateRuntimeKey: 'log-level' },
          { key: 'unified-delay', uiLabel: 'unified-delay', candidateRisk: 'medium', candidateRuntimeKey: 'unified-delay' },
        ];

        for (const def of profileDefs) {
          const result = checkDefinition(def, profileConfig, detection.activeProfilePath, 'verge_profile');
          if ('present' in result) {
            profileSettings.push(result);
          }
        }

        // TUN block in profile
        if (profileConfig['tun'] && typeof profileConfig['tun'] === 'object') {
          profileSettings.push({
            uiLabel: 'TUN (Profile)',
            candidateOwner: 'verge_profile',
            candidateStorage: detection.activeProfilePath,
            candidateRuntimeKey: 'tun',
            candidateRisk: 'high',
            currentValue: redactValue(profileConfig['tun']),
            present: true,
            mappingStatus: 'discovered',
            readOnly: true,
          });
        }

        // DNS block in profile
        if (profileConfig['dns'] && typeof profileConfig['dns'] === 'object') {
          profileSettings.push({
            uiLabel: 'DNS (Profile)',
            candidateOwner: 'verge_profile',
            candidateStorage: detection.activeProfilePath,
            candidateRuntimeKey: 'dns',
            candidateRisk: 'high',
            currentValue: redactValue(profileConfig['dns']),
            present: true,
            mappingStatus: 'discovered',
            readOnly: true,
          });
        }
      }
    } catch (err) {
      notes.push(redactString(`Failed to read active profile: ${normalizeError(err)}`));
    }
  }

  // --- Merge file settings ---
  if (detection.activeProfile?.option?.merge && detection.configRoot) {
    const mergePath = join(detection.configRoot, 'profiles', `${detection.activeProfile.option.merge}.yaml`);
    if (existsSync(mergePath)) {
      try {
        const mergeContent = readFileSync(mergePath, 'utf-8');
        const mergeConfig = yaml.parse(mergeContent) as Record<string, unknown> | null;
        if (mergeConfig) {
          for (const key of Object.keys(mergeConfig)) {
            profileSettings.push({
              uiLabel: `Merge: ${key}`,
              candidateOwner: 'verge_merge',
              candidateStorage: mergePath,
              candidateRuntimeKey: key,
              candidateRisk: key === 'dns' || key === 'tun' ? 'high' : 'medium',
              currentValue: redactValue(mergeConfig[key]),
              present: true,
              mappingStatus: 'discovered',
              readOnly: true,
            });
          }
        }
      } catch (err) {
        notes.push(redactString(`Failed to read merge file: ${normalizeError(err)}`));
      }
    }
  }

  const allSettings = [...settings, ...profileSettings];

  return {
    detected: true,
    configRoot: detection.configRoot,
    vergeYamlPath: detection.vergeYamlPath,
    vergeYamlKeys,
    settings: redactValue(settings) as DiscoveredSetting[],
    unmatchedDefinitions: redactValue(unmatched) as UnmatchedDefinition[],
    profileSettings: redactValue(profileSettings) as DiscoveredSetting[],
    totalDefinitionsChecked: NETWORK_SETTINGS.length + RUNTIME_SETTINGS.length + CLASH_BASE_SETTINGS.length,
    totalPresent: settings.length,
    totalUnknown: unmatched.length,
    totalProfileSettings: profileSettings.length,
    totalUnmatched: unmatched.length,
    mappingComplete: false, // v0.1: discovery only, never write_verified
    notes,
  };
}
