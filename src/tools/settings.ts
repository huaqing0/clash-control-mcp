/**
 * Tools: clash.verge.get_settings, clash.verge.get_directories, clash.verge.get_active_profile
 */

import { parseProfilesYaml, type VergeDetectionResult, type VergeProfile } from '../verge-detector.js';
import { redactValue } from '../redaction.js';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import * as yaml from 'yaml';
import { ClashControlMcpError, ErrorCode } from '../errors.js';

function readCurrentVergeYaml(detection: VergeDetectionResult): Record<string, unknown> | null {
  if (!detection.vergeYamlPath) return detection.vergeYaml;

  try {
    const parsed = yaml.parse(readFileSync(detection.vergeYamlPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Top-level value is not a mapping');
    }
    return parsed as Record<string, unknown>;
  } catch {
    // Freshness is part of this read tool's contract. Falling back to the
    // startup snapshot would silently report stale settings after Adapter writes.
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_PARSE_ERROR,
      'Unable to read the current Clash Verge settings file.',
      true,
    );
  }
}

export function getVergeSettings(detection: VergeDetectionResult) {
  const vergeYaml = readCurrentVergeYaml(detection);
  if (!vergeYaml) {
    return { detected: false, settings: null };
  }

  // Filter to network-relevant settings only (per §8.1)
  const networkKeys = [
    'enable_system_proxy', 'enable_tun_mode', 'enable_dns_settings',
    'ipv6', 'unified_delay', 'unified-delay',
    'verge_mixed_port', 'verge_socks_port', 'verge_port', 'verge_redir_port',
    'verge_socks_enabled', 'verge_http_enabled', 'verge_redir_enabled',
    'enable_external_controller', 'clash_core', 'proxy_host',
    'enable_proxy_guard', 'proxy_guard_duration', 'proxy_auto_config',
    'enable_bypass_check', 'use_default_bypass', 'system_proxy_bypass',
  ];

  const runtimeKeys = [
    'auto_log_clean', 'auto_check_update', 'auto_close_connection',
    'enable_auto_backup_schedule', 'auto_backup_interval_hours', 'auto_backup_on_change',
    'enable_auto_launch', 'enable_silent_start', 'enable_auto_delay_detection',
    'auto_delay_detection_interval_minutes', 'default_latency_test', 'default_latency_timeout',
    'enable_builtin_enhanced',
  ];

  const allKeys = [...networkKeys, ...runtimeKeys];
  const settings: Record<string, unknown> = {};
  for (const key of allKeys) {
    if (key in vergeYaml) {
      settings[key] = vergeYaml[key];
    }
  }

  return redactValue({
    detected: true,
    version: detection.appVersion,
    compatibility: detection.compatibility,
    settings,
  });
}

export function getVergeDirectories(detection: VergeDetectionResult) {
  return {
    detected: detection.detected,
    configRoot: detection.configRoot,
    executablePath: detection.executablePath,
    isPortable: detection.isPortable,
    profilesDir: detection.configRoot ? `${detection.configRoot}/profiles` : null,
    vergeYamlPath: detection.vergeYamlPath,
    generatedConfigPath: detection.generatedConfigPath,
    configYamlPath: detection.configYamlPath,
    unixSocket: detection.unixSocket,
    clashCore: detection.clashCore,
    privilegedServiceInstalled: detection.privilegedServiceInstalled,
    privilegedServiceName: detection.privilegedServiceName,
  };
}

export function getActiveProfile(detection: VergeDetectionResult) {
  let activeProfile = detection.activeProfile;
  let activeProfilePath = detection.activeProfilePath;

  // Adapter-backed mutations update profiles.yaml while this MCP process stays
  // alive. Re-read the real owner file for every read instead of returning the
  // detection-time snapshot. Falling back to stale data would make a verified
  // persistent node switch appear to have failed until the MCP restarts.
  if (detection.configRoot) {
    const profilesYamlPath = join(detection.configRoot, 'profiles.yaml');
    try {
      const currentProfiles = parseProfilesYaml(readFileSync(profilesYamlPath, 'utf8'));
      if (!currentProfiles || typeof currentProfiles.current !== 'string') {
        throw new Error('profiles.yaml is not a valid profile registry');
      }
      activeProfile = currentProfiles.items.find((item) => item.uid === currentProfiles.current) ?? null;
      if (!activeProfile) {
        throw new Error(`active profile "${currentProfiles.current}" was not found`);
      }
      activeProfilePath = resolveLiveProfilePath(detection.configRoot, activeProfile);
    } catch (error) {
      throw new ClashControlMcpError(
        ErrorCode.CONFIG_PARSE_ERROR,
        `Unable to read the current Clash Verge active profile: ${error instanceof Error ? error.message : String(error)}`,
        true,
      );
    }
  }

  if (!activeProfile) {
    return { detected: false, activeProfile: null };
  }

  return redactValue({
    detected: true,
    activeProfile: {
      uid: activeProfile.uid,
      type: activeProfile.type,
      name: activeProfile.name,
      file: activeProfile.file,
      path: activeProfilePath,
      hasUrl: !!activeProfile.url,
      selected: activeProfile.selected,
      option: activeProfile.option,
    },
  });
}

function resolveLiveProfilePath(configRoot: string, profile: VergeProfile): string {
  if (typeof profile.file !== 'string' || profile.file.length === 0) {
    throw new Error('active profile file is missing');
  }
  const profilesRoot = resolve(configRoot, 'profiles');
  const candidate = resolve(profilesRoot, profile.file);
  const canonicalRoot = existsSync(profilesRoot) ? realpathSync(profilesRoot) : profilesRoot;
  const canonicalCandidate = existsSync(candidate) ? realpathSync(candidate) : candidate;
  const rel = relative(canonicalRoot, canonicalCandidate);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error('active profile path escapes the profiles directory');
  }
  return canonicalCandidate;
}
