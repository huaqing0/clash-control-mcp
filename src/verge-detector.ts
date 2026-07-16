/**
 * Verge Detector - Detect Clash Verge Rev installation and environment.
 *
 * Per v2.3.1 §19.1: this module is the single source of truth for
 * "is Verge installed, where, what version". settings-discovery depends
 * on this and must NOT duplicate probing logic.
 *
 * Per v2.3.1 §23 execution requirement 30:
 *   Portable Mode detection must be based on Verge executable path,
 *   not MCP cwd.
 *
 * Per v2.3.1 §23 execution requirement 31:
 *   Multiple installations or config roots must stop and return ambiguity error.
 */

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import * as yaml from 'yaml';
import { normalizeError } from './errors.js';

export type VergeCompatibility = 'tested' | 'compatible' | 'unsupported';

export interface VergeProfile {
  uid: string;
  type: 'remote' | 'local' | 'merge' | 'script' | 'rules' | 'proxies' | 'groups';
  name: string | null;
  file: string;
  url?: string;
  updated?: number;
  selected?: Array<{ name: string; now: string }>;
  extra?: Record<string, unknown>;
  option?: {
    update_interval?: number;
    merge?: string;
    script?: string;
    rules?: string;
    proxies?: string;
    groups?: string;
  };
}

export interface VergeProfilesYaml {
  current: string;
  items: VergeProfile[];
}

export interface VergeDetectionResult {
  detected: boolean;
  appVersion: string | null;
  mihomoVersion: string | null;
  executablePath: string | null;
  configRoot: string | null;
  isPortable: boolean;
  profilesYaml: VergeProfilesYaml | null;
  activeProfile: VergeProfile | null;
  activeProfilePath: string | null;
  vergeYamlPath: string | null;
  vergeYaml: Record<string, unknown> | null;
  generatedConfigPath: string | null;
  configYamlPath: string | null;
  clashCore: string | null;
  unixSocket: string | null;
  privilegedServiceInstalled: boolean;
  privilegedServiceName: string | null;
  hasMultipleInstallations: boolean;
  compatibility: VergeCompatibility;
  testedVersions: string[];
  minimumSupportedVersion: string;
  notes: string[];
}

export interface VergeLocationResolution {
  ambiguous: boolean;
  configRoot: string | null;
}

/**
 * Resolve a single installation/config root without silently choosing between
 * competing candidates. Exported so ambiguity behavior can be fixture-tested.
 */
export function resolveVergeLocation(
  existingInstallations: string[],
  existingConfigRoots: string[],
  fallbackConfigRoot: string
): VergeLocationResolution {
  const installs = Array.from(new Set(existingInstallations));
  const roots = Array.from(new Set(existingConfigRoots));
  if (installs.length > 1 || roots.length > 1) {
    return { ambiguous: true, configRoot: null };
  }
  return { ambiguous: false, configRoot: roots[0] ?? fallbackConfigRoot };
}

// Tested versions - update when CI covers new versions
const TESTED_VERSIONS = ['2.5.1'];
const MINIMUM_SUPPORTED = '2.0.0';

/**
 * Detect Clash Verge Rev installation on macOS.
 * TODO: add Windows/Linux support in later versions.
 */
export function detectVerge(): VergeDetectionResult {
  const notes: string[] = [];

  // 1. Find executable
  const macAppPath = '/Applications/Clash Verge.app';
  const macExePath = join(macAppPath, 'Contents/MacOS/clash-verge');

  const exeExists = existsSync(macExePath);
  if (!exeExists) {
    // Check common Windows/Linux paths
    // TODO: platform-specific detection
    return {
      detected: false,
      appVersion: null,
      mihomoVersion: null,
      executablePath: null,
      configRoot: null,
      isPortable: false,
      profilesYaml: null,
      activeProfile: null,
      activeProfilePath: null,
      vergeYamlPath: null,
      vergeYaml: null,
      generatedConfigPath: null,
      configYamlPath: null,
      clashCore: null,
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations: false,
      compatibility: 'unsupported',
      testedVersions: TESTED_VERSIONS,
      minimumSupportedVersion: MINIMUM_SUPPORTED,
      notes: ['Clash Verge Rev not found in /Applications. Platform-specific detection may be needed.'],
    };
  }

  // 2. App version from Info.plist
  let appVersion: string | null = null;
  try {
    appVersion = execSync(
      `defaults read "${join(macAppPath, 'Contents/Info.plist')}" CFBundleShortVersionString`,
      { encoding: 'utf-8' }
    ).trim();
  } catch {
    notes.push('Could not read app version from Info.plist');
  }

  // 3. Standard config root candidate (resolved after Portable Mode probing)
  const standardConfigRoot = `${process.env.HOME}/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev`;

  // 4. Portable mode detection (based on executable path, not cwd)
  // Portable mode: if there's a "data" directory next to the executable
  const exeDir = dirname(macExePath);
  const portableDataDir = join(exeDir, '..', 'data');
  const isPortable = existsSync(portableDataDir);
  if (isPortable) {
    notes.push('Portable mode detected: data directory found next to executable');
  }

  // 5. Multiple installations check
  // Enumerate platform-reasonable installation candidates
  const installCandidates: string[] = [
    '/Applications/Clash Verge.app',
    join(process.env.HOME ?? '', 'Applications/Clash Verge.app'),
  ];
  const existingInstalls = installCandidates.filter((p) => existsSync(p));
  const hasMultipleInstallations = existingInstalls.length > 1;

  // Enumerate config root candidates
  const configRootCandidates: string[] = [
    standardConfigRoot,
  ];
  // If portable, add portable data dir as a candidate
  if (isPortable) {
    configRootCandidates.push(portableDataDir);
  }
  const existingConfigRoots = configRootCandidates.filter((p) => existsSync(p));
  const fallbackConfigRoot = isPortable ? portableDataDir : standardConfigRoot;
  const location = resolveVergeLocation(existingInstalls, existingConfigRoots, fallbackConfigRoot);

  // Any installation or config-root ambiguity must stop automatic selection.
  if (location.ambiguous) {
    return {
      detected: false,
      appVersion,
      mihomoVersion: null,
      executablePath: macExePath,
      configRoot: null,
      isPortable,
      profilesYaml: null,
      activeProfile: null,
      activeProfilePath: null,
      vergeYamlPath: null,
      vergeYaml: null,
      generatedConfigPath: null,
      configYamlPath: null,
      clashCore: null,
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations,
      compatibility: 'unsupported' as VergeCompatibility,
      testedVersions: TESTED_VERSIONS,
      minimumSupportedVersion: MINIMUM_SUPPORTED,
      notes: [
        'Multiple Clash Verge installations or configuration roots were detected. Automatic selection is disabled.',
        ...(hasMultipleInstallations ? [`Installation candidates: ${existingInstalls.join(', ')}`] : []),
        ...(existingConfigRoots.length > 1 ? [`Config root candidates: ${existingConfigRoots.join(', ')}`] : []),
      ],
    };
  }

  const configRoot = location.configRoot!;
  const configExists = existsSync(configRoot);
  if (!configExists) {
    notes.push(`Config directory not found at ${configRoot}`);
  }

  // 6. Read verge.yaml (settings)
  const vergeYamlPath = configExists ? join(configRoot, 'verge.yaml') : null;
  let vergeYaml: Record<string, unknown> | null = null;
  let clashCore: string | null = null;
  if (vergeYamlPath && existsSync(vergeYamlPath)) {
    try {
      const content = readFileSync(vergeYamlPath, 'utf-8');
      vergeYaml = parseSimpleYaml(content);
      clashCore = (vergeYaml['clash_core'] as string) ?? null;
    } catch (err) {
      notes.push(`Failed to parse verge.yaml: ${normalizeError(err)}`);
    }
  }

  // 7. Read profiles.yaml
  const profilesYamlPath = configExists ? join(configRoot, 'profiles.yaml') : null;
  let profilesYaml: VergeProfilesYaml | null = null;
  let activeProfile: VergeProfile | null = null;
  let activeProfilePath: string | null = null;
  if (profilesYamlPath && existsSync(profilesYamlPath)) {
    try {
      const content = readFileSync(profilesYamlPath, 'utf-8');
      profilesYaml = parseProfilesYaml(content);
      if (profilesYaml) {
        activeProfile = profilesYaml.items.find((item) => item.uid === profilesYaml!.current) ?? null;
        if (activeProfile) {
          const profilesRoot = resolve(configRoot, 'profiles');
          const candidate = resolve(profilesRoot, activeProfile.file);
          const canonicalRoot = existsSync(profilesRoot) ? realpathSync(profilesRoot) : profilesRoot;
          const canonicalCandidate = existsSync(candidate) ? realpathSync(candidate) : candidate;
          const rel = relative(canonicalRoot, canonicalCandidate);
          if (!rel.startsWith('..') && !isAbsolute(rel)) {
            activeProfilePath = canonicalCandidate;
          } else {
            notes.push('Active profile path escapes the profiles directory and was rejected');
          }
        }
      }
    } catch (err) {
      notes.push(`Failed to parse profiles.yaml: ${normalizeError(err)}`);
    }
  }

  // 8. Generated config paths
  const generatedConfigPath = configExists ? join(configRoot, 'clash-verge.yaml') : null;
  const configYamlPath = configExists ? join(configRoot, 'config.yaml') : null;

  // 9. Unix socket
  let unixSocket: string | null = null;
  if (vergeYaml && typeof vergeYaml['enable_external_controller'] === 'boolean') {
    // Check generated config for socket path
    if (generatedConfigPath && existsSync(generatedConfigPath)) {
      try {
        const content = readFileSync(generatedConfigPath, 'utf-8');
        const parsed = parseSimpleYaml(content);
      if (parsed['external-controller-unix']) {
        unixSocket = parsed['external-controller-unix'] as string;
      }
      } catch {
        // ignore
      }
    }
  }

  // 10. Privileged service check (macOS)
  let privilegedServiceInstalled = false;
  let privilegedServiceName: string | null = null;
  const helperPath = '/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle';
  if (existsSync(helperPath)) {
    privilegedServiceInstalled = true;
    privilegedServiceName = 'io.github.clash-verge-rev.clash-verge-rev.service.bundle';
  }

  // 11. Mihomo version from running process
  let mihomoVersion: string | null = null;
  try {
    const mihomoOutput = execSync('ps aux', { encoding: 'utf-8' });
    const mihomoLine = mihomoOutput.split('\n').find((l) => l.includes('verge-mihomo') && !l.includes('grep'));
    if (mihomoLine) {
      // Extract version from process args or file path
      // The version is in the binary; we'll get it from the API
      notes.push('Mihomo process detected');
    }
  } catch {
    // ignore
  }

  // 12. Compatibility assessment
  let compatibility: VergeCompatibility = 'compatible';
  if (appVersion) {
    if (TESTED_VERSIONS.includes(appVersion)) {
      compatibility = 'tested';
    } else if (compareVersions(appVersion, MINIMUM_SUPPORTED) < 0) {
      compatibility = 'unsupported';
    }
  }

  return {
    detected: true,
    appVersion,
    mihomoVersion,
    executablePath: macExePath,
    configRoot,
    isPortable,
    profilesYaml,
    activeProfile,
    activeProfilePath,
    vergeYamlPath,
    vergeYaml,
    generatedConfigPath,
    configYamlPath,
    clashCore,
    unixSocket,
    privilegedServiceInstalled,
    privilegedServiceName,
    hasMultipleInstallations,
    compatibility,
    testedVersions: TESTED_VERSIONS,
    minimumSupportedVersion: MINIMUM_SUPPORTED,
    notes,
  };
}

/**
 * Simple YAML parser for flat key-value files like verge.yaml.
 * Does NOT handle nested structures - use the `yaml` package for that.
 */
function parseSimpleYaml(content: string): Record<string, unknown> {
  return yaml.parse(content) ?? {};
}

/**
 * Parse profiles.yaml using the yaml package.
 */
export function parseProfilesYaml(content: string): VergeProfilesYaml | null {
  try {
    const data = yaml.parse(content);
    if (!data || !data.items) return null;
    return {
      current: data.current,
      items: data.items.map((item: Record<string, unknown>) => ({
        uid: item.uid as string,
        type: item.type as VergeProfile['type'],
        name: (item.name as string) ?? null,
        file: item.file as string,
        url: item.url as string | undefined,
        updated: item.updated as number | undefined,
        selected: item.selected as VergeProfile['selected'],
        extra: item.extra as Record<string, unknown> | undefined,
        option: item.option as VergeProfile['option'] | undefined,
      })),
    };
  } catch {
    return null;
  }
}

function compareVersions(a: string, b: string): number {
  const partsA = a.split('.').map((n) => parseInt(n, 10));
  const partsB = b.split('.').map((n) => parseInt(n, 10));
  for (let i = 0; i < Math.max(partsA.length, partsB.length); i++) {
    const va = partsA[i] ?? 0;
    const vb = partsB[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}
