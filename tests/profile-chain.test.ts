/**
 * Tests for v0.5-A profile-chain tools: inspect_chain, merge.inspect,
 * override.inspect, rules.inspect.
 *
 * Uses the verge-profile-with-chain fixture (no real Verge, no network).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { resolve } from 'node:path';
import {
  inspectChain,
  inspectMerge,
  inspectOverride,
  inspectRules,
  isValidUid,
  safeResolveProfileFile,
  rawContentFingerprint,
} from '../src/tools/profile-chain.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

const FIXTURE_ROOT = resolve('fixtures/verge-profile-with-chain');
const PROFILES_DIR = resolve(FIXTURE_ROOT, 'profiles');

function buildDetection(overrides: Partial<VergeDetectionResult> = {}): VergeDetectionResult {
  return {
    detected: true,
    appVersion: '2.5.1',
    mihomoVersion: 'v1.19.25',
    executablePath: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
    configRoot: FIXTURE_ROOT,
    isPortable: false,
    profilesYaml: {
      current: 'fixture-chain-active',
      items: [
        {
          uid: 'fixture-chain-active',
          type: 'local',
          name: 'Chain Example Profile',
          file: 'fixture-chain-active.yaml',
          option: {
            merge: 'fixture-chain-merge',
            script: 'fixture-chain-script',
            rules: 'fixture-chain-rules',
          },
        },
        {
          uid: 'fixture-remote-sub',
          type: 'remote',
          name: 'Remote Subscription Example',
          file: 'fixture-remote-sub.yaml',
          url: 'https://example.invalid/sub/abcdef0123456789',
          updated: 1730000000000,
        },
      ],
    },
    activeProfile: {
      uid: 'fixture-chain-active',
      type: 'local',
      name: 'Chain Example Profile',
      file: 'fixture-chain-active.yaml',
      option: {
        merge: 'fixture-chain-merge',
        script: 'fixture-chain-script',
        rules: 'fixture-chain-rules',
      },
    },
    activeProfilePath: resolve(PROFILES_DIR, 'fixture-chain-active.yaml'),
    vergeYamlPath: null,
    vergeYaml: null,
    generatedConfigPath: null,
    configYamlPath: null,
    clashCore: 'verge-mihomo',
    unixSocket: null,
    privilegedServiceInstalled: false,
    privilegedServiceName: null,
    hasMultipleInstallations: false,
    compatibility: 'tested',
    testedVersions: ['2.5.1'],
    minimumSupportedVersion: '2.0.0',
    notes: [],
    ...overrides,
  };
}

describe('isValidUid', () => {
  it('accepts standard UIDs', () => {
    expect(isValidUid('abc123')).toBe(true);
    expect(isValidUid('fixture-chain-active')).toBe(true);
    expect(isValidUid('a_b-c.d')).toBe(false); // dot not allowed
  });

  it('rejects path traversal attempts', () => {
    expect(isValidUid('../etc/passwd')).toBe(false);
    expect(isValidUid('a/b')).toBe(false);
    expect(isValidUid('a\\b')).toBe(false);
    expect(isValidUid('..')).toBe(false);
    expect(isValidUid('')).toBe(false);
    expect(isValidUid('a b')).toBe(false);
  });

  it('rejects non-string or undefined', () => {
    expect(isValidUid(undefined)).toBe(false);
    expect(isValidUid(null)).toBe(false);
    expect(isValidUid(123 as unknown as string)).toBe(false);
  });

  it('rejects overlong UIDs', () => {
    expect(isValidUid('a'.repeat(121))).toBe(false);
    expect(isValidUid('a'.repeat(120))).toBe(true);
  });
});

describe('safeResolveProfileFile', () => {
  it('resolves a valid file inside profiles dir', () => {
    const path = safeResolveProfileFile(FIXTURE_ROOT, 'fixture-chain-merge', 'fixture-chain-merge.yaml');
    expect(path).toBeTruthy();
    expect(path).toContain('fixture-chain-merge.yaml');
  });

  it('returns null for invalid UID', () => {
    expect(safeResolveProfileFile(FIXTURE_ROOT, '../etc/passwd', 'passwd.yaml')).toBeNull();
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'a/b', 'b.yaml')).toBeNull();
  });

  it('returns null for filename with path separators', () => {
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'validuid', '../escape.yaml')).toBeNull();
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'validuid', 'sub/escape.yaml')).toBeNull();
  });

  it('returns null for filename with traversal', () => {
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'validuid', 'validuid../../etc/passwd')).toBeNull();
  });
});

describe('inspectChain', () => {
  const detection = buildDetection();

  it('returns the active profile and all referenced layers', () => {
    const result = inspectChain(detection);
    expect(result.activeProfileUid).toBe('fixture-chain-active');
    expect(result.activeProfileType).toBe('local');
    expect(result.totalLayers).toBe(4); // profile + merge + script + rules
    const types = result.layers.map((l) => l.type);
    expect(types).toEqual(['profile', 'merge', 'script', 'rules']);
  });

  it('all layers exist and have fingerprints', () => {
    const result = inspectChain(detection);
    for (const layer of result.layers) {
      expect(layer.exists).toBe(true);
      expect(layer.fingerprint).toBeTruthy();
      expect(layer.parseStatus).toBe('ok');
    }
  });

  it('fingerprint the profile/merge/rules via yaml-config algorithm', () => {
    const result = inspectChain(detection);
    const profileLayer = result.layers.find((l) => l.type === 'profile');
    const mergeLayer = result.layers.find((l) => l.type === 'merge');
    const rulesLayer = result.layers.find((l) => l.type === 'rules');
    expect(profileLayer?.fingerprintAlgorithm).toBe('yaml-config');
    expect(mergeLayer?.fingerprintAlgorithm).toBe('yaml-config');
    expect(rulesLayer?.fingerprintAlgorithm).toBe('yaml-config');
  });

  it('fingerprint the script via raw-content algorithm (NOT yaml-config)', () => {
    const result = inspectChain(detection);
    const scriptLayer = result.layers.find((l) => l.type === 'script');
    expect(scriptLayer).toBeDefined();
    expect(scriptLayer?.fingerprintAlgorithm).toBe('raw-content');
    // Script fingerprint must equal raw content sha256[:16]
    const expected = rawContentFingerprint(
      '// Verge Profile Script (fixture)\n// This file must be fingerprinted by raw content, NOT parsed as YAML.\nfunction main(config) {\n  if (!config.rules) {\n    config.rules = [];\n  }\n  config.rules.unshift(\'DOMAIN-SUFFIX,script.example.invalid,Proxy\');\n  return config;\n}\n',
    );
    expect(scriptLayer?.fingerprint).toBe(expected);
    // Script must not expose YAML configKeys (it is not a YAML mapping)
    expect(scriptLayer?.configKeys).toEqual([]);
    // Script summary should have lineCount/byteCount, not yaml-derived fields
    expect(scriptLayer?.summary).toHaveProperty('lineCount');
    expect(scriptLayer?.summary).toHaveProperty('byteCount');
  });

  it('profile layer summary includes mode, port, counts', () => {
    const result = inspectChain(detection);
    const profileLayer = result.layers.find((l) => l.type === 'profile');
    expect(profileLayer?.summary).toMatchObject({
      mode: 'rule',
      'mixed-port': 7897,
      proxyCount: 1,
      groupCount: 1,
      ruleCount: 3,
      hasTun: false,
      hasDns: false,
    });
  });

  it('merge layer summary includes dns/tun/rules flags', () => {
    const result = inspectChain(detection);
    const mergeLayer = result.layers.find((l) => l.type === 'merge');
    expect(mergeLayer?.summary).toMatchObject({
      hasDns: true,
      hasTun: true,
      hasRules: true,
      ruleCount: 2,
    });
  });

  it('redacts subscription URL when active profile is remote', () => {
    const remoteDetection = buildDetection({
      activeProfile: {
        uid: 'fixture-remote-sub',
        type: 'remote',
        name: 'Remote Subscription Example',
        file: 'fixture-remote-sub.yaml',
        url: 'https://example.invalid/sub/abcdef0123456789?token=sensitive',
        updated: 1730000000000,
      },
      activeProfilePath: resolve(PROFILES_DIR, 'fixture-remote-sub.yaml'),
    });
    const result = inspectChain(remoteDetection);
    expect(result.hasSubscription).toBe(true);
    const json = JSON.stringify(result);
    // Subscription URLs are private configuration and must be hidden in full.
    expect(json).not.toContain('sensitive');
    expect(json).not.toContain('abcdef0123456789');
    expect(json).not.toContain('token=');
    expect(json).not.toContain('example.invalid');
    expect(result.subscriptionUrl).toBe('***');
  });

  it('returns empty result when Verge not detected', () => {
    const result = inspectChain(buildDetection({ detected: false, profilesYaml: null, activeProfile: null, activeProfilePath: null, configRoot: null }));
    expect(result.totalLayers).toBe(0);
    expect(result.notes.length).toBeGreaterThan(0);
  });

  it('returns empty result when no active profile', () => {
    const result = inspectChain(buildDetection({
      profilesYaml: { current: 'missing', items: [] },
      activeProfile: null,
      activeProfilePath: null,
    }));
    expect(result.totalLayers).toBe(0);
  });

  it('reports a missing referenced layer with structured parseError', () => {
    const detection = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
        option: {
          merge: 'nonexistent-merge',
          script: 'fixture-chain-script',
        },
      },
    });
    const result = inspectChain(detection);
    const missingLayer = result.layers.find((l) => l.type === 'merge');
    expect(missingLayer?.exists).toBe(false);
    expect(missingLayer?.parseStatus).toBe('missing');
  });
});

describe('inspectMerge', () => {
  const detection = buildDetection();

  it('inspects the active profile merge by default', () => {
    const result = inspectMerge(detection);
    expect(result.uid).toBe('fixture-chain-merge');
    expect(result.exists).toBe(true);
    expect(result.parseStatus).toBe('ok');
    expect(result.fingerprint).toBeTruthy();
    expect(result.summary.hasDns).toBe(true);
    expect(result.summary.hasTun).toBe(true);
    expect(result.summary.ruleCount).toBe(2);
  });

  it('inspects an explicit uid', () => {
    const result = inspectMerge(detection, { uid: 'fixture-chain-merge' });
    expect(result.uid).toBe('fixture-chain-merge');
    expect(result.exists).toBe(true);
  });

  it('paginates rules with limit and cursor', () => {
    const result = inspectMerge(detection, { limit: 1 });
    expect(result.rules.total).toBe(2);
    expect(result.rules.returned).toBe(1);
    expect(result.rules.items).toHaveLength(1);
    expect(result.rules.nextCursor).toBe('1');
    expect(result.rules.items[0].rule).toContain('merge.example.invalid');

    const page2 = inspectMerge(detection, { limit: 1, cursor: '1' });
    expect(page2.rules.returned).toBe(1);
    expect(page2.rules.items[0].rule).toContain('key.example.invalid');
    expect(page2.rules.nextCursor).toBeUndefined();
  });

  it('caps limit at 200', () => {
    const result = inspectMerge(detection, { limit: 9999 });
    expect(result.rules.limit).toBe(200);
  });

  it('returns structured error for invalid uid', () => {
    const result = inspectMerge(detection, { uid: '../etc/passwd' });
    expect(result.exists).toBe(false);
    expect(result.parseStatus).toBe('parse_error');
    expect(result.parseError?.message).toContain('Invalid UID');
  });

  it('returns structured error for path escape uid', () => {
    const result = inspectMerge(detection, { uid: 'a..b' });
    // 'a..b' contains dots which are not in [A-Za-z0-9_-], so invalid UID
    expect(result.parseStatus).toBe('parse_error');
  });

  it('returns missing when no merge reference and no uid', () => {
    const noMerge = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = inspectMerge(noMerge);
    expect(result.exists).toBe(false);
    expect(result.uid).toBeNull();
  });
});

describe('inspectOverride', () => {
  it('returns missing when no override file exists', () => {
    const detection = buildDetection();
    const result = inspectOverride(detection, { uid: 'fixture-chain-active' });
    expect(result.exists).toBe(false);
    expect(result.parseStatus).toBe('missing');
  });

  it('finds script file by uid (.js, raw-content fingerprint)', () => {
    const result = inspectOverride(buildDetection(), { uid: 'fixture-chain-script' });
    expect(result.exists).toBe(true);
    expect(result.parseStatus).toBe('ok');
    expect(result.fileType).toBe('script');
    expect(result.fingerprint).toBeTruthy();
    expect(result.path).toContain('fixture-chain-script.js');
  });

  it('returns structured error for invalid uid', () => {
    const result = inspectOverride(buildDetection(), { uid: '../etc/passwd' });
    expect(result.parseStatus).toBe('parse_error');
    expect(result.parseError?.message).toContain('Invalid UID');
  });

  it('defaults uid to the active profile script reference', () => {
    const result = inspectOverride(buildDetection());
    expect(result.uid).toBe('fixture-chain-script');
    expect(result.exists).toBe(true);
    expect(result.fileType).toBe('script');
  });

  it('returns missing when Verge not detected', () => {
    const result = inspectOverride(buildDetection({ detected: false, configRoot: null }));
    expect(result.exists).toBe(false);
    expect(result.uid).toBeNull();
  });
});

describe('inspectRules', () => {
  const detection = buildDetection();

  it('inspects profile rules by default', () => {
    const result = inspectRules(detection);
    expect(result.source).toBe('profile');
    expect(result.parseStatus).toBe('ok');
    expect(result.ruleCount).toBe(3);
    expect(result.rules.total).toBe(3);
    expect(result.rulesetFingerprint).toBeTruthy();
    expect(result.hasMatch).toBe(true);
    expect(result.matchIndex).toBe(2);
  });

  it('inspects merge rules when source=merge', () => {
    const result = inspectRules(detection, { source: 'merge' });
    expect(result.source).toBe('merge');
    expect(result.ruleCount).toBe(2);
    expect(result.hasMatch).toBe(false);
  });

  it('inspects rules layer with prepend/append/delete structure when source=rules', () => {
    const result = inspectRules(detection, { source: 'rules' });
    expect(result.source).toBe('rules');
    expect(result.parseStatus).toBe('ok');
    expect(result.rulesEnhancement).toBeDefined();
    expect(result.rulesEnhancement?.prependCount).toBe(3);
    expect(result.rulesEnhancement?.appendCount).toBe(1);
    expect(result.rulesEnhancement?.deleteCount).toBe(1);
    expect(result.rulesEnhancement?.section).toBe('prepend');
    // 默认展示 prepend 分区
    expect(result.ruleCount).toBe(3);
    expect(result.hasMatch).toBe(true);
    expect(result.matchIndex).toBe(2);
    expect(result.rulesetFingerprint).toBeTruthy();
  });

  it('inspects rules layer append section when source=rules&section=append', () => {
    const result = inspectRules(detection, { source: 'rules', section: 'append' });
    expect(result.rulesEnhancement?.section).toBe('append');
    expect(result.ruleCount).toBe(1);
    expect(result.hasMatch).toBe(false);
  });

  it('inspects rules layer delete section when source=rules&section=delete', () => {
    const result = inspectRules(detection, { source: 'rules', section: 'delete' });
    expect(result.rulesEnhancement?.section).toBe('delete');
    expect(result.ruleCount).toBe(1);
  });

  it('paginates rules', () => {
    const result = inspectRules(detection, { limit: 2 });
    expect(result.rules.total).toBe(3);
    expect(result.rules.returned).toBe(2);
    expect(result.rules.nextCursor).toBe('2');
    expect(result.rules.items[0].fingerprint).toBeTruthy();
    expect(result.rules.items[0].type).toBe('DOMAIN-SUFFIX');
  });

  it('caps limit at 200', () => {
    const result = inspectRules(detection, { limit: 99999 });
    expect(result.rules.limit).toBe(200);
  });

  it('runtime source redirects to clash.config.get_effective', () => {
    const result = inspectRules(detection, { source: 'runtime' });
    expect(result.source).toBe('runtime');
    expect(result.ruleCount).toBe(0);
    expect(result.summary).toContain('clash.config.get_effective');
  });

  it('returns structured error when merge source has no merge reference', () => {
    const noMerge = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = inspectRules(noMerge, { source: 'merge' });
    expect(result.ruleCount).toBe(0);
    expect(result.summary).toContain('no valid merge');
  });

  it('returns each rule with stable fingerprint and type', () => {
    const result = inspectRules(detection);
    for (const item of result.rules.items) {
      expect(item.fingerprint).toMatch(/^[a-f0-9]{16}$/);
      expect(typeof item.type).toBe('string');
      expect(item.index).toBeGreaterThanOrEqual(0);
    }
  });

  it('returns missing when source file does not exist', () => {
    const missingPath = buildDetection({ activeProfilePath: resolve(PROFILES_DIR, 'nonexistent.yaml') });
    const result = inspectRules(missingPath);
    expect(result.parseStatus).toBe('missing');
  });
});
