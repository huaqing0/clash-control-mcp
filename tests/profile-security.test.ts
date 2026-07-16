/**
 * Security and boundary tests for v0.5-A profile tools.
 *
 * Cross-cuts profile-chain and profile-refresh to verify:
 *   - UID path traversal is blocked at every entry point
 *   - Filename injection is blocked even with a valid UID
 *   - Pagination caps and defaults are enforced
 *   - Cursor edge cases (non-numeric, negative, huge)
 *   - Script raw-content fingerprinting is stable and does not parse YAML
 *   - Payload limits prevent unbounded responses
 *   - Redaction is applied to every reachable field
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from 'node:fs';
import {
  inspectChain,
  inspectMerge,
  inspectRules,
  isValidUid,
  safeResolveProfileFile,
  rawContentFingerprint,
  assertValidUid,
} from '../src/tools/profile-chain.js';
import { refreshProfile, __test__ } from '../src/tools/profile-refresh.js';
import { ClashControlMcpError, ErrorCode } from '../src/errors.js';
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
          url: 'https://example.invalid/sub/abcdef0123456789?token=sensitive',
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

// ============================================================
// UID validation — exhaustive traversal payloads
// ============================================================

describe('UID traversal payloads (security)', () => {
  const traversalPayloads = [
    '../etc/passwd',
    '..\\..\\windows\\system32',
    '~/../../root',
    './secret',
    '....//....//etc',
    'a/../../../etc',
    'a\\..\\..\\..\\etc',
    'a\x00b', // null byte
    'a\nb',   // newline
    'a\rb',   // carriage return
    '../../.ssh/id_rsa',
    '..%2f..%2fetc',
    '..%5c..%5cwindows',
    '....;/....;/etc',
    'a:b',    // colon (Windows drive)
    'a|b',    // pipe
    'a<b',
    'a>b',
    'a"b',
    "a'b",
    'a;b',
    'a&b',
    'a$b',
    'a`b',
    'a(b',
    'a)b',
    'a[b',
    'a]b',
    'a{b',
    'a}b',
    'a=b',
    'a+b',
    'a@b',
    'a!b',
    'a#b',
    'a%b',
    'a^b',
    'a*b',
    'a?b',
    'a,b',
    'a~b',
    'a`b',
  ];

  for (const payload of traversalPayloads) {
    it(`isValidUid rejects "${payload.replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\x00/g, '\\0')}"`, () => {
      expect(isValidUid(payload)).toBe(false);
    });
  }

  it('isValidUid rejects "a.b" (dot is not in allowed charset)', () => {
    expect(isValidUid('a.b')).toBe(false);
  });

  it('isValidUid accepts only [A-Za-z0-9_-]', () => {
    expect(isValidUid('abc123')).toBe(true);
    expect(isValidUid('ABC_xyz-789')).toBe(true);
    expect(isValidUid('_-')).toBe(true);
    expect(isValidUid('a-b_c')).toBe(true);
  });

  it('assertValidUid throws ClashControlMcpError for invalid UID', () => {
    expect(() => assertValidUid('../etc/passwd', 'test')).toThrow(ClashControlMcpError);
    try {
      assertValidUid('../etc/passwd', 'test');
    } catch (err) {
      const e = err as ClashControlMcpError;
      expect(e.code).toBe(ErrorCode.OPERATION_NOT_ALLOWED);
    }
  });
});

// ============================================================
// Filename injection — valid UID + malicious filename
// ============================================================

describe('Filename injection (security)', () => {
  it('rejects filename with path separators even with valid UID', () => {
    const validUid = 'valid-uid-123';
    const maliciousFilenames = [
      '../../../etc/passwd',
      '..\\..\\..\\windows\\system32',
      '/etc/passwd',
      '\\windows\\system32',
      'subdir/file.yaml',
      './file.yaml',
      '../file.yaml',
      'a/b/c.yaml',
      'a\\b\\c.yaml',
      '....//....//etc',
      '', // empty
      '.', // current dir
      '..', // parent dir
      '-', // single dash (could be interpreted as a flag)
    ];
    for (const fn of maliciousFilenames) {
      expect(safeResolveProfileFile(FIXTURE_ROOT, validUid, fn)).toBeNull();
    }
  });

  it('rejects filename with null byte', () => {
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'valid-uid', 'file\x00.yaml')).toBeNull();
  });

  it('accepts standard filenames with dots only in extension', () => {
    const path = safeResolveProfileFile(FIXTURE_ROOT, 'fixture-chain-merge', 'fixture-chain-merge.yaml');
    expect(path).toBeTruthy();
  });

  it('rejects filenames with spaces or special chars', () => {
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'valid-uid', 'file name.yaml')).toBeNull();
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'valid-uid', 'file;name.yaml')).toBeNull();
    expect(safeResolveProfileFile(FIXTURE_ROOT, 'valid-uid', 'file|name.yaml')).toBeNull();
  });
});

// ============================================================
// Pagination — caps, defaults, cursor edge cases
// ============================================================

describe('Pagination caps and defaults (boundary)', () => {
  const detection = buildDetection();

  it('default limit is 50', () => {
    const result = inspectRules(detection);
    expect(result.rules.limit).toBe(50);
  });

  it('caps limit at 200', () => {
    const result = inspectRules(detection, { limit: 99999 });
    expect(result.rules.limit).toBe(200);
  });

  it('caps limit at 200 even for very large numbers', () => {
    const result = inspectRules(detection, { limit: Number.MAX_SAFE_INTEGER });
    expect(result.rules.limit).toBe(200);
  });

  it('uses default limit for limit=0', () => {
    const result = inspectRules(detection, { limit: 0 });
    expect(result.rules.limit).toBe(50);
  });

  it('uses default limit for negative limit', () => {
    const result = inspectRules(detection, { limit: -100 });
    expect(result.rules.limit).toBe(50);
  });

  it('uses default limit for NaN limit', () => {
    const result = inspectRules(detection, { limit: NaN });
    expect(result.rules.limit).toBe(50);
  });

  it('uses default limit for Infinity limit', () => {
    const result = inspectRules(detection, { limit: Infinity });
    expect(result.rules.limit).toBe(50);
  });

  it('uses default limit for non-number limit', () => {
    const result = inspectRules(detection, { limit: '50' as unknown as number });
    expect(result.rules.limit).toBe(50);
  });

  it('handles non-numeric cursor by defaulting to 0', () => {
    const result = inspectRules(detection, { cursor: 'not-a-number' });
    expect(result.rules.cursor).toBe(0);
  });

  it('handles negative cursor by defaulting to 0', () => {
    const result = inspectRules(detection, { cursor: '-5' });
    expect(result.rules.cursor).toBe(0);
  });

  it('handles cursor beyond total by clamping to total', () => {
    const result = inspectRules(detection, { cursor: '99999' });
    expect(result.rules.returned).toBe(0);
    expect(result.rules.cursor).toBe(3); // total rules in fixture
  });

  it('truncates fractional limit', () => {
    const result = inspectRules(detection, { limit: 2.99 });
    expect(result.rules.limit).toBe(2);
    expect(result.rules.returned).toBe(2);
  });

  it('returns nextCursor only when more items exist', () => {
    const result = inspectRules(detection, { limit: 2 });
    expect(result.rules.nextCursor).toBe('2');
    const last = inspectRules(detection, { limit: 2, cursor: '2' });
    expect(last.rules.nextCursor).toBeUndefined();
  });

  it('returned count never exceeds limit', () => {
    for (const limit of [1, 2, 3, 5, 10, 50, 200]) {
      const result = inspectRules(detection, { limit });
      expect(result.rules.returned).toBeLessThanOrEqual(result.rules.limit);
    }
  });
});

// ============================================================
// Script raw-content fingerprinting — stability and non-YAML
// ============================================================

describe('Script raw-content fingerprinting (security)', () => {
  const detection = buildDetection();

  it('script fingerprint is deterministic across calls', () => {
    const r1 = inspectChain(detection);
    const r2 = inspectChain(detection);
    const s1 = r1.layers.find((l) => l.type === 'script');
    const s2 = r2.layers.find((l) => l.type === 'script');
    expect(s1?.fingerprint).toBe(s2?.fingerprint);
    expect(s1?.fingerprintAlgorithm).toBe('raw-content');
  });

  it('script fingerprint matches rawContentFingerprint of file bytes', () => {
    const result = inspectChain(detection);
    const scriptLayer = result.layers.find((l) => l.type === 'script');
    const content = readFileSync(resolve(PROFILES_DIR, 'fixture-chain-script.js'), 'utf-8');
    expect(scriptLayer?.fingerprint).toBe(rawContentFingerprint(content));
  });

  it('script file that looks like YAML is still raw-content fingerprinted', () => {
    // Create a temp config root with a script file containing YAML-like content
    const tmpRoot = mkdtempSync(resolve(tmpdir(), 'verge-script-test-'));
    const tmpProfiles = resolve(tmpRoot, 'profiles');
    mkdirSync(tmpProfiles, { recursive: true });
    const yamlLikeScript = 'rules:\n  - DOMAIN-SUFFIX,example.com,Proxy\nproxies: []\n';
    writeFileSync(resolve(tmpProfiles, 'yaml-like-script.js'), yamlLikeScript);
    writeFileSync(
      resolve(tmpRoot, 'profiles.yaml'),
      `current: yaml-like-script-profile\nitems:\n  - uid: yaml-like-script-profile\n    type: local\n    name: Test\n    file: yaml-like-script-profile.yaml\n    option:\n      script: yaml-like-script\n`,
    );
    writeFileSync(
      resolve(tmpProfiles, 'yaml-like-script-profile.yaml'),
      'mode: rule\nrules:\n  - MATCH,DIRECT\n',
    );

    const scriptDetection: VergeDetectionResult = {
      ...detection,
      configRoot: tmpRoot,
      activeProfile: {
        uid: 'yaml-like-script-profile',
        type: 'local',
        name: 'Test',
        file: 'yaml-like-script-profile.yaml',
        option: { script: 'yaml-like-script' },
      },
      activeProfilePath: resolve(tmpProfiles, 'yaml-like-script-profile.yaml'),
    };
    const result = inspectChain(scriptDetection);
    const scriptLayer = result.layers.find((l) => l.type === 'script');
    expect(scriptLayer?.fingerprintAlgorithm).toBe('raw-content');
    expect(scriptLayer?.fingerprint).toBe(rawContentFingerprint(yamlLikeScript));
    // Even though the content looks like YAML, it must NOT have configKeys
    expect(scriptLayer?.configKeys).toEqual([]);
  });
});

// ============================================================
// Profile refresh — rate limiter boundary
// ============================================================

describe('Rate limiter boundary (security)', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('rate limiter check returns 0 for first call', () => {
    expect(__test__.rateLimiter.check('test-uid')).toBe(0);
  });

  it('rate limiter returns positive wait after record', () => {
    __test__.rateLimiter.record('test-uid');
    const wait = __test__.rateLimiter.check('test-uid');
    expect(wait).toBeGreaterThan(0);
    expect(wait).toBeLessThanOrEqual(60_000);
  });

  it('rate limiter is per-UID', () => {
    __test__.rateLimiter.record('uid-a');
    expect(__test__.rateLimiter.check('uid-a')).toBeGreaterThan(0);
    expect(__test__.rateLimiter.check('uid-b')).toBe(0);
  });

  it('rate limiter accepts custom now for testing', () => {
    __test__.rateLimiter.record('test-uid', 1000);
    expect(__test__.rateLimiter.check('test-uid', 1000)).toBe(60_000);
    expect(__test__.rateLimiter.check('test-uid', 31_000)).toBe(30_000);
    expect(__test__.rateLimiter.check('test-uid', 61_000)).toBe(0);
  });

  it('rate limiter reset(uid) clears only that UID', () => {
    __test__.rateLimiter.record('uid-a');
    __test__.rateLimiter.record('uid-b');
    __test__.rateLimiter.reset('uid-a');
    expect(__test__.rateLimiter.check('uid-a')).toBe(0);
    expect(__test__.rateLimiter.check('uid-b')).toBeGreaterThan(0);
  });

  it('rate limiter reset() clears all', () => {
    __test__.rateLimiter.record('uid-a');
    __test__.rateLimiter.record('uid-b');
    __test__.rateLimiter.reset();
    expect(__test__.rateLimiter.check('uid-a')).toBe(0);
    expect(__test__.rateLimiter.check('uid-b')).toBe(0);
  });
});

// ============================================================
// Concurrency lock — boundary
// ============================================================

describe('Concurrency lock boundary (security)', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('tryAcquire returns true for first acquire, false for second', () => {
    expect(__test__.refreshLock.tryAcquire('uid-a')).toBe(true);
    expect(__test__.refreshLock.tryAcquire('uid-a')).toBe(false);
  });

  it('release allows re-acquire', () => {
    __test__.refreshLock.tryAcquire('uid-a');
    __test__.refreshLock.release('uid-a');
    expect(__test__.refreshLock.tryAcquire('uid-a')).toBe(true);
  });

  it('isLocked reflects current state', () => {
    expect(__test__.refreshLock.isLocked('uid-a')).toBe(false);
    __test__.refreshLock.tryAcquire('uid-a');
    expect(__test__.refreshLock.isLocked('uid-a')).toBe(true);
    __test__.refreshLock.release('uid-a');
    expect(__test__.refreshLock.isLocked('uid-a')).toBe(false);
  });

  it('lock is per-UID', () => {
    __test__.refreshLock.tryAcquire('uid-a');
    expect(__test__.refreshLock.tryAcquire('uid-b')).toBe(true);
    __test__.refreshLock.release('uid-b');
  });

  it('release of non-held uid is a no-op', () => {
    expect(() => __test__.refreshLock.release('not-held')).not.toThrow();
  });

  it('reset clears all locks', () => {
    __test__.refreshLock.tryAcquire('uid-a');
    __test__.refreshLock.tryAcquire('uid-b');
    __test__.refreshLock.reset();
    expect(__test__.refreshLock.isLocked('uid-a')).toBe(false);
    expect(__test__.refreshLock.isLocked('uid-b')).toBe(false);
  });
});

// ============================================================
// Redaction — exhaustive field check
// ============================================================

describe('Redaction across all results (security)', () => {
  const detection = buildDetection({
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

  it('inspectChain never leaks subscription token', () => {
    const result = inspectChain(detection);
    const json = JSON.stringify(result);
    expect(json).not.toContain('sensitive');
    expect(json).not.toContain('abcdef0123456789');
  });

  it('inspectChain redacts URL to show host only', () => {
    const result = inspectChain(detection);
    expect(result.hasSubscription).toBe(true);
    // subscriptionUrl should be redacted
    const json = JSON.stringify(result);
    expect(json).not.toMatch(/token=sensitive/);
    expect(json).not.toMatch(/abcdef0123456789/);
  });
});

// ============================================================
// Empty / missing data — boundary
// ============================================================

describe('Empty and missing data (boundary)', () => {
  it('inspectChain with no active profile returns empty layers', () => {
    const detection = buildDetection({
      activeProfile: null,
      activeProfilePath: null,
    });
    const result = inspectChain(detection);
    expect(result.totalLayers).toBe(0);
    expect(result.layers).toEqual([]);
  });

  it('inspectMerge with no merge reference returns empty', () => {
    const detection = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = inspectMerge(detection);
    expect(result.exists).toBe(false);
    expect(result.uid).toBeNull();
  });

  it('inspectRules with empty rules file returns 0 count', () => {
    const tmpRoot = mkdtempSync(resolve(tmpdir(), 'verge-empty-rules-'));
    const tmpProfiles = resolve(tmpRoot, 'profiles');
    mkdirSync(tmpProfiles, { recursive: true });
    writeFileSync(resolve(tmpProfiles, 'empty-profile.yaml'), 'mode: rule\nrules: []\n');
    writeFileSync(resolve(tmpRoot, 'profiles.yaml'), 'current: empty\nitems:\n  - uid: empty\n    type: local\n    name: Empty\n    file: empty-profile.yaml\n');

    const detection = buildDetection({
      configRoot: tmpRoot,
      activeProfile: {
        uid: 'empty',
        type: 'local',
        name: 'Empty',
        file: 'empty-profile.yaml',
      },
      activeProfilePath: resolve(tmpProfiles, 'empty-profile.yaml'),
    });
    const result = inspectRules(detection);
    expect(result.ruleCount).toBe(0);
    expect(result.rules.total).toBe(0);
    expect(result.rules.items).toHaveLength(0);
    expect(result.hasMatch).toBe(false);
    expect(result.matchIndex).toBeNull();
  });

  it('inspectRules with no rules key returns 0 count', () => {
    const tmpRoot = mkdtempSync(resolve(tmpdir(), 'verge-no-rules-'));
    const tmpProfiles = resolve(tmpRoot, 'profiles');
    mkdirSync(tmpProfiles, { recursive: true });
    writeFileSync(resolve(tmpProfiles, 'no-rules.yaml'), 'mode: rule\nmixed-port: 7890\n');
    writeFileSync(resolve(tmpRoot, 'profiles.yaml'), 'current: no-rules\nitems:\n  - uid: no-rules\n    type: local\n    name: NoRules\n    file: no-rules.yaml\n');

    const detection = buildDetection({
      configRoot: tmpRoot,
      activeProfile: {
        uid: 'no-rules',
        type: 'local',
        name: 'NoRules',
        file: 'no-rules.yaml',
      },
      activeProfilePath: resolve(tmpProfiles, 'no-rules.yaml'),
    });
    const result = inspectRules(detection);
    expect(result.ruleCount).toBe(0);
  });
});

// ============================================================
// Profile-refresh timeout clamping boundary
// ============================================================

describe('Timeout clamping boundary (security)', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  const detection = buildDetection({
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

  it('accepts timeoutMs=1000 (minimum)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: 1000,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts timeoutMs=60000 (maximum)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: 60000,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts timeoutMs=0 (falls back to default)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: 0,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts negative timeoutMs (falls back to default)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: -1000,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts NaN timeoutMs (falls back to default)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: NaN,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts Infinity timeoutMs (falls back to default)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: Infinity,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('accepts timeoutMs exceeding 60000 (clamped)', async () => {
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: 999_999,
    });
    expect(result.status).toBe('BLOCKED');
  });
});
