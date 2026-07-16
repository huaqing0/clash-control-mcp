/**
 * Tests for v0.5-A clash.profiles.refresh tool.
 *
 * Per v2.3.1 §6 v0.5-A:
 *   - Local Profile → NOT_APPLICABLE without confirmed
 *   - Remote Profile → APPROVAL_REQUIRED without confirmed
 *   - Remote + confirmed → BLOCKED (capability fail-closed) with manualSteps
 *   - Never returns REFRESHED in v0.5-A
 *   - Per-UID rate limiter (60s) + per-UID concurrency lock
 *   - Subscription URL/token must be redacted
 *   - refreshKind: 'subscription' (not mihomo provider)
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { resolve } from 'node:path';
import { refreshProfile, __test__, type ProfileRefreshResult } from '../src/tools/profile-refresh.js';
import { ClashControlMcpError, ErrorCode } from '../src/errors.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import type { VergeAdapterClient } from '../src/verge-adapter-client.js';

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
      current: 'fixture-remote-sub',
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
      uid: 'fixture-remote-sub',
      type: 'remote',
      name: 'Remote Subscription Example',
      file: 'fixture-remote-sub.yaml',
      url: 'https://example.invalid/sub/abcdef0123456789?token=sensitive',
      updated: 1730000000000,
    },
    activeProfilePath: resolve(PROFILES_DIR, 'fixture-remote-sub.yaml'),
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

describe('profiles.refresh — local profile', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns NOT_APPLICABLE without confirmed for local profile', async () => {
    const detection = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = await refreshProfile(detection, {
      uid: 'fixture-chain-active',
      confirmed: false,
    });
    expect(result.status).toBe('NOT_APPLICABLE');
    expect(result.refreshable).toBe(false);
    expect(result.changed).toBe(false);
    expect(result.refreshKind).toBe('subscription');
    // error.code uses ErrorCode.OPERATION_NOT_ALLOWED
    expect(result.error?.code).toBe(ErrorCode.OPERATION_NOT_ALLOWED);
  });

  it('returns NOT_APPLICABLE even when confirmed=true for local profile', async () => {
    const detection = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = await refreshProfile(detection, {
      uid: 'fixture-chain-active',
      confirmed: true,
    });
    expect(result.status).toBe('NOT_APPLICABLE');
  });

  it('returns NOT_APPLICABLE for profile with type=local but missing option.url', async () => {
    const detection = buildDetection({
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    });
    const result = await refreshProfile(detection, {
      uid: 'fixture-chain-active',
      confirmed: false,
    });
    expect(result.status).toBe('NOT_APPLICABLE');
    expect(result.refreshable).toBe(false);
  });
});

describe('profiles.refresh — remote profile, no confirmation', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('throws APPROVAL_REQUIRED when confirmed is not true', async () => {
    const detection = buildDetection();
    await expect(
      refreshProfile(detection, { uid: 'fixture-remote-sub', confirmed: false })
    ).rejects.toThrowError(/confirmation/);
    try {
      await refreshProfile(detection, { uid: 'fixture-remote-sub', confirmed: false });
    } catch (err) {
      expect(err).toBeInstanceOf(ClashControlMcpError);
      const e = err as ClashControlMcpError;
      expect(e.code).toBe(ErrorCode.APPROVAL_REQUIRED);
      expect(e.recoverable).toBe(true);
    }
  });

  it('throws APPROVAL_REQUIRED when confirmed is undefined', async () => {
    const detection = buildDetection();
    await expect(
      refreshProfile(detection, { uid: 'fixture-remote-sub', confirmed: undefined as unknown as boolean })
    ).rejects.toThrowError(/confirmation/);
  });
});

describe('profiles.refresh — remote profile, capability fail-closed', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns BLOCKED with manualSteps when confirmed=true', async () => {
    const detection = buildDetection();
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.refreshable).toBe(true);
    expect(result.refreshKind).toBe('subscription');
    expect(result.manualSteps).toBeInstanceOf(Array);
    expect(result.manualSteps?.length).toBeGreaterThan(0);
    // manualSteps should mention GUI
    const steps = result.manualSteps?.join('\n') ?? '';
    expect(steps.toLowerCase()).toContain('gui');
    expect(result.changed).toBe(false);
    expect(result.beforeFingerprint).toEqual(result.afterFingerprint);
  });

  it('never returns REFRESHED in v0.5-A (capability fail-closed)', async () => {
    const detection = buildDetection();
    for (let i = 0; i < 3; i++) {
      __test__.resetAll();
      const result = await refreshProfile(detection, {
        uid: 'fixture-remote-sub',
        confirmed: true,
      });
      expect(result.status).not.toBe('REFRESHED');
    }
  });

  it('records fingerprint before and after BLOCKED (unchanged)', async () => {
    const detection = buildDetection();
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(result.beforeFingerprint).toBeTruthy();
    expect(result.afterFingerprint).toEqual(result.beforeFingerprint);
    expect(result.changed).toBe(false);
  });
});

describe('profiles.refresh — authenticated Adapter', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns REFRESHED only after the Adapter reports real success', async () => {
    const adapter = {
      refreshProfile: async (uid: string) => ({ ok: true, profileUid: uid }),
    } as unknown as VergeAdapterClient;
    const result = await refreshProfile(
      buildDetection(),
      { uid: 'fixture-remote-sub', confirmed: true },
      adapter,
    );
    expect(result).toMatchObject({
      status: 'REFRESHED',
      refreshable: true,
      changed: false,
      refreshKind: 'subscription',
    });
  });
});

describe('profiles.refresh — deterministic fail-closed behavior', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns BLOCKED repeatedly without recording a fake refresh attempt', async () => {
    const detection = buildDetection();
    const first = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(first.status).toBe('BLOCKED');

    const second = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(second.status).toBe('BLOCKED');
    expect(second.refreshable).toBe(true);
    expect(second.retryAfterMs).toBeUndefined();
    expect(second.error?.code).toBe(ErrorCode.OPERATION_NOT_ALLOWED);
    expect(__test__.rateLimiter.check('fixture-remote-sub')).toBe(0);
  });

  it('does NOT rate-limit a different UID', async () => {
    const detection = buildDetection({
      profilesYaml: {
        current: 'fixture-remote-sub',
        items: [
          {
            uid: 'fixture-remote-sub',
            type: 'remote',
            name: 'Remote Subscription Example',
            file: 'fixture-remote-sub.yaml',
            url: 'https://example.invalid/sub/abcdef0123456789?token=sensitive',
            updated: 1730000000000,
          },
          {
            uid: 'fixture-other-remote',
            type: 'remote',
            name: 'Other Remote',
            file: 'fixture-remote-sub.yaml',
            url: 'https://example.invalid/other?token=other',
            updated: 1730000000001,
          },
        ],
      },
    });
    const first = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(first.status).toBe('BLOCKED');

    const other = await refreshProfile(detection, {
      uid: 'fixture-other-remote',
      confirmed: true,
    });
    expect(other.status).toBe('BLOCKED');
  });

  it('rate limiter can be reset (test helper)', async () => {
    const detection = buildDetection();
    const first = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(first.status).toBe('BLOCKED');

    __test__.rateLimiter.reset('fixture-remote-sub');

    const second = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(second.status).toBe('BLOCKED');
  });
});

describe('profiles.refresh — disabled capability bypasses concurrency machinery', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns deterministic BLOCKED even when a stale in-process lock is held', async () => {
    const detection = buildDetection();
    // Manually acquire the lock to simulate an in-flight refresh
    expect(__test__.refreshLock.tryAcquire('fixture-remote-sub')).toBe(true);

    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.refreshable).toBe(true);
    expect(result.error?.code).toBe(ErrorCode.OPERATION_NOT_ALLOWED);
    expect(result.changed).toBe(false);

    __test__.refreshLock.release('fixture-remote-sub');
  });

  it('does NOT return BUSY for a different UID when another lock is held', async () => {
    const detection = buildDetection({
      profilesYaml: {
        current: 'fixture-remote-sub',
        items: [
          {
            uid: 'fixture-remote-sub',
            type: 'remote',
            name: 'Remote Subscription Example',
            file: 'fixture-remote-sub.yaml',
            url: 'https://example.invalid/sub/abcdef0123456789?token=sensitive',
            updated: 1730000000000,
          },
          {
            uid: 'fixture-other-remote',
            type: 'remote',
            name: 'Other Remote',
            file: 'fixture-remote-sub.yaml',
            url: 'https://example.invalid/other?token=other',
            updated: 1730000000001,
          },
        ],
      },
    });
    expect(__test__.refreshLock.tryAcquire('fixture-remote-sub')).toBe(true);
    try {
      const other = await refreshProfile(detection, {
        uid: 'fixture-other-remote',
        confirmed: true,
      });
      expect(other.status).not.toBe('BUSY');
    } finally {
      __test__.refreshLock.release('fixture-remote-sub');
    }
  });
});

describe('profiles.refresh — UID validation (security)', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('rejects missing uid with OPERATION_NOT_ALLOWED', async () => {
    const detection = buildDetection();
    await expect(
      refreshProfile(detection, { uid: '', confirmed: true })
    ).rejects.toThrowError(/uid/);
  });

  it('rejects path traversal in uid', async () => {
    const detection = buildDetection();
    for (const bad of ['../etc/passwd', 'a/b', 'a\\b', '..', 'a b']) {
      await expect(
        refreshProfile(detection, { uid: bad, confirmed: true })
      ).rejects.toThrowError(/uid/i);
    }
  });

  it('rejects overlong uid (>120 chars)', async () => {
    const detection = buildDetection();
    await expect(
      refreshProfile(detection, { uid: 'a'.repeat(121), confirmed: true })
    ).rejects.toThrowError(/uid/i);
  });

  it('accepts a 120-char uid', async () => {
    const detection = buildDetection();
    const longUid = 'a'.repeat(120);
    // The uid doesn't exist, so we expect PROFILE_NOT_FOUND
    try {
      await refreshProfile(detection, { uid: longUid, confirmed: true });
      throw new Error('expected throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ClashControlMcpError);
      const e = err as ClashControlMcpError;
      expect(e.code).toBe(ErrorCode.PROFILE_NOT_FOUND);
    }
  });
});

describe('profiles.refresh — PROFILE_NOT_FOUND', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('throws PROFILE_NOT_FOUND when uid is valid but not in profiles.yaml', async () => {
    const detection = buildDetection();
    try {
      await refreshProfile(detection, { uid: 'nonexistent-uid', confirmed: true });
      throw new Error('expected throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ClashControlMcpError);
      const e = err as ClashControlMcpError;
      expect(e.code).toBe(ErrorCode.PROFILE_NOT_FOUND);
    }
  });
});

describe('profiles.refresh — Verge not detected', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('returns BLOCKED when Verge is not detected', async () => {
    const detection = buildDetection({
      detected: false,
      profilesYaml: null,
      configRoot: null,
      activeProfile: null,
      activeProfilePath: null,
    });
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.refreshable).toBe(false);
    expect(result.error?.code).toBe(ErrorCode.VERGE_NOT_DETECTED);
  });
});

describe('profiles.refresh — redaction', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('never leaks subscription token in any field of the result', async () => {
    const detection = buildDetection();
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    const json = JSON.stringify(result);
    expect(json).not.toContain('sensitive');
    expect(json).not.toContain('abcdef0123456789');
  });

  it('never leaks token on repeated fail-closed calls', async () => {
    const detection = buildDetection();
    await refreshProfile(detection, { uid: 'fixture-remote-sub', confirmed: true });
    const second = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(second.status).toBe('BLOCKED');
    const json = JSON.stringify(second);
    expect(json).not.toContain('sensitive');
    expect(json).not.toContain('abcdef0123456789');
  });

  it('never leaks token when a stale lock exists', async () => {
    const detection = buildDetection();
    __test__.refreshLock.tryAcquire('fixture-remote-sub');
    try {
      const result = await refreshProfile(detection, {
        uid: 'fixture-remote-sub',
        confirmed: true,
      });
      expect(result.status).toBe('BLOCKED');
      const json = JSON.stringify(result);
      expect(json).not.toContain('sensitive');
      expect(json).not.toContain('abcdef0123456789');
    } finally {
      __test__.refreshLock.release('fixture-remote-sub');
    }
  });
});

describe('profiles.refresh — refreshKind distinction', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('always sets refreshKind="subscription" (never mihomo_*_provider)', async () => {
    const detection = buildDetection();
    const local: VergeDetectionResult = {
      ...detection,
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
      },
    };
    const localResult = await refreshProfile(local, {
      uid: 'fixture-chain-active',
      confirmed: false,
    });
    expect(localResult.refreshKind).toBe('subscription');

    const remoteResult = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(remoteResult.refreshKind).toBe('subscription');
    expect(remoteResult.refreshKind).not.toBe('mihomo_proxy_provider');
    expect(remoteResult.refreshKind).not.toBe('mihomo_rule_provider');
  });

  it('does not call Mihomo /providers/* endpoints (BLOCKED result has no provider info)', async () => {
    const detection = buildDetection();
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
    });
    expect(result.status).toBe('BLOCKED');
    // Result must NOT contain mihomo provider refresh fields
    const r = result as ProfileRefreshResult & { providerName?: string; vehicleType?: string };
    expect(r.providerName).toBeUndefined();
    expect(r.vehicleType).toBeUndefined();
  });
});

describe('profiles.refresh — timeout clamping', () => {
  beforeEach(() => __test__.resetAll());
  afterEach(() => __test__.resetAll());

  it('accepts a custom timeoutMs within [1000, 60000] without error', async () => {
    const detection = buildDetection();
    const result = await refreshProfile(detection, {
      uid: 'fixture-remote-sub',
      confirmed: true,
      timeoutMs: 5000,
    });
    // Capability fail-closed: still BLOCKED, but the timeoutMs was accepted
    expect(result.status).toBe('BLOCKED');
  });
});
