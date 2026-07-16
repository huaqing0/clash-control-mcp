/**
 * Tests for v0.5-B profile write tools:
 *   clash.profiles.update_metadata
 *   clash.merge.update
 *   clash.override.update
 *   clash.rules.add
 *   clash.rules.remove
 *
 * Uses the verge-profile-with-chain fixture (no real Verge, no network).
 * Write-execute tests use a temp directory copy of the fixture to avoid
 * modifying the real fixture files.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { resolve, join } from 'node:path';
import { mkdtempSync, cpSync, rmSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as yaml from 'yaml';
import { TransactionStore } from '../src/transaction-store.js';

// Partially mock rule-fingerprint to allow controlled testing of edge cases
// (ambiguous anchors, ruleset-changed-during-transaction). Defaults to real
// implementations; specific tests override via mockImplementationOnce / mockReturnValueOnce.
vi.mock('../src/rule-fingerprint.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/rule-fingerprint.js')>();
  return {
    ...actual,
    buildRuleIndex: vi.fn(actual.buildRuleIndex),
    rulesetFingerprint: vi.fn(actual.rulesetFingerprint),
  };
});

import {
  updateProfileMetadata,
  updateMerge,
  updateOverride,
  addRules,
  removeRules,
  getV05BWriteCapabilities,
  __test__,
} from '../src/tools/profile-write.js';
import type { ProfileWriteResult, WriteToolName } from '../src/tools/profile-write.js';
import type { VergeDetectionResult, VergeProfile } from '../src/verge-detector.js';
import { ErrorCode } from '../src/errors.js';
import { buildRuleIndex, rulesetFingerprint, ruleFingerprint } from '../src/rule-fingerprint.js';
import type { VergeAdapterClient } from '../src/verge-adapter-client.js';
import { rawContentFingerprint } from '../src/tools/profile-chain.js';

const FIXTURE_ROOT = resolve('fixtures/verge-profile-with-chain');
const PROFILES_DIR = resolve(FIXTURE_ROOT, 'profiles');

// --- Detection builder ---

function buildDetection(
  configRoot: string = FIXTURE_ROOT,
  overrides: Partial<VergeDetectionResult> = {},
): VergeDetectionResult {
  const profilesDir = resolve(configRoot, 'profiles');
  return {
    detected: true,
    appVersion: '2.5.1',
    mihomoVersion: 'v1.19.25',
    executablePath: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
    configRoot,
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
          uid: 'fixture-chain-merge',
          type: 'merge',
          name: 'Chain Merge',
          file: 'fixture-chain-merge.yaml',
        },
        {
          uid: 'fixture-chain-script',
          type: 'script',
          name: 'Chain Script Override',
          file: 'fixture-chain-script.js',
        },
        {
          uid: 'fixture-chain-rules',
          type: 'rules',
          name: 'Chain Rules',
          file: 'fixture-chain-rules.yaml',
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
    activeProfilePath: resolve(profilesDir, 'fixture-chain-active.yaml'),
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

/** Build a detection where option.script points to a YAML override file (reuses fixture-chain-merge.yaml).
 * P0-3: Writes the modified profiles.yaml to configRoot on disk because the tool re-reads from disk. */
function buildYamlOverrideDetection(
  configRoot: string = tempDir,
  overrides: Partial<VergeDetectionResult> = {},
): VergeDetectionResult {
  const base = buildDetection(configRoot);
  const yamlOverrideItem: VergeProfile = {
    uid: 'fixture-yaml-override',
    type: 'local',
    name: 'YAML Override',
    file: 'fixture-chain-merge.yaml',
  };
  const modifiedProfiles = {
    current: base.profilesYaml!.current,
    items: [...base.profilesYaml!.items, yamlOverrideItem],
  };
  // Update the active profile's option.script to point to the YAML override
  const modifiedItems = modifiedProfiles.items.map((i) =>
    i.uid === 'fixture-chain-active'
      ? { ...i, option: { ...i.option!, script: 'fixture-yaml-override' } }
      : i,
  );
  const finalProfiles = { current: modifiedProfiles.current, items: modifiedItems };
  // Write to disk so reReadProfilesYaml sees the override reference
  writeProfilesYamlToDisk(configRoot, finalProfiles);
  return {
    ...base,
    profilesYaml: finalProfiles,
    activeProfile: {
      ...base.activeProfile!,
      option: {
        ...base.activeProfile!.option!,
        script: 'fixture-yaml-override',
      },
    },
    ...overrides,
  };
}

/** Build a detection where option.script points to a .mjs file (does not need to exist).
 * P0-3: Writes the modified profiles.yaml to configRoot on disk because the tool re-reads from disk. */
function buildMjsOverrideDetection(
  configRoot: string = tempDir,
  overrides: Partial<VergeDetectionResult> = {},
): VergeDetectionResult {
  const base = buildDetection(configRoot);
  const mjsItem: VergeProfile = {
    uid: 'fixture-mjs-override',
    type: 'local',
    name: 'MJS Override',
    file: 'fixture-chain-script.mjs',
  };
  const modifiedProfiles = {
    current: base.profilesYaml!.current,
    items: [...base.profilesYaml!.items, mjsItem],
  };
  // Update the active profile's option.script to point to the MJS override
  const modifiedItems = modifiedProfiles.items.map((i) =>
    i.uid === 'fixture-chain-active'
      ? { ...i, option: { ...i.option!, script: 'fixture-mjs-override' } }
      : i,
  );
  const finalProfiles = { current: modifiedProfiles.current, items: modifiedItems };
  writeProfilesYamlToDisk(configRoot, finalProfiles);
  // Create the .mjs file on disk so path resolution works (macOS tmpdir symlink realpath issue)
  writeFileSync(resolve(configRoot, 'profiles', 'fixture-chain-script.mjs'), '// empty mjs\n');
  return {
    ...base,
    profilesYaml: finalProfiles,
    activeProfile: {
      ...base.activeProfile!,
      option: {
        ...base.activeProfile!.option!,
        script: 'fixture-mjs-override',
      },
    },
    ...overrides,
  };
}

/** Write profiles.yaml to disk at configRoot (P0-3: tool re-reads from disk). */
function writeProfilesYamlToDisk(configRoot: string, profiles: { current: string; items: VergeProfile[] }): void {
  const doc = new yaml.Document();
  doc.contents = doc.createNode(profiles);
  writeFileSync(resolve(configRoot, 'profiles.yaml'), doc.toString());
}

// --- Nonce context helper for NonceStore tests ---

function buildIssueContext(overrides: Partial<{
  tool: WriteToolName;
  targetProfileUid: string;
  activeProfileAtPreview: string;
  ownerUid: string;
  ownerPath: string;
  ownerFingerprint: string;
  chainFingerprint: string;
  normalizedPatchHash: string;
  section: string | null;
  rulesetFingerprint: string | null;
  profileUpdatedAt: number | null;
  expiresAt: number;
}> = {}) {
  return {
    tool: 'clash.profiles.update_metadata' as WriteToolName,
    targetProfileUid: 'test-uid',
    activeProfileAtPreview: 'test-uid',
    ownerUid: 'owner-uid',
    ownerPath: '/some/path',
    ownerFingerprint: 'fp123',
    chainFingerprint: 'chainfp',
    normalizedPatchHash: 'hash123',
    section: null as string | null,
    rulesetFingerprint: null as string | null,
    profileUpdatedAt: null as number | null,
    expiresAt: Date.now() + 5 * 60 * 1000,
    ...overrides,
  };
}

// --- Helpers ---

/** Synchronously expect a function to throw a ClashControlMcpError with the given code. */
function expectThrowCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.fail(`Expected to throw ${code}, but did not throw`);
  } catch (err) {
    expect(err).toMatchObject({ code });
  }
}

/** Build the expected context object for verifyContext from a NonceContext, with optional overrides. */
function buildVerifyExpected(ctx: ReturnType<typeof buildIssueContext>, overrides: Partial<{
  targetProfileUid: string;
  activeProfileAtPreview: string;
  ownerUid: string;
  ownerPath: string;
  ownerFingerprint: string;
  chainFingerprint: string;
  normalizedPatchHash: string;
  section: string | null;
  rulesetFingerprint: string | null;
  profileUpdatedAt: number | null;
}> = {}) {
  return {
    targetProfileUid: ctx.targetProfileUid,
    activeProfileAtPreview: ctx.activeProfileAtPreview,
    ownerUid: ctx.ownerUid,
    ownerPath: ctx.ownerPath,
    ownerFingerprint: ctx.ownerFingerprint,
    chainFingerprint: ctx.chainFingerprint,
    normalizedPatchHash: ctx.normalizedPatchHash,
    section: ctx.section,
    rulesetFingerprint: ctx.rulesetFingerprint,
    profileUpdatedAt: ctx.profileUpdatedAt,
    ...overrides,
  };
}

// --- Global setup / teardown ---

let tempDir: string;

beforeEach(async () => {
  tempDir = mkdtempSync(join(tmpdir(), 'clash-mcp-test-'));
  cpSync(FIXTURE_ROOT, tempDir, { recursive: true });
  __test__.resetAll();
  // Reset mocks to real implementations
  const actual = await vi.importActual<typeof import('../src/rule-fingerprint.js')>(
    '../src/rule-fingerprint.js',
  );
  vi.mocked(buildRuleIndex).mockReset();
  vi.mocked(buildRuleIndex).mockImplementation(actual.buildRuleIndex);
  vi.mocked(rulesetFingerprint).mockReset();
  vi.mocked(rulesetFingerprint).mockImplementation(actual.rulesetFingerprint);
});

afterEach(() => {
  rmSync(tempDir, { recursive: true, force: true });
  __test__.resetAll();
});

// ============================================================
// 1. Capability Gate (fail-closed)
// ============================================================

describe('Capability Gate (fail-closed)', () => {
  it('updateProfileMetadata returns BLOCKED when capability is false', async () => {
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'X' },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.error?.code).toBe(ErrorCode.BLOCKED_BY_CAPABILITY_GATE);
  });

  it('updateMerge returns BLOCKED when capability is false', async () => {
    const result = await updateMerge(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.error?.code).toBe(ErrorCode.BLOCKED_BY_CAPABILITY_GATE);
  });

  it('updateOverride returns BLOCKED when capability is false', async () => {
    const result = await updateOverride(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.error?.code).toBe(ErrorCode.BLOCKED_BY_CAPABILITY_GATE);
  });

  it('addRules returns BLOCKED when capability is false', async () => {
    const result = await addRules(buildDetection(), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,test.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.error?.code).toBe(ErrorCode.BLOCKED_BY_CAPABILITY_GATE);
  });

  it('removeRules returns BLOCKED when capability is false', async () => {
    const result = await removeRules(buildDetection(), {
      section: 'prepend',
      ruleFingerprints: ['somfp'],
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.error?.code).toBe(ErrorCode.BLOCKED_BY_CAPABILITY_GATE);
  });

  it('setCapabilities enables a flag so the tool proceeds past the gate', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'X' },
      confirmed: false,
    });
    expect(result.status).not.toBe('BLOCKED');
  });

  it('resetAll clears capabilities (re-enables fail-closed)', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    __test__.resetAll();
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'X' },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('capabilities getter returns current flags', () => {
    __test__.resetAll();
    expect(__test__.capabilities).toEqual({
      profileMetadataWrite: false,
      mergeWrite: false,
      overrideWrite: false,
      rulesAdd: false,
      rulesRemove: false,
    });
    __test__.setCapabilities({ rulesAdd: true });
    expect(__test__.capabilities.rulesAdd).toBe(true);
    expect(__test__.capabilities.mergeWrite).toBe(false);
  });
});

// ============================================================
// 2. NonceStore
// ============================================================

describe('NonceStore', () => {
  const tool: WriteToolName = 'clash.profiles.update_metadata';

  it('issue() returns a nonce string starting with "nc_"', () => {
    const nonce = __test__.nonceStore.issue(buildIssueContext());
    expect(nonce).toMatch(/^nc_/);
    expect(nonce.length).toBeGreaterThan(10);
  });

  it('consume() returns context for a valid nonce', () => {
    const ctx = buildIssueContext();
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expect(consumed.targetProfileUid).toBe(ctx.targetProfileUid);
    expect(consumed.ownerUid).toBe(ctx.ownerUid);
    expect(consumed.normalizedPatchHash).toBe(ctx.normalizedPatchHash);
  });

  it('consume() throws NONCE_INVALID for unknown nonce', () => {
    expectThrowCode(() => __test__.nonceStore.consume('nc_unknown', tool), ErrorCode.NONCE_INVALID);
  });

  it('consume() throws NONCE_INVALID for already-consumed nonce', () => {
    const nonce = __test__.nonceStore.issue(buildIssueContext());
    __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(() => __test__.nonceStore.consume(nonce, tool), ErrorCode.NONCE_INVALID);
  });

  it('consume() throws NONCE_INVALID when tool name does not match', () => {
    const nonce = __test__.nonceStore.issue(buildIssueContext());
    expectThrowCode(
      () => __test__.nonceStore.consume(nonce, 'clash.merge.update'),
      ErrorCode.NONCE_INVALID,
    );
  });

  it('consume() throws NONCE_EXPIRED for expired nonce', () => {
    const nonce = __test__.nonceStore.issue(
      buildIssueContext({ expiresAt: Date.now() - 1000 }),
    );
    expectThrowCode(() => __test__.nonceStore.consume(nonce, tool), ErrorCode.NONCE_EXPIRED);
  });

  it('verifyContext() passes when all fields match', () => {
    const ctx = buildIssueContext();
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    // Should not throw
    __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx));
  });

  it('verifyContext() throws PROFILE_CHANGED_DURING_TRANSACTION when targetProfileUid differs', () => {
    const ctx = buildIssueContext();
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(
      () => __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx, { targetProfileUid: 'different-uid' })),
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
    );
  });

  it('verifyContext() throws PROFILE_CHANGED_DURING_TRANSACTION when activeProfileAtPreview differs', () => {
    const ctx = buildIssueContext();
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(
      () => __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx, { activeProfileAtPreview: 'different-active' })),
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
    );
  });

  it('verifyContext() throws NONCE_INVALID when normalizedPatchHash differs', () => {
    const ctx = buildIssueContext();
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(
      () => __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx, { normalizedPatchHash: 'different_hash' })),
      ErrorCode.NONCE_INVALID,
    );
  });

  it('verifyContext() throws NONCE_INVALID when section differs', () => {
    const ctx = buildIssueContext({ section: 'prepend' });
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(
      () => __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx, { section: 'append' })),
      ErrorCode.NONCE_INVALID,
    );
  });

  it('verifyContext() throws PROFILE_CHANGED_DURING_TRANSACTION when profileUpdatedAt differs', () => {
    const ctx = buildIssueContext({ profileUpdatedAt: 1000 });
    const nonce = __test__.nonceStore.issue(ctx);
    const consumed = __test__.nonceStore.consume(nonce, tool);
    expectThrowCode(
      () => __test__.nonceStore.verifyContext(consumed, buildVerifyExpected(ctx, { profileUpdatedAt: 2000 })),
      ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION,
    );
  });

  it('reset() clears all nonces', () => {
    __test__.nonceStore.issue(buildIssueContext());
    __test__.nonceStore.issue(buildIssueContext());
    expect(__test__.nonceStore.size).toBe(2);
    __test__.nonceStore.reset();
    expect(__test__.nonceStore.size).toBe(0);
  });
});

// ============================================================
// 3. updateProfileMetadata
// ============================================================

describe('updateProfileMetadata', () => {
  it('rejects invalid UID (../etc/passwd)', async () => {
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: '../etc/passwd',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects empty UID', async () => {
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: '',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('returns BLOCKED when capability is false', async () => {
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'X' },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('returns PREVIEW with nonce when confirmed=false (capability enabled)', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'New Name' },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.nonce).toMatch(/^nc_/);
    expect(result.preview?.diff).toBeDefined();
    expect(result.preview!.diff.length).toBeGreaterThan(0);
  });

  it('rejects protected field "uid" in patch', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'fixture-chain-active',
        patch: { uid: 'hacked' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects protected field "url" in patch', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'fixture-chain-active',
        patch: { url: 'https://evil.invalid' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects protected field "file" in patch', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'fixture-chain-active',
        patch: { file: 'evil.yaml' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects non-allowlist field "extra" in patch', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'fixture-chain-active',
        patch: { extra: 'value' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('accepts allowlist field "name"', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { name: 'New Name' },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
  });

  it('accepts allowlist field "desc"', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { desc: 'A description' },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
  });

  it('accepts allowlist field "update_interval"', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const result = await updateProfileMetadata(buildDetection(), {
      uid: 'fixture-chain-active',
      patch: { update_interval: 3600 },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
  });

  it('throws APPROVAL_REQUIRED when confirmed=true but no nonce', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'fixture-chain-active',
        patch: { name: 'New Name' },
        confirmed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_REQUIRED });
  });

  it('execute writes the metadata change to profiles.yaml (temp dir)', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const detection = buildDetection(tempDir);
    const preview = await updateProfileMetadata(detection, {
      uid: 'fixture-chain-active',
      patch: { name: 'Updated Name' },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    const executed = await updateProfileMetadata(detection, {
      uid: 'fixture-chain-active',
      patch: { name: 'Updated Name' },
      confirmed: true,
      confirmNonce: nonce,
    });
    expect(executed.status).toBe('PENDING_RESTART');
    expect(executed.transactionId).toBeTruthy();

    // Verify the file was actually written
    const profilesContent = readFileSync(resolve(tempDir, 'profiles.yaml'), 'utf-8');
    const profilesParsed = yaml.parse(profilesContent);
    const item = profilesParsed.items.find((i: VergeProfile) => i.uid === 'fixture-chain-active');
    expect(item.name).toBe('Updated Name');
  });

  it('uses the authenticated Adapter capability and returns COMMITTED after verified metadata sync', async () => {
    const adapterCall = vi.fn(async (_uid: string, patch: Record<string, unknown>, expected: Record<string, unknown>) => ({
      ok: true,
      profileUid: 'fixture-chain-active',
      previous: expected,
      desiredState: patch,
      memoryState: patch,
      persistedState: patch,
      verified: true,
      guiRefreshEmitted: true,
    }));
    const adapter = { updateProfileMetadata: adapterCall } as unknown as VergeAdapterClient;
    const execution = { adapter, adapterCapabilities: ['profiles.metadata-update'] };
    const detection = buildDetection(tempDir);
    const preview = await updateProfileMetadata(detection, {
      uid: 'fixture-chain-active',
      patch: { update_interval: 120 },
      confirmed: false,
    }, execution);
    const result = await updateProfileMetadata(detection, {
      uid: 'fixture-chain-active',
      patch: { update_interval: 120 },
      confirmed: true,
      confirmNonce: preview.nonce!,
    }, execution);

    expect(result.status).toBe('COMMITTED');
    expect(adapterCall).toHaveBeenCalledWith(
      'fixture-chain-active',
      { update_interval: 120 },
      { update_interval: null },
    );
  });
});

// ============================================================
// 4. updateMerge
// ============================================================

describe('updateMerge', () => {
  it('returns BLOCKED when capability is false', async () => {
    const result = await updateMerge(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('returns PREVIEW with nonce when capability enabled', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const result = await updateMerge(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.nonce).toMatch(/^nc_/);
    expect(result.ownerUid).toBe('fixture-chain-merge');
  });

  it('throws OWNER_NOT_FOUND when active profile has no merge reference', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    // P0-3: Write modified profiles.yaml to disk (no merge reference) since tool re-reads from disk
    const noMergeProfiles = {
      current: 'fixture-chain-active',
      items: [
        {
          uid: 'fixture-chain-active',
          type: 'local',
          name: 'Chain Example Profile',
          file: 'fixture-chain-active.yaml',
          option: { script: 'fixture-chain-script', rules: 'fixture-chain-rules' },
        },
        { uid: 'fixture-chain-merge', type: 'merge', name: 'Chain Merge', file: 'fixture-chain-merge.yaml' },
        { uid: 'fixture-chain-script', type: 'script', name: 'Chain Script Override', file: 'fixture-chain-script.js' },
        { uid: 'fixture-chain-rules', type: 'rules', name: 'Chain Rules', file: 'fixture-chain-rules.yaml' },
      ],
    };
    writeProfilesYamlToDisk(tempDir, noMergeProfiles);
    const noMerge = buildDetection(tempDir, {
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
        option: { script: 'fixture-chain-script', rules: 'fixture-chain-rules' },
      },
    });
    await expect(
      updateMerge(noMerge, { patch: { dns: { enable: false } }, confirmed: false }),
    ).rejects.toMatchObject({ code: ErrorCode.OWNER_NOT_FOUND });
  });

  it('accepts explicit uid parameter', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const result = await updateMerge(buildDetection(), {
      uid: 'fixture-chain-merge',
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.ownerUid).toBe('fixture-chain-merge');
  });

  it('rejects invalid uid format', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(), {
        uid: '../etc/passwd',
        patch: { dns: { enable: false } },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('preview includes diff', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const result = await updateMerge(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.preview?.diff).toBeDefined();
    expect(result.preview!.diff.length).toBeGreaterThan(0);
    expect(result.preview!.diff[0]).toContain('dns');
  });

  it('execute without nonce throws APPROVAL_REQUIRED', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(), {
        patch: { dns: { enable: false } },
        confirmed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_REQUIRED });
  });

  it('execute with wrong nonce throws NONCE_INVALID', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(), {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: 'nc_wrong',
      }),
    ).rejects.toMatchObject({ code: ErrorCode.NONCE_INVALID });
  });

  it('uses the independently gated Adapter owner-file path and returns COMMITTED', async () => {
    const generatedConfigPath = resolve(tempDir, 'clash-verge.yaml');
    const adapterCall = vi.fn(async (
      ownerUid: string,
      kind: 'merge' | 'override' | 'rules' | 'workspace',
      content: string,
      expectedFingerprint: string,
    ) => {
      writeFileSync(resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml'), content, 'utf8');
      writeFileSync(generatedConfigPath, content, 'utf8');
      return {
        ok: true,
        ownerUid,
        kind,
        previousFingerprint: expectedFingerprint,
        persistedFingerprint: rawContentFingerprint(content),
        runtimeApplied: true,
        verified: true,
        guiRefreshEmitted: true,
      };
    });
    const adapter = { updateProfileFile: adapterCall } as unknown as VergeAdapterClient;
    const execution = { adapter, adapterCapabilities: ['profiles.merge-update'] };
    const originalContent = readFileSync(resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml'), 'utf8');
    writeFileSync(generatedConfigPath, originalContent, 'utf8');
    const detection = buildDetection(tempDir, { generatedConfigPath });
    const params = { patch: { mode: 'rule' }, confirmed: false } as const;
    const preview = await updateMerge(detection, params, execution);
    const result = await updateMerge(detection, {
      ...params,
      confirmed: true,
      confirmNonce: preview.nonce!,
    }, execution);

    expect(result.status).toBe('COMMITTED');
    expect(adapterCall).toHaveBeenCalledWith(
      'fixture-chain-merge',
      'merge',
      expect.any(String),
      rawContentFingerprint(originalContent),
    );
  });

  it('rolls back and reports UNVERIFIED when a higher-priority layer shadows the Merge patch', async () => {
    const ownerPath = resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml');
    const originalContent = readFileSync(ownerPath, 'utf8');
    const generatedConfigPath = resolve(tempDir, 'clash-verge.yaml');
    writeFileSync(generatedConfigPath, 'dns:\n  enable: true\n  enhanced-mode: fake-ip\n', 'utf8');
    const adapterCall = vi.fn(async (
      ownerUid: string,
      kind: 'merge' | 'override' | 'rules' | 'workspace',
      content: string,
      expectedFingerprint: string,
    ) => {
      writeFileSync(ownerPath, content, 'utf8');
      return {
        ok: true,
        ownerUid,
        kind,
        previousFingerprint: expectedFingerprint,
        persistedFingerprint: rawContentFingerprint(content),
        runtimeApplied: true,
        verified: true,
        guiRefreshEmitted: true,
      };
    });
    const adapter = { updateProfileFile: adapterCall } as unknown as VergeAdapterClient;
    const execution = { adapter, adapterCapabilities: ['profiles.merge-update'] };
    const detection = buildDetection(tempDir, { generatedConfigPath });
    const params = { patch: { dns: { 'enhanced-mode': 'redir-host' } }, confirmed: false } as const;
    const preview = await updateMerge(detection, params, execution);
    const result = await updateMerge(detection, {
      ...params,
      confirmed: true,
      confirmNonce: preview.nonce!,
    }, execution);

    expect(result.status).toBe('UNVERIFIED');
    expect(result.error?.message).toContain('$.dns.enhanced-mode');
    expect(adapterCall).toHaveBeenCalledTimes(2);
    expect(readFileSync(ownerPath, 'utf8')).toBe(originalContent);
    expect(readFileSync(generatedConfigPath, 'utf8')).toContain('enhanced-mode: fake-ip');
  });
});

// ============================================================
// 5. updateOverride
// ============================================================

describe('updateOverride', () => {
  it('returns BLOCKED when capability is false', async () => {
    const result = await updateOverride(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('returns NOT_SUPPORTED for JS Script file (.js)', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    // The fixture's option.script points to fixture-chain-script (a .js file)
    const result = await updateOverride(buildDetection(), {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('NOT_SUPPORTED');
    expect(result.error?.code).toBe(ErrorCode.NOT_SUPPORTED);
  });

  it('returns NOT_SUPPORTED for JS Script file (.mjs)', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    const mjsDetection = buildMjsOverrideDetection();
    const result = await updateOverride(mjsDetection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('NOT_SUPPORTED');
    expect(result.error?.code).toBe(ErrorCode.NOT_SUPPORTED);
  });

  it('returns PREVIEW for YAML override file', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    const yamlDetection = buildYamlOverrideDetection();
    const result = await updateOverride(yamlDetection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.nonce).toMatch(/^nc_/);
    expect(result.ownerUid).toBe('fixture-yaml-override');
  });

  it('throws OWNER_NOT_FOUND when no script reference', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    // P0-3: Write modified profiles.yaml to disk (no script reference) since tool re-reads from disk
    const noScriptProfiles = {
      current: 'fixture-chain-active',
      items: [
        {
          uid: 'fixture-chain-active',
          type: 'local',
          name: 'Chain Example Profile',
          file: 'fixture-chain-active.yaml',
          option: { merge: 'fixture-chain-merge', rules: 'fixture-chain-rules' },
        },
        { uid: 'fixture-chain-merge', type: 'merge', name: 'Chain Merge', file: 'fixture-chain-merge.yaml' },
        { uid: 'fixture-chain-script', type: 'script', name: 'Chain Script Override', file: 'fixture-chain-script.js' },
        { uid: 'fixture-chain-rules', type: 'rules', name: 'Chain Rules', file: 'fixture-chain-rules.yaml' },
      ],
    };
    writeProfilesYamlToDisk(tempDir, noScriptProfiles);
    const noScript = buildDetection(tempDir, {
      activeProfile: {
        uid: 'fixture-chain-active',
        type: 'local',
        name: 'Chain Example Profile',
        file: 'fixture-chain-active.yaml',
        option: { merge: 'fixture-chain-merge', rules: 'fixture-chain-rules' },
      },
    });
    await expect(
      updateOverride(noScript, { patch: { dns: { enable: false } }, confirmed: false }),
    ).rejects.toMatchObject({ code: ErrorCode.OWNER_NOT_FOUND });
  });

  it('YAML override preview includes diff', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    const yamlDetection = buildYamlOverrideDetection();
    const result = await updateOverride(yamlDetection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(result.preview?.diff).toBeDefined();
    expect(result.preview!.diff.length).toBeGreaterThan(0);
  });

  it('YAML override execute without nonce throws APPROVAL_REQUIRED', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    const yamlDetection = buildYamlOverrideDetection();
    await expect(
      updateOverride(yamlDetection, {
        patch: { dns: { enable: false } },
        confirmed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_REQUIRED });
  });

  it('YAML override execute writes file (temp dir)', async () => {
    __test__.setCapabilities({ overrideWrite: true });
    const yamlDetection = buildYamlOverrideDetection(tempDir);
    const preview = await updateOverride(yamlDetection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    const executed = await updateOverride(yamlDetection, {
      patch: { dns: { enable: false } },
      confirmed: true,
      confirmNonce: nonce,
    });
    expect(executed.status).toBe('PENDING_RESTART');
    expect(executed.transactionId).toBeTruthy();

    // Verify the file was written.
    // P0-1: safeStrategicMerge recursively merges, so dns.enable is overwritten
    // but dns.nameserver (not in patch) is preserved from the original.
    const overridePath = resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml');
    const content = readFileSync(overridePath, 'utf-8');
    const parsed = yaml.parse(content);
    expect(parsed.dns.enable).toBe(false);
    expect(parsed.dns.nameserver).toBeDefined(); // preserved by recursive merge
  });
});

// ============================================================
// 6. addRules
// ============================================================

describe('addRules', () => {
  it('returns BLOCKED when capability is false', async () => {
    const result = await addRules(buildDetection(), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,test.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('rejects invalid section', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    await expect(
      addRules(buildDetection(), {
        section: 'invalid' as 'prepend',
        rules: ['DOMAIN-SUFFIX,test.example.invalid,Proxy'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CONFIG_SCHEMA_ERROR });
  });

  it('rejects empty rules array', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: [],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CONFIG_SCHEMA_ERROR });
  });

  it('rejects rules array exceeding 100', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const rules = Array.from({ length: 101 }, (_, i) => `DOMAIN-SUFFIX,r${i}.example.invalid,Proxy`);
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules,
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PAYLOAD_LIMIT_EXCEEDED });
  });

  it('rejects rule without comma', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX no comma here'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CONFIG_SCHEMA_ERROR });
  });

  it('rejects rule exceeding 2000 chars', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const longRule = `DOMAIN-SUFFIX,${'a'.repeat(2000)},Proxy`;
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: [longRule],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PAYLOAD_LIMIT_EXCEEDED });
  });

  it('returns PREVIEW with nonce', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const result = await addRules(buildDetection(), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,new.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.nonce).toMatch(/^nc_/);
    expect(result.ownerUid).toBe('fixture-chain-rules');
  });

  it('preview shows ruleCountChange', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const result = await addRules(buildDetection(), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,new.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(result.preview?.ruleCountChange).toBe(1);
    expect(result.preview?.section).toBe('prepend');
    expect(result.preview?.rulesetFingerprintBefore).toBeTruthy();
    expect(result.preview?.rulesetFingerprintAfter).toBeTruthy();
  });

  it('rejects duplicate rule in same section', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    // The fixture prepend section already has "DOMAIN-SUFFIX,prepend.example.invalid,Proxy"
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,prepend.example.invalid,Proxy'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects anchor fingerprint not found', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,new.example.invalid,Proxy'],
        beforeRuleFingerprint: 'nonexistent_fp',
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects ambiguous anchor (mocked duplicate fingerprints)', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    // Mock buildRuleIndex to return duplicate fingerprints for all rules
    vi.mocked(buildRuleIndex).mockImplementationOnce((rules) =>
      rules.map((rule, index) => ({ rule, index, fingerprint: 'ambiguous_fp' })),
    );
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,new.example.invalid,Proxy'],
        beforeRuleFingerprint: 'ambiguous_fp',
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('throws APPROVAL_REQUIRED without nonce', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    await expect(
      addRules(buildDetection(), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,new.example.invalid,Proxy'],
        confirmed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_REQUIRED });
  });

  it('execute with valid nonce writes file (temp dir)', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const detection = buildDetection(tempDir);
    const preview = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,exec-test.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    const executed = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,exec-test.example.invalid,Proxy'],
      confirmed: true,
      confirmNonce: nonce,
    });
    expect(executed.status).toBe('PENDING_RESTART');
    expect(executed.transactionId).toBeTruthy();
  });

  it('verify rules added to correct section after execute (temp dir)', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const detection = buildDetection(tempDir);
    const preview = await addRules(detection, {
      section: 'append',
      rules: ['DOMAIN-SUFFIX,verify-append.example.invalid,Proxy'],
      confirmed: false,
    });
    const nonce = preview.nonce!;

    await addRules(detection, {
      section: 'append',
      rules: ['DOMAIN-SUFFIX,verify-append.example.invalid,Proxy'],
      confirmed: true,
      confirmNonce: nonce,
    });

    // Read the rules file and verify
    const rulesPath = resolve(tempDir, 'profiles', 'fixture-chain-rules.yaml');
    const content = readFileSync(rulesPath, 'utf-8');
    const parsed = yaml.parse(content);
    expect(parsed.append).toContain('DOMAIN-SUFFIX,verify-append.example.invalid,Proxy');
    // Original append rule should still be there
    expect(parsed.append).toContain('DOMAIN-SUFFIX,append.example.invalid,Proxy');
  });

  it('ruleset fingerprint re-verified during transaction (RULESET_CHANGED)', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const detection = buildDetection(tempDir);

    // Mock rulesetFingerprint to return controlled values:
    // Preview: fp1 (before), fp2 (after)
    // Execute: fp1 (before — same as preview for verifyContext), fp2 (after), fp_changed (current)
    vi.mocked(rulesetFingerprint)
      .mockReturnValueOnce('fp1')   // preview: rulesetFpBefore
      .mockReturnValueOnce('fp2')   // preview: rulesetFpAfter
      .mockReturnValueOnce('fp1')   // execute: rulesetFpBefore (matches nonce context)
      .mockReturnValueOnce('fp2')   // execute: rulesetFpAfter
      .mockReturnValueOnce('fp_changed'); // execute: currentRulesetFp (differs → RULESET_CHANGED)

    const preview = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,changed.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    await expect(
      addRules(detection, {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,changed.example.invalid,Proxy'],
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.RULESET_CHANGED_DURING_TRANSACTION });
  });
});

// ============================================================
// 7. removeRules
// ============================================================

describe('removeRules', () => {
  it('returns BLOCKED when capability is false', async () => {
    const result = await removeRules(buildDetection(), {
      section: 'prepend',
      ruleFingerprints: ['somefp'],
      confirmed: false,
    });
    expect(result.status).toBe('BLOCKED');
  });

  it('rejects invalid section', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    await expect(
      removeRules(buildDetection(), {
        section: 'invalid' as 'prepend',
        ruleFingerprints: ['somefp'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CONFIG_SCHEMA_ERROR });
  });

  it('rejects empty ruleFingerprints', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    await expect(
      removeRules(buildDetection(), {
        section: 'prepend',
        ruleFingerprints: [],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.CONFIG_SCHEMA_ERROR });
  });

  it('rejects exceeding 100 fingerprints', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    const fps = Array.from({ length: 101 }, () => 'fp');
    await expect(
      removeRules(buildDetection(), {
        section: 'prepend',
        ruleFingerprints: fps,
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PAYLOAD_LIMIT_EXCEEDED });
  });

  it('returns PREVIEW with nonce', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    // Get the fingerprint of the first rule in prepend
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp = index[0].fingerprint;

    const result = await removeRules(buildDetection(), {
      section: 'prepend',
      ruleFingerprints: [fp],
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
    expect(result.nonce).toMatch(/^nc_/);
    expect(result.preview?.ruleCountChange).toBe(-1);
  });

  it('rejects fingerprint not found', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    await expect(
      removeRules(buildDetection(), {
        section: 'prepend',
        ruleFingerprints: ['nonexistent_fp'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects ambiguous fingerprint match (mocked duplicates)', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    // Mock buildRuleIndex to return duplicate fingerprints
    vi.mocked(buildRuleIndex).mockImplementationOnce((rules) =>
      rules.map((rule, index) => ({ rule, index, fingerprint: 'ambiguous_fp' })),
    );
    await expect(
      removeRules(buildDetection(), {
        section: 'prepend',
        ruleFingerprints: ['ambiguous_fp'],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('execute writes file (temp dir)', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    const detection = buildDetection(tempDir);
    // Get the fingerprint of the first prepend rule
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp = index[0].fingerprint;

    const preview = await removeRules(detection, {
      section: 'prepend',
      ruleFingerprints: [fp],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    const executed = await removeRules(detection, {
      section: 'prepend',
      ruleFingerprints: [fp],
      confirmed: true,
      confirmNonce: nonce,
    });
    expect(executed.status).toBe('PENDING_RESTART');
    expect(executed.transactionId).toBeTruthy();
  });

  it('verify rules removed from correct section after execute (temp dir)', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    const detection = buildDetection(tempDir);
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fpToRemove = index[0].fingerprint;
    const ruleToRemove = index[0].rule;

    const preview = await removeRules(detection, {
      section: 'prepend',
      ruleFingerprints: [fpToRemove],
      confirmed: false,
    });
    const nonce = preview.nonce!;

    await removeRules(detection, {
      section: 'prepend',
      ruleFingerprints: [fpToRemove],
      confirmed: true,
      confirmNonce: nonce,
    });

    // Read the rules file and verify the rule is gone
    const rulesPath = resolve(tempDir, 'profiles', 'fixture-chain-rules.yaml');
    const content = readFileSync(rulesPath, 'utf-8');
    const parsed = yaml.parse(content);
    expect(parsed.prepend).not.toContain(ruleToRemove);
    // Other rules should still be there
    expect(parsed.prepend.length).toBe(2);
  });

  it('throws APPROVAL_REQUIRED without nonce', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp = index[0].fingerprint;

    await expect(
      removeRules(buildDetection(), {
        section: 'prepend',
        ruleFingerprints: [fp],
        confirmed: true,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_REQUIRED });
  });
});

// ============================================================
// 8. Security
// ============================================================

describe('Security', () => {
  it('path traversal in uid rejected (../etc/passwd) via updateProfileMetadata', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: '../etc/passwd',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('path traversal in explicit owner uid rejected via updateMerge', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(), {
        uid: '../../../etc/passwd',
        patch: { dns: { enable: false } },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('UID with dots rejected', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'a.b',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('UID with slashes rejected', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'a/b',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('UID with spaces rejected', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'a b',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('empty UID rejected', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: '',
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('UID exceeding 120 chars rejected', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    await expect(
      updateProfileMetadata(buildDetection(), {
        uid: 'a'.repeat(121),
        patch: { name: 'X' },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('nonce context mismatch detected (change patch between preview and execute)', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const detection = buildDetection(tempDir);
    // Preview with patch { name: 'X' }
    const preview = await updateProfileMetadata(detection, {
      uid: 'fixture-chain-active',
      patch: { name: 'Preview Name' },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Execute with a DIFFERENT patch { name: 'Y' } — patchHash mismatch
    await expect(
      updateProfileMetadata(detection, {
        uid: 'fixture-chain-active',
        patch: { name: 'Different Name' },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.NONCE_INVALID });
  });
});

// ============================================================
// 9. P0/P1 Failure-Path Tests (新增 — Codex 复审整改 §六.4)
// ============================================================

describe('P0-1: safeStrategicMerge (prototype-safe recursive merge)', () => {
  it('blocks __proto__ key in patch', () => {
    // Object literal { __proto__: ... } sets prototype, not own property.
    // Use Object.create(null) + assignment to create a real own property named __proto__.
    const maliciousPatch = Object.create(null) as Record<string, unknown>;
    maliciousPatch.__proto__ = { evil: true };
    expectThrowCode(
      () => __test__.safeStrategicMerge({ a: 1 }, maliciousPatch),
      ErrorCode.OPERATION_NOT_ALLOWED,
    );
  });

  it('blocks constructor key in patch', () => {
    expectThrowCode(
      () => __test__.safeStrategicMerge({ a: 1 }, { constructor: 'evil' }),
      ErrorCode.OPERATION_NOT_ALLOWED,
    );
  });

  it('blocks prototype key in patch', () => {
    expectThrowCode(
      () => __test__.safeStrategicMerge({ a: 1 }, { prototype: 'evil' }),
      ErrorCode.OPERATION_NOT_ALLOWED,
    );
  });

  it('recursively merges nested objects (preserves untouched fields)', () => {
    const target = { dns: { enable: true, nameserver: ['1.1.1.1'] }, port: 7890 };
    const patch = { dns: { enable: false } };
    const result = __test__.safeStrategicMerge(target, patch);
    expect(result.dns.enable).toBe(false);
    expect(result.dns.nameserver).toEqual(['1.1.1.1']); // preserved
    expect(result.port).toBe(7890);
  });

  it('replaces arrays wholesale (no list merge)', () => {
    const target = { rules: ['a', 'b', 'c'] };
    const patch = { rules: ['x'] };
    const result = __test__.safeStrategicMerge(target, patch);
    expect(result.rules).toEqual(['x']);
  });

  it('filters __proto__ from target keys during copy', () => {
    const target = Object.create(null);
    (target as Record<string, unknown>).a = 1;
    (target as Record<string, unknown>).__proto__ = { evil: true };
    const result = __test__.safeStrategicMerge(target as Record<string, unknown>, { b: 2 });
    expect(result.a).toBe(1);
    expect(result.b).toBe(2);
    // result is a regular object, so result.__proto__ returns Object.prototype.
    // Verify __proto__ is NOT an own property (i.e., it was filtered out during copy).
    expect(Object.prototype.hasOwnProperty.call(result, '__proto__')).toBe(false);
  });
});

describe('P0-2: Owner filename from profiles.yaml (no guessing)', () => {
  it('rejects explicit UID not matching option.merge reference', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(tempDir), {
        uid: 'fixture-chain-rules',
        patch: { dns: { enable: false } },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('rejects explicit UID that does not exist in profiles.yaml', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    await expect(
      updateMerge(buildDetection(tempDir), {
        uid: 'nonexistent-uid',
        patch: { dns: { enable: false } },
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });
});

describe('P0-4: canonicalHash (recursive stable hash)', () => {
  it('produces different hashes for different nesting', () => {
    const h1 = __test__.canonicalHash({ a: { b: 1 } });
    const h2 = __test__.canonicalHash({ a: { b: 1, c: 2 } });
    expect(h1).not.toBe(h2);
  });

  it('produces same hash regardless of key order', () => {
    const h1 = __test__.canonicalHash({ a: 1, b: 2, c: 3 });
    const h2 = __test__.canonicalHash({ c: 3, b: 2, a: 1 });
    expect(h1).toBe(h2);
  });

  it('produces different hashes for nested vs flat', () => {
    const h1 = __test__.canonicalHash({ a: { b: 1 } });
    const h2 = __test__.canonicalHash({ 'a.b': 1 });
    expect(h1).not.toBe(h2);
  });

  it('handles arrays correctly', () => {
    const h1 = __test__.canonicalHash([1, 2, 3]);
    const h2 = __test__.canonicalHash([3, 2, 1]);
    expect(h1).not.toBe(h2);
  });
});

describe('P0-8: readYamlFingerprintOrThrow (fail closed)', () => {
  it('throws on missing file', () => {
    expectThrowCode(
      () => __test__.readYamlFingerprintOrThrow('/nonexistent/path/file.yaml', 'test'),
      ErrorCode.OWNER_NOT_FOUND,
    );
  });

  it('throws on invalid YAML', () => {
    const badYamlPath = resolve(tempDir, 'bad.yaml');
    writeFileSync(badYamlPath, ': invalid: yaml: [');
    expectThrowCode(
      () => __test__.readYamlFingerprintOrThrow(badYamlPath, 'test'),
      ErrorCode.CONFIG_PARSE_ERROR,
    );
  });

  it('throws on non-mapping top-level (array)', () => {
    const arrayYamlPath = resolve(tempDir, 'array.yaml');
    writeFileSync(arrayYamlPath, '- item1\n- item2\n');
    expectThrowCode(
      () => __test__.readYamlFingerprintOrThrow(arrayYamlPath, 'test'),
      ErrorCode.CONFIG_SCHEMA_ERROR,
    );
  });

  it('throws on non-mapping top-level (scalar)', () => {
    const scalarYamlPath = resolve(tempDir, 'scalar.yaml');
    writeFileSync(scalarYamlPath, 'just a string\n');
    expectThrowCode(
      () => __test__.readYamlFingerprintOrThrow(scalarYamlPath, 'test'),
      ErrorCode.CONFIG_SCHEMA_ERROR,
    );
  });
});

describe('P0-8: readRulesSectionsOrThrow (fail closed)', () => {
  it('throws on missing rules file', () => {
    expectThrowCode(
      () => __test__.readRulesSectionsOrThrow('/nonexistent/rules.yaml'),
      ErrorCode.OWNER_NOT_FOUND,
    );
  });

  it('throws on non-array section', () => {
    const badRulesPath = resolve(tempDir, 'bad-rules.yaml');
    writeFileSync(badRulesPath, 'prepend: "not an array"\n');
    expectThrowCode(
      () => __test__.readRulesSectionsOrThrow(badRulesPath),
      ErrorCode.CONFIG_SCHEMA_ERROR,
    );
  });

  it('throws on non-string rule in section', () => {
    const badRulesPath = resolve(tempDir, 'bad-rules2.yaml');
    writeFileSync(badRulesPath, 'prepend:\n  - 123\n  - "valid,string,Proxy"\n');
    expectThrowCode(
      () => __test__.readRulesSectionsOrThrow(badRulesPath),
      ErrorCode.CONFIG_SCHEMA_ERROR,
    );
  });
});

describe('P0-9: Rules serialization preserves unknown fields', () => {
  it('preserves unknown top-level keys when updating a section', async () => {
    const rulesPath = resolve(tempDir, 'profiles', 'fixture-chain-rules.yaml');
    const original = readFileSync(rulesPath, 'utf-8');
    const originalParsed = yaml.parse(original);
    originalParsed.customField = 'should-be-preserved';
    const doc = new yaml.Document();
    doc.contents = doc.createNode(originalParsed);
    writeFileSync(rulesPath, doc.toString());

    __test__.setCapabilities({ rulesAdd: true });
    const detection = buildDetection(tempDir);
    // Preview to get nonce
    const preview = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,p0-9-test.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Execute to actually write the file
    const executed = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,p0-9-test.example.invalid,Proxy'],
      confirmed: true,
      confirmNonce: nonce,
    });
    expect(executed.status).toBe('PENDING_RESTART');

    const after = readFileSync(rulesPath, 'utf-8');
    const afterParsed = yaml.parse(after);
    expect(afterParsed.customField).toBe('should-be-preserved');
    expect(afterParsed.prepend).toContain('DOMAIN-SUFFIX,p0-9-test.example.invalid,Proxy');
  });
});

describe('P1-1: Anchor adjacency validation (before+after)', () => {
  it('rejects non-adjacent before+after anchors', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp0 = index[0].fingerprint;
    const fp2 = index[2].fingerprint;
    await expect(
      addRules(buildDetection(tempDir), {
        section: 'prepend',
        rules: ['DOMAIN-SUFFIX,adjacency-test.example.invalid,Proxy'],
        beforeRuleFingerprint: fp2,
        afterRuleFingerprint: fp0,
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });

  it('accepts adjacent before+after anchors', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp1 = index[1].fingerprint;
    const fp0 = index[0].fingerprint;
    const result = await addRules(buildDetection(tempDir), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,adjacent-ok.example.invalid,Proxy'],
      beforeRuleFingerprint: fp1,
      afterRuleFingerprint: fp0,
      confirmed: false,
    });
    expect(result.status).toBe('PREVIEW');
  });

  it('rejects duplicate fingerprints in removeRules request', async () => {
    __test__.setCapabilities({ rulesRemove: true });
    const rules = [
      'DOMAIN-SUFFIX,prepend.example.invalid,Proxy',
      'DOMAIN,geoip.example.invalid,DIRECT',
      'MATCH,DIRECT',
    ];
    const index = buildRuleIndex(rules);
    const fp = index[0].fingerprint;
    await expect(
      removeRules(buildDetection(tempDir), {
        section: 'prepend',
        ruleFingerprints: [fp, fp],
        confirmed: false,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
  });
});

describe('P1-2: Capability flags single source of truth', () => {
  it('getV05BWriteCapabilities returns all 5 flags as false', async () => {
    const caps = getV05BWriteCapabilities();
    expect(caps).toEqual({
      profileMetadataWrite: false,
      mergeWrite: false,
      overrideWrite: false,
      rulesAdd: false,
      rulesRemove: false,
    });
  });

  it('flags are consistent between capabilities.ts and profile-write.ts', async () => {
    const { buildCapabilities } = await import('../src/capabilities.js');
    const caps = buildCapabilities(buildDetection(tempDir), null, null, false);
    const v05bFlags = getV05BWriteCapabilities();
    // Flags live under caps.features (spread via ...getV05BWriteCapabilities())
    expect(caps.features.profileMetadataWrite).toBe(v05bFlags.profileMetadataWrite);
    expect(caps.features.mergeWrite).toBe(v05bFlags.mergeWrite);
    expect(caps.features.overrideWrite).toBe(v05bFlags.overrideWrite);
    expect(caps.features.rulesAdd).toBe(v05bFlags.rulesAdd);
    expect(caps.features.rulesRemove).toBe(v05bFlags.rulesRemove);
  });
});

describe('P1-4: Non-Rules transaction does not use empty ruleset fingerprint', () => {
  it('updateMetadata nonce has rulesetFingerprint=null (not empty string)', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const preview = await updateProfileMetadata(buildDetection(tempDir), {
      uid: 'fixture-chain-active',
      patch: { name: 'P1-4 Test' },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    expect(preview.preview?.rulesetFingerprintBefore).toBeNull();
    expect(preview.preview?.rulesetFingerprintAfter).toBeNull();
  });

  it('addRules nonce has non-null rulesetFingerprint', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const preview = await addRules(buildDetection(tempDir), {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,p1-4-rules.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    expect(preview.preview?.rulesetFingerprintBefore).toBeTruthy();
    expect(preview.preview?.rulesetFingerprintAfter).toBeTruthy();
  });
});

// ============================================================
// 10. 第二轮 P0-2: 锁内 owner 路径漂移测试
// ============================================================

describe('第二轮 P0-2: Lock-inside owner path drift detection', () => {
  it('rejects when owner file mapping changed to another file with same content', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);
    // Create a copy of merge file with same content but different name
    const mergePath = resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml');
    const mergeCopyPath = resolve(tempDir, 'profiles', 'fixture-chain-merge-copy.yaml');
    const mergeContent = readFileSync(mergePath, 'utf-8');
    writeFileSync(mergeCopyPath, mergeContent);

    // Preview
    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Change owner item's file field to the copy (same content, different filename)
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    const modifiedItems = profilesParsed.items.map((i: VergeProfile) =>
      i.uid === 'fixture-chain-merge' ? { ...i, file: 'fixture-chain-merge-copy.yaml' } : i,
    );
    writeProfilesYamlToDisk(tempDir, { current: profilesParsed.current, items: modifiedItems });

    // Execute → must reject (chain fingerprint includes file field now)
    await expect(
      updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('rejects when owner item file field changed to different file', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);

    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Change owner item's file field to a different file
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    const modifiedItems = profilesParsed.items.map((i: VergeProfile) =>
      i.uid === 'fixture-chain-merge' ? { ...i, file: 'fixture-chain-rules.yaml' } : i,
    );
    writeProfilesYamlToDisk(tempDir, { current: profilesParsed.current, items: modifiedItems });

    await expect(
      updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('rejects when target profile option reference changed', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);

    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Change target profile's option.merge to a different UID
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    const modifiedItems = profilesParsed.items.map((i: VergeProfile) =>
      i.uid === 'fixture-chain-active'
        ? { ...i, option: { ...i.option!, merge: 'fixture-chain-rules' } }
        : i,
    );
    writeProfilesYamlToDisk(tempDir, { current: profilesParsed.current, items: modifiedItems });

    await expect(
      updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('rejects when active profile switched', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);

    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Switch active profile
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    writeProfilesYamlToDisk(tempDir, { current: 'fixture-remote-sub', items: profilesParsed.items });

    await expect(
      updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('rejects when remote profile updated time changed', async () => {
    __test__.setCapabilities({ profileMetadataWrite: true });
    const detection = buildDetection(tempDir);

    const preview = await updateProfileMetadata(detection, {
      uid: 'fixture-remote-sub',
      patch: { name: 'Updated Remote Name' },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Change remote profile's updated time
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    const modifiedItems = profilesParsed.items.map((i: VergeProfile) =>
      i.uid === 'fixture-remote-sub' ? { ...i, updated: 9999999999999 } : i,
    );
    writeProfilesYamlToDisk(tempDir, { current: profilesParsed.current, items: modifiedItems });

    await expect(
      updateProfileMetadata(detection, {
        uid: 'fixture-remote-sub',
        patch: { name: 'Updated Remote Name' },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('rejects when owner file becomes unreadable/missing', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);

    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    // Delete the merge owner file
    const mergePath = resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml');
    rmSync(mergePath, { force: true });

    // Execute → must reject (fail closed, not enter PREPARED or write)
    await expect(
      updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: ErrorCode.PROFILE_CHANGED_DURING_TRANSACTION });
  });

  it('target file unchanged after drift rejection', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const detection = buildDetection(tempDir);
    const mergePath = resolve(tempDir, 'profiles', 'fixture-chain-merge.yaml');
    const originalContent = readFileSync(mergePath, 'utf-8');

    const preview = await updateMerge(detection, {
      patch: { dns: { enable: false } },
      confirmed: false,
    });
    const nonce = preview.nonce!;

    // Switch active profile to cause drift
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const profilesParsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    writeProfilesYamlToDisk(tempDir, { current: 'fixture-remote-sub', items: profilesParsed.items });

    try {
      await updateMerge(detection, {
        patch: { dns: { enable: false } },
        confirmed: true,
        confirmNonce: nonce,
      });
      expect.fail('Should have thrown');
    } catch {
      // Expected
    }

    // Target file must be unchanged
    const afterContent = readFileSync(mergePath, 'utf-8');
    expect(afterContent).toBe(originalContent);
  });
});

// ============================================================
// 11. 第二轮 P0-3: 事务失败注入测试（模拟测试，非桌面真实写入验收）
// ============================================================

describe('第二轮 P0-3: TransactionStore/atomicWriteFile/snapshot restore 失败注入', () => {
  /** Helper: preview + execute addRules with fault injection */
  async function previewAndExecuteWithFault(
    faultFlags: Parameters<typeof __test__.setFaultInjection>[0],
  ): Promise<{ executePromise: Promise<unknown>; rulesPath: string; originalContent: string }> {
    __test__.setCapabilities({ rulesAdd: true });
    const detection = buildDetection(tempDir);
    const rulesPath = resolve(tempDir, 'profiles', 'fixture-chain-rules.yaml');
    const originalContent = readFileSync(rulesPath, 'utf-8');

    const preview = await addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,fault-test.example.invalid,Proxy'],
      confirmed: false,
    });
    expect(preview.status).toBe('PREVIEW');
    const nonce = preview.nonce!;

    __test__.setFaultInjection(faultFlags);
    const executePromise = addRules(detection, {
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,fault-test.example.invalid,Proxy'],
      confirmed: true,
      confirmNonce: nonce,
    });
    return { executePromise, rulesPath, originalContent };
  }

  it('PREPARED清单创建失败：目标文件字节不变', async () => {
    const { executePromise, rulesPath, originalContent } = await previewAndExecuteWithFault({
      transactionStoreSavePrepared: true,
    });

    await expect(executePromise).rejects.toMatchObject({ code: ErrorCode.TRANSACTION_FAILED });

    // Target file must be byte-for-byte unchanged
    const afterContent = readFileSync(rulesPath, 'utf-8');
    expect(afterContent).toBe(originalContent);
  });

  it('写入成功但PENDING_RESTART更新失败：原文件恢复且hash通过', async () => {
    const { executePromise, rulesPath, originalContent } = await previewAndExecuteWithFault({
      transactionStoreUpdatePending: true,
    });

    await expect(executePromise).rejects.toMatchObject({ code: ErrorCode.TRANSACTION_FAILED });

    // File must be restored to original (hash verification passes)
    const afterContent = readFileSync(rulesPath, 'utf-8');
    const afterHash = TransactionStore.contentHash(afterContent);
    const originalHash = TransactionStore.contentHash(originalContent);
    expect(afterHash).toBe(originalHash);
  });

  it('restore失败：snapshot和manifest均存在且可加载', async () => {
    const { executePromise } = await previewAndExecuteWithFault({
      atomicWriteFile: true,
      snapshotRestore: true,
    });

    // Should reject (writeErr is re-thrown)
    await expect(executePromise).rejects.toThrow();

    // Verify snapshot and manifest both exist and are loadable
    const store = new TransactionStore(tempDir);
    // Find the transaction manifest
    const pendingTxs = store.scanPending();
    expect(pendingTxs.length).toBeGreaterThanOrEqual(1);
    const record = pendingTxs[0];
    // Manifest must be in a blocking state (PREPARED or RECOVERY_REQUIRED)
    expect(['PREPARED', 'RECOVERY_REQUIRED']).toContain(record.state);
    // Snapshot file must exist
    expect(existsSync(record.snapshotPath)).toBe(true);
    // Snapshot must be loadable and hash-verified
    expect(store.verifySnapshotIntegrity(record)).toBe(true);
  });

  it('restore hash不匹配：不得cleanup', async () => {
    const { executePromise } = await previewAndExecuteWithFault({
      atomicWriteFile: true,
      snapshotRestoreHashMismatch: true,
    });

    // Should reject (writeErr is re-thrown)
    await expect(executePromise).rejects.toThrow();

    // Verify snapshot was NOT cleaned up
    const store = new TransactionStore(tempDir);
    const pendingTxs = store.scanPending();
    expect(pendingTxs.length).toBeGreaterThanOrEqual(1);
    const record = pendingTxs[0];
    // Manifest must be RECOVERY_REQUIRED (restore hash mismatch → RECOVERY_REQUIRED)
    expect(record.state).toBe('RECOVERY_REQUIRED');
    // Snapshot file must still exist (not cleaned up)
    expect(existsSync(record.snapshotPath)).toBe(true);
    // Snapshot must still be loadable
    expect(store.verifySnapshotIntegrity(record)).toBe(true);
  });

  it('manifest删除失败：保留snapshot和manifest并进入阻塞状态', async () => {
    const { executePromise, rulesPath, originalContent } = await previewAndExecuteWithFault({
      transactionStoreUpdatePending: true,
      manifestDelete: true,
    });

    await expect(executePromise).rejects.toMatchObject({ code: ErrorCode.TRANSACTION_FAILED });

    // The original owner was restored successfully.
    expect(readFileSync(rulesPath, 'utf-8')).toBe(originalContent);

    // Manifest deletion failed, therefore both recovery assets must remain.
    const store = new TransactionStore(tempDir);
    const pending = store.scanPending();
    expect(pending.length).toBeGreaterThanOrEqual(1);
    const record = pending[0];
    expect(['PREPARED', 'RECOVERY_REQUIRED']).toContain(record.state);
    expect(existsSync(record.snapshotPath)).toBe(true);
    expect(store.verifySnapshotIntegrity(record)).toBe(true);
  });
});

describe('targetProfileUid: inactive Profile targeting', () => {
  function addInactiveTargetProfile(): string {
    const profilesPath = resolve(tempDir, 'profiles.yaml');
    const parsed = yaml.parse(readFileSync(profilesPath, 'utf-8'));
    const active = parsed.items.find((item: VergeProfile) => item.uid === parsed.current);
    const uid = 'fixture-inactive-target';
    parsed.items.push({
      ...active,
      uid,
      name: 'Inactive Target',
      file: active.file,
    });
    writeProfilesYamlToDisk(tempDir, parsed);
    return uid;
  }

  it('previews Merge change for an inactive Profile without switching active Profile', async () => {
    __test__.setCapabilities({ mergeWrite: true });
    const targetProfileUid = addInactiveTargetProfile();
    const before = yaml.parse(readFileSync(resolve(tempDir, 'profiles.yaml'), 'utf-8'));

    const result = await updateMerge(buildDetection(tempDir), {
      targetProfileUid,
      patch: { dns: { enable: false } },
      confirmed: false,
    });

    expect(result.status).toBe('PREVIEW');
    expect(result.targetProfileUid).toBe(targetProfileUid);
    const after = yaml.parse(readFileSync(resolve(tempDir, 'profiles.yaml'), 'utf-8'));
    expect(after.current).toBe(before.current);
  });

  it('previews Rules change for an inactive Profile without switching active Profile', async () => {
    __test__.setCapabilities({ rulesAdd: true });
    const targetProfileUid = addInactiveTargetProfile();
    const before = yaml.parse(readFileSync(resolve(tempDir, 'profiles.yaml'), 'utf-8'));

    const result = await addRules(buildDetection(tempDir), {
      targetProfileUid,
      section: 'prepend',
      rules: ['DOMAIN-SUFFIX,inactive-target.example.invalid,DIRECT'],
      confirmed: false,
    });

    expect(result.status).toBe('PREVIEW');
    expect(result.targetProfileUid).toBe(targetProfileUid);
    const after = yaml.parse(readFileSync(resolve(tempDir, 'profiles.yaml'), 'utf-8'));
    expect(after.current).toBe(before.current);
  });
});
