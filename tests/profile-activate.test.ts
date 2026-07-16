import { beforeEach, describe, expect, it } from 'vitest';
import { activateProfile, __test__ } from '../src/tools/profile-activate.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import type { VergeAdapterClient } from '../src/verge-adapter-client.js';

const detection: VergeDetectionResult = {
  detected: true, appVersion: '2.5.1', mihomoVersion: null, executablePath: null,
  configRoot: '/tmp/test', isPortable: false,
  profilesYaml: { current: 'a', items: [
    { uid: 'a', type: 'local', file: 'a.yaml' },
    { uid: 'b', type: 'remote', file: 'b.yaml', url: 'https://example.invalid' },
  ] },
  activeProfile: { uid: 'a', type: 'local', file: 'a.yaml' }, activeProfilePath: null,
  vergeYamlPath: null, vergeYaml: null, generatedConfigPath: null, configYamlPath: null,
  clashCore: null, unixSocket: null, privilegedServiceInstalled: false, privilegedServiceName: null,
  hasMultipleInstallations: false, compatibility: 'tested', testedVersions: ['2.5.1'],
  minimumSupportedVersion: '2.0.0', notes: [],
};

function adapter(current = 'a'): VergeAdapterClient {
  let active = current;
  const leases = new Map<string, { previous: string; target: string }>();
  const items = [
    { uid: 'a', type: 'local', file: 'a.yaml' },
    { uid: 'b', type: 'remote', file: 'b.yaml', updated: 1 },
  ];
  return {
    listProfiles: async () => ({ ok: true, profiles: { current: active, items } }),
    activateProfile: async (uid: string) => {
      const previous = active;
      active = uid;
      const operationId = `op_${uid}_${Date.now()}`;
      leases.set(operationId, { previous, target: uid });
      return {
        ok: true,
        operationId,
        previousProfileUid: previous,
        targetProfileUid: uid,
        deadline: Date.now() + 30000,
        state: 'PENDING_COMMIT',
      };
    },
    commitOperation: async (operationId: string) => ({
      ok: true,
      operationId,
      state: 'COMMITTED',
    }),
    rollbackOperation: async (operationId: string) => {
      const lease = leases.get(operationId);
      if (lease) active = lease.previous;
      return { ok: true, operationId, state: 'ROLLED_BACK' };
    },
  } as unknown as VergeAdapterClient;
}

describe('profiles.activate', () => {
  beforeEach(() => __test__.reset());

  it('is fail-closed without an adapter', async () => {
    await expect(activateProfile(detection, null, { uid: 'b', confirmed: false })).resolves.toMatchObject({ status: 'BLOCKED' });
  });

  it('cross-profile activation requires a real post-switch health check', async () => {
    const client = adapter();
    const preview = await activateProfile(detection, client, { uid: 'b', confirmed: false });
    expect(preview).toMatchObject({ status: 'PREVIEW', networkMayChange: true, isSelfReactivation: false });
    const result = await activateProfile(detection, client, {
      uid: 'b', confirmed: true, confirmNonce: preview.nonce as string,
    });
    expect(result).toMatchObject({ status: 'BLOCKED', reason: 'POST_SWITCH_HEALTH_CHECK_REQUIRED' });
  });

  it('cross-profile activation commits after the post-switch health check passes', async () => {
    const client = adapter();
    const preview = await activateProfile(detection, client, { uid: 'b', confirmed: false });
    const result = await activateProfile(detection, client, {
      uid: 'b', confirmed: true, confirmNonce: preview.nonce as string,
    }, async () => ({ ok: true, controllerVersion: 'v1.19.25', proxyDelayMs: 42 }));
    expect(result).toMatchObject({
      status: 'ACTIVATED',
      previousProfileUid: 'a',
      currentProfileUid: 'b',
      committed: true,
      health: { ok: true, proxyDelayMs: 42 },
    });
  });

  it('cross-profile activation rolls back immediately when health verification fails', async () => {
    const client = adapter();
    const preview = await activateProfile(detection, client, { uid: 'b', confirmed: false });
    const result = await activateProfile(detection, client, {
      uid: 'b', confirmed: true, confirmNonce: preview.nonce as string,
    }, async () => ({ ok: false, error: 'proxy unreachable' }));
    expect(result).toMatchObject({
      status: 'ROLLED_BACK',
      previousProfileUid: 'a',
      currentProfileUid: 'a',
      committed: false,
      rollbackVerified: true,
    });
  });

  it('self-reactivation (same profile) succeeds with lease commit', async () => {
    const client = adapter();
    const preview = await activateProfile(detection, client, { uid: 'a', confirmed: false });
    expect(preview).toMatchObject({ status: 'PREVIEW', isSelfReactivation: true, networkMayChange: false });
    const result = await activateProfile(detection, client, {
      uid: 'a', confirmed: true, confirmNonce: preview.nonce as string,
    });
    expect(result).toMatchObject({ status: 'ACTIVATED', currentProfileUid: 'a', verified: true, committed: true });
  });

  it('rejects active-profile drift after preview', async () => {
    const previewClient = adapter('a');
    const preview = await activateProfile(detection, previewClient, { uid: 'b', confirmed: false });
    const drifted = adapter('b');
    await expect(activateProfile(detection, drifted, {
      uid: 'b', confirmed: true, confirmNonce: preview.nonce as string,
    })).rejects.toThrow(/changed after preview/);
  });
});
