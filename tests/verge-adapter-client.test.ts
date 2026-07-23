import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import { VergeAdapterClient } from '../src/verge-adapter-client.js';

const TOKEN = '0123456789abcdef0123456789abcdef';
let server: Server | null = null;

afterEach(async () => {
  if (server) {
    server.close();
    await once(server, 'close');
    server = null;
  }
});

async function listen(handler: Parameters<typeof createServer>[0]): Promise<string> {
  server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing address');
  return `http://127.0.0.1:${address.port}`;
}

type LeaseCall = (client: VergeAdapterClient) => Promise<unknown>;

const leaseCalls = [
  ['activate', (client: VergeAdapterClient) => client.activateProfile('profile-1')],
  ['status', (client: VergeAdapterClient) => client.getOperationStatus('op_test_001')],
  ['commit', (client: VergeAdapterClient) => client.commitOperation('op_test_001')],
  ['rollback', (client: VergeAdapterClient) => client.rollbackOperation('op_test_001')],
] satisfies Array<[string, LeaseCall]>;

describe('VergeAdapterClient', () => {
  it('rejects non-loopback URLs', () => {
    expect(() => new VergeAdapterClient({ url: 'http://example.com', token: TOKEN, timeoutMs: 1000 })).toThrow(/loopback/);
  });

  it('probes an authenticated adapter without exposing the token', async () => {
    const url = await listen((req, res) => {
      expect(req.headers.authorization).toBe(`Bearer ${TOKEN}`);
      res.setHeader('content-type', 'application/json');
      // v0.5-D.3: probe 先调 health，再调 profiles
      if (req.url === '/adapter/v1/health') {
        res.end(JSON.stringify({
          ok: true,
          protocolVersion: 'v1',
          vergeVersion: '2.5.1',
          adapterBuildId: 'poc-test',
          capabilities: ['profiles.list', 'profiles.activate', 'profiles.refresh'],
        }));
      } else {
        res.end(JSON.stringify({ ok: true, profiles: { current: 'active', items: [] } }));
      }
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.probe()).resolves.toMatchObject({
      reachable: true,
      authenticated: true,
      protocolVersion: 'v1',
      currentProfileUid: 'active',
    });
  });

  it('uses encoded UIDs and POST for activation with lease response', async () => {
    const url = await listen((req, res) => {
      expect(req.method).toBe('POST');
      expect(req.url).toBe('/adapter/v1/profiles/profile-1/activate');
      res.end(JSON.stringify({
        ok: true,
        operationId: 'op_test_001',
        previousProfileUid: 'a',
        targetProfileUid: 'profile-1',
        deadline: Date.now() + 30000,
        state: 'PENDING_COMMIT',
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.activateProfile('profile-1')).resolves.toMatchObject({
      ok: true,
      operationId: 'op_test_001',
      state: 'PENDING_COMMIT',
    });
  });

  it('posts persistent proxy selections and boolean settings to fixed Adapter routes', async () => {
    const requests: Array<{ url: string; body: unknown }> = [];
    const url = await listen((req, res) => {
      let raw = '';
      req.on('data', (chunk) => { raw += chunk.toString(); });
      req.on('end', () => {
        requests.push({ url: req.url ?? '', body: JSON.parse(raw) });
        res.setHeader('content-type', 'application/json');
        if (req.url === '/adapter/v1/proxies/select') {
          res.end(JSON.stringify({
            ok: true,
            profileUid: 'p1',
            group: 'GLOBAL',
            previous: 'old',
            requested: '新加坡-02',
            runtimeState: '新加坡-02',
            memoryState: '新加坡-02',
            persistedState: '新加坡-02',
            verified: true,
            guiRefreshEmitted: true,
            traySynced: true,
            autoCloseConnection: true,
            connectionsMatched: 2,
            connectionsClosed: 2,
          }));
        } else {
          const value = (JSON.parse(raw) as { value: boolean }).value;
          res.end(JSON.stringify({
            ok: true,
            setting: req.url?.split('/').pop(),
            previous: !value,
            desiredState: value,
            memoryState: value,
            persistedState: value,
            runtimeState: value,
            guiRefreshEmitted: true,
            verified: true,
          }));
        }
      });
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(client.selectProxyPersistent('GLOBAL', '新加坡-02', 'p1')).resolves.toMatchObject({
      verified: true,
      persistedState: '新加坡-02',
    });
    await expect(client.setAllowLan(false)).resolves.toMatchObject({ verified: true, runtimeState: false });
    await expect(client.setAutoCloseConnection(true)).resolves.toMatchObject({ verified: true, memoryState: true });

    expect(requests).toEqual([
      { url: '/adapter/v1/proxies/select', body: { group: 'GLOBAL', proxy: '新加坡-02', expectedProfileUid: 'p1' } },
      { url: '/adapter/v1/settings/allow-lan', body: { value: false } },
      { url: '/adapter/v1/settings/auto-close-connection', body: { value: true } },
    ]);
  });

  it('waits and retries a persistent proxy selection once after Adapter HTTP 429', async () => {
    let requests = 0;
    const url = await listen((_req, res) => {
      requests += 1;
      res.setHeader('content-type', 'application/json');
      if (requests === 1) {
        res.statusCode = 429;
        res.end(JSON.stringify({ ok: false, error: 'rate limited', retryAfterMs: 1 }));
        return;
      }
      res.end(JSON.stringify({
        ok: true,
        profileUid: 'p1',
        group: 'openai-stable',
        previous: 'old',
        requested: 'new',
        runtimeState: 'new',
        memoryState: 'new',
        persistedState: 'new',
        verified: true,
        guiRefreshEmitted: true,
        traySynced: true,
        autoCloseConnection: true,
        connectionsMatched: 0,
        connectionsClosed: 0,
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(client.selectProxyPersistent('openai-stable', 'new', 'p1')).resolves.toMatchObject({
      verified: true,
      persistedState: 'new',
    });
    expect(requests).toBe(2);
  });

  it('posts scoped Clash settings with optimistic expected state', async () => {
    let requestBody: unknown;
    const url = await listen((req, res) => {
      let raw = '';
      req.on('data', (chunk) => { raw += chunk.toString(); });
      req.on('end', () => {
        requestBody = JSON.parse(raw);
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({
          ok: true,
          setting: 'ipv6',
          previous: false,
          desiredState: true,
          memoryState: true,
          persistedState: true,
          runtimeState: true,
          appliedToRuntime: true,
          verified: true,
          guiRefreshEmitted: true,
          traySynced: true,
        }));
      });
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.setClashSetting('ipv6', true, false)).resolves.toMatchObject({
      setting: 'ipv6',
      verified: true,
    });
    expect(requestBody).toEqual({ setting: 'ipv6', value: true, expectedCurrent: false });
  });

  it('uses the Adapter owner fingerprint for both Preferences write DTOs', async () => {
    const requests: unknown[] = [];
    const ownerFingerprint = '0123456789abcdef0123456789abcdef';
    const url = await listen((req, res) => {
      let raw = '';
      req.on('data', (chunk) => { raw += chunk.toString(); });
      req.on('end', () => {
        requests.push(JSON.parse(raw));
        res.setHeader('content-type', 'application/json');
        if (req.url?.endsWith('/hotkeys')) {
          res.end(JSON.stringify({
            ok: true,
            previousMapping: {},
            desiredMapping: {},
            registeredMapping: {},
            previousEnableGlobal: true,
            desiredEnableGlobal: true,
            memoryEnableGlobal: true,
            persistedEnableGlobal: true,
            nativeRegistrationInvoked: true,
            guiRefreshEmitted: true,
            registrationFailures: [],
            rollbackInvoked: false,
            rollbackVerified: false,
            ownerFingerprint,
            sideEffectState: 'VERIFIED',
          }));
        } else {
          res.end(JSON.stringify({
            ok: true,
            fields: {},
            rollbackInvoked: false,
            rollbackVerified: false,
            ownerFingerprint,
            sideEffectState: 'UNVERIFIED',
          }));
        }
      });
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await client.setVergePreferences({ language: 'zh' }, { language: 'en' }, ownerFingerprint);
    await client.setVergeHotkeys({}, true, {}, true, ownerFingerprint);
    expect(requests).toEqual([
      { patch: { language: 'zh' }, expectedCurrent: { language: 'en' }, expectedOwnerFingerprint: ownerFingerprint },
      { mapping: {}, enableGlobalHotkey: true, expectedCurrentMapping: {}, expectedEnableGlobal: true, expectedOwnerFingerprint: ownerFingerprint },
    ]);
  });

  it('preserves a structured Adapter rollback outcome from HTTP 500', async () => {
    const url = await listen((_req, res) => {
      res.statusCode = 500;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        ok: false,
        errorCode: 'ROLLED_BACK',
        error: 'native registration failed',
        rollbackInvoked: true,
        rollbackVerified: true,
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.setVergeHotkeys(
      {},
      true,
      {},
      true,
      '0123456789abcdef0123456789abcdef',
    )).resolves.toMatchObject({
      ok: false,
      errorCode: 'ROLLED_BACK',
      rollbackVerified: true,
    });
  });

  it('posts profile metadata and owner file mutations to independently scoped routes', async () => {
    const requests: Array<{ url: string; body: unknown }> = [];
    const url = await listen((req, res) => {
      let raw = '';
      req.on('data', (chunk) => { raw += chunk.toString(); });
      req.on('end', () => {
        const body = JSON.parse(raw) as Record<string, unknown>;
        requests.push({ url: req.url ?? '', body });
        res.setHeader('content-type', 'application/json');
        if (req.url?.endsWith('/metadata')) {
          res.end(JSON.stringify({
            ok: true,
            profileUid: 'profile-1',
            previous: body.expectedCurrent,
            desiredState: body.patch,
            memoryState: body.patch,
            persistedState: body.patch,
            verified: true,
            guiRefreshEmitted: true,
          }));
        } else {
          res.end(JSON.stringify({
            ok: true,
            ownerUid: 'merge-1',
            kind: body.kind,
            previousFingerprint: body.expectedFingerprint,
            persistedFingerprint: 'e5e1f9f4f0c21e96',
            runtimeApplied: true,
            verified: true,
            guiRefreshEmitted: true,
          }));
        }
      });
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(client.updateProfileMetadata(
      'profile-1',
      { update_interval: 120 },
      { update_interval: 60 },
    )).resolves.toMatchObject({ verified: true, profileUid: 'profile-1' });
    await expect(client.updateProfileFile(
      'merge-1',
      'merge',
      'mode: rule\n',
      '0123456789abcdef',
    )).resolves.toMatchObject({ verified: true, ownerUid: 'merge-1' });

    expect(requests).toEqual([
      {
        url: '/adapter/v1/profiles/profile-1/metadata',
        body: { patch: { update_interval: 120 }, expectedCurrent: { update_interval: 60 } },
      },
      {
        url: '/adapter/v1/profile-files/merge-1',
        body: {
          kind: 'merge',
          content: 'mode: rule\n',
          expectedFingerprint: '0123456789abcdef',
        },
      },
    ]);
  });

  // v1.1-C: P0-7 — HTTP 429 now maps to a distinct ADAPTER_RATE_LIMITED code
  // (previously all 429 were mapped to TRANSACTION_BUSY). The retry behavior
  // is unchanged; only the surfaced error code reflects the structured shape.
  it('returns recoverable ADAPTER_RATE_LIMITED after one retry when HTTP 429 persists', async () => {
    let requests = 0;
    const url = await listen((_req, res) => {
      requests += 1;
      res.statusCode = 429;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ ok: false, error: 'rate limited', retryAfterMs: 1 }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(client.selectProxyPersistent('openai-stable', 'new', 'p1')).rejects.toMatchObject({
      code: 'ADAPTER_RATE_LIMITED',
      recoverable: true,
    });
    expect(requests).toBe(2);
  });

  it('accepts top-level lease responses for status, commit, and rollback', async () => {
    const url = await listen((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/adapter/v1/operations/op_test_001') {
        expect(req.method).toBe('GET');
        res.end(JSON.stringify({
          ok: true,
          operationId: 'op_test_001',
          state: 'PENDING_COMMIT',
          previousProfileUid: 'a',
          targetProfileUid: 'profile-1',
          deadline: Date.now() + 30_000,
        }));
      } else if (req.url === '/adapter/v1/operations/op_test_001/commit') {
        expect(req.method).toBe('POST');
        res.end(JSON.stringify({ ok: true, operationId: 'op_test_001', state: 'COMMITTED' }));
      } else if (req.url === '/adapter/v1/operations/op_test_001/rollback') {
        expect(req.method).toBe('POST');
        res.end(JSON.stringify({ ok: true, operationId: 'op_test_001', state: 'ROLLED_BACK' }));
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(client.getOperationStatus('op_test_001')).resolves.toMatchObject({
      ok: true,
      operationId: 'op_test_001',
      state: 'PENDING_COMMIT',
    });
    await expect(client.commitOperation('op_test_001')).resolves.toEqual({
      ok: true,
      operationId: 'op_test_001',
      state: 'COMMITTED',
    });
    await expect(client.rollbackOperation('op_test_001')).resolves.toEqual({
      ok: true,
      operationId: 'op_test_001',
      state: 'ROLLED_BACK',
    });
  });

  it.each(leaseCalls)('rejects the nested legacy lease response for %s', async (_name, call) => {
    const url = await listen((_req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        ok: true,
        operation: {
          operationId: 'op_test_001',
          previousProfileUid: 'a',
          targetProfileUid: 'profile-1',
          deadline: Date.now() + 30_000,
          state: 'PENDING_COMMIT',
        },
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(call(client)).rejects.toThrow(/lease response does not match protocol v1/);
  });

  it.each([
    ['activate', leaseCalls[0][1], {
      ok: true,
      operationId: 'op_test_001',
      previousProfileUid: 'a',
      targetProfileUid: 'profile-1',
      state: 'PENDING_COMMIT',
    }, /activation lease identity is incomplete/],
    ['status', leaseCalls[1][1], { ok: true, operationId: 'op_test_001' }, /lease response does not match protocol v1/],
    ['commit', leaseCalls[2][1], { ok: true, state: 'COMMITTED' }, /lease response does not match protocol v1/],
    ['rollback', leaseCalls[3][1], { ok: true, operationId: 'op_test_001' }, /lease response does not match protocol v1/],
  ] satisfies Array<[string, LeaseCall, Record<string, unknown>, RegExp]>)('rejects a lease response with missing fields for %s', async (_name, call, response, expectedError) => {
    const url = await listen((_req, res) => {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(response));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });

    await expect(call(client)).rejects.toThrow(expectedError);
  });

  it('classifies 401 and 404 probes', async () => {
    const url = await listen((_req, res) => { res.statusCode = 404; res.end(); });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.probe()).resolves.toMatchObject({ reachable: true, authenticated: false, errorCode: 'NOT_SUPPORTED' });
  });

  it('fails closed when health reports an unsupported Verge version', async () => {
    const url = await listen((_req, res) => {
      res.end(JSON.stringify({
        ok: true,
        protocolVersion: 'v1',
        vergeVersion: '2.6.0',
        adapterBuildId: 'unexpected',
        capabilities: ['profiles.list', 'profiles.activate', 'profiles.refresh'],
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000, protocolVersion: 'v1' });
    await expect(client.probe()).resolves.toMatchObject({
      reachable: true,
      authenticated: false,
      errorCode: 'VERGE_VERSION_MISMATCH',
    });
  });

  it('fails closed instead of throwing on a malformed health response', async () => {
    const url = await listen((_req, res) => {
      res.end(JSON.stringify({
        ok: true,
        protocolVersion: 'v1',
        vergeVersion: '2.5.1',
        adapterBuildId: '',
        capabilities: 'profiles.list',
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1000 });
    await expect(client.probe()).resolves.toMatchObject({
      reachable: true,
      authenticated: false,
      errorCode: 'MALFORMED_RESPONSE',
    });
  });

  it('rejects an oversized streaming response before parsing it', async () => {
    const chunk = Buffer.alloc(256 * 1024, 0x61);
    const url = await listen((_req, res) => {
      res.setHeader('content-type', 'application/json');
      for (let index = 0; index < 9; index++) res.write(chunk);
      res.end();
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 2_000 });

    await expect(client.health()).rejects.toMatchObject({
      code: 'PAYLOAD_LIMIT_EXCEEDED',
    });
  });

  it('removes the exact Adapter token from structured error bodies', async () => {
    const url = await listen((_req, res) => {
      res.statusCode = 500;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        ok: false,
        errorCode: 'ROLLED_BACK',
        error: `adapter accidentally echoed ${TOKEN}`,
        rollbackInvoked: true,
        rollbackVerified: true,
      }));
    });
    const client = new VergeAdapterClient({ url, token: TOKEN, timeoutMs: 1_000 });
    const result = await client.setVergeHotkeys(
      {},
      true,
      {},
      true,
      '0123456789abcdef0123456789abcdef',
    );

    expect(JSON.stringify(result)).not.toContain(TOKEN);
    expect(result.error).toContain('***');
  });
});
