/**
 * Integration tests for v0.2-A runtime control tools.
 *
 * Uses MockMihomoServer - never touches real Clash or network.
 *
 * Covers all review-required scenarios:
 * - PUT /proxies/:group (official endpoint) with method/path/body assertions
 * - COMMITTED / ROLLED_BACK / ROLLBACK_FAILED states
 * - Forced verification + forced rollback + rollback verification
 * - Lock acquired before reading previous
 * - confirmed parameter + APPROVAL_REQUIRED
 * - Delay target allowlist + input validation + total deadline
 * - Group lock: busy on same group, parallel on different groups
 * - Secret not in output
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { MockMihomoServer, type MockServerConfig } from './mock-mihomo-server.js';
import { MihomoClient } from '../src/mihomo-client.js';
import { testProxyDelay, selectProxy, getGroupLock, getDelayTargets } from '../src/tools/runtime-control.js';
import { ErrorCode, ClashControlMcpError } from '../src/errors.js';
import type { ClashControlConfig } from '../src/config.js';

describe('v0.2-A Runtime Control Integration Tests', () => {
  let mockServer: MockMihomoServer;
  let client: MihomoClient;

  const baseConfig: MockServerConfig = {
    proxyGroups: {
      Proxy: { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01', 'JP-01', 'US-01'] },
      Streaming: { name: 'Streaming', type: 'Selector', now: 'JP-01', all: ['HK-01', 'JP-01', 'US-01'] },
      Auto: { name: 'Auto', type: 'URLTest', now: 'JP-01', all: ['HK-01', 'JP-01'] },
    },
    proxies: {
      'HK-01': { name: 'HK-01', type: 'Shadowsocks', alive: true },
      'JP-01': { name: 'JP-01', type: 'Shadowsocks', alive: true },
      'US-01': { name: 'US-01', type: 'Shadowsocks', alive: true },
    },
    delayResult: { delay: 100 },
  };

  beforeAll(async () => {
    mockServer = new MockMihomoServer(JSON.parse(JSON.stringify(baseConfig)));
    await mockServer.start();
    const config: ClashControlConfig = {
      controllerUrl: mockServer.url,
      controllerSecret: 'test-secret',
      requestTimeoutMs: 5000,
      payload: { defaultLimit: 50, maxLimit: 200, summarizeByDefault: true },
    };
    client = new MihomoClient(config);
  });

  afterAll(async () => {
    await mockServer.stop();
  });

  beforeEach(() => {
    mockServer.updateConfig({
      ...JSON.parse(JSON.stringify(baseConfig)),
      selectVerifyFailOnProxy: undefined,
      selectFailOnGroup: undefined,
      delayFailOnProxy: undefined,
      rollbackVerifyFailOnGroup: undefined,
      selectResponseDelayMs: undefined,
    });
    mockServer.clearRequests();
    const lock = getGroupLock();
    for (const g of lock.lockedGroupNames) {
      lock.release(g);
    }
  });

  // --- testProxyDelay ---

  describe('testProxyDelay', () => {
    it('returns median delay from multiple samples', async () => {
      const result = await testProxyDelay(client, { proxy: 'HK-01', samples: 3 });
      expect(result.proxy).toBe('HK-01');
      expect(result.reachable).toBe(true);
      expect(result.samples).toHaveLength(3);
      expect(result.medianDelayMs).toBe(100);
    });

    it('reports unreachable when all samples fail', async () => {
      mockServer.updateConfig({ delayFailOnProxy: 'US-01' });
      const result = await testProxyDelay(client, { proxy: 'US-01', samples: 3 });
      expect(result.reachable).toBe(false);
      expect(result.medianDelayMs).toBeNull();
      expect(result.error).toBeDefined();
    });

    it('uses predefined target default', async () => {
      const result = await testProxyDelay(client, { proxy: 'HK-01', target: 'default' });
      expect(result.reachable).toBe(true);
    });

    it('uses google_204 target', async () => {
      const result = await testProxyDelay(client, { proxy: 'HK-01', target: 'google_204' });
      expect(result.reachable).toBe(true);
    });

    it('rejects unknown target', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', target: 'unknown' })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('does not reflect an unknown target value in errors', async () => {
      const sensitiveInput = 'test-secret';
      try {
        await testProxyDelay(client, { proxy: 'HK-01', target: sensitiveInput });
        throw new Error('expected validation error');
      } catch (err) {
        expect(err).toBeInstanceOf(ClashControlMcpError);
        expect(JSON.stringify(err)).not.toContain(sensitiveInput);
      }
    });

    it('rejects arbitrary URL (no url parameter exists)', async () => {
      // The API doesn't accept url at all - only target
      // Passing url would be ignored by TypeScript, but let's verify target is enforced
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', target: 'http://evil.com' } as never)
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('returns PROXY_NOT_FOUND for non-existent proxy', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'NonExistent' })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.PROXY_NOT_FOUND);
    });

    it('rejects NaN timeoutMs', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', timeoutMs: NaN })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects negative timeoutMs', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', timeoutMs: -100 })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects timeoutMs below 500', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', timeoutMs: 100 })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects fractional timeoutMs', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', timeoutMs: 500.5 })
      ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
    });

    it('rejects NaN samples', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', samples: NaN })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects negative samples', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', samples: -1 })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects samples > 10', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', samples: 100 })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.OPERATION_NOT_ALLOWED);
    });

    it('rejects fractional samples', async () => {
      await expect(
        testProxyDelay(client, { proxy: 'HK-01', samples: 1.5 })
      ).rejects.toMatchObject({ code: ErrorCode.OPERATION_NOT_ALLOWED });
    });

    it('cancels an in-flight delay request at the total tool deadline', async () => {
      const hangingClient = {
        getProxies: async () => ({ proxies: { 'HK-01': { name: 'HK-01', type: 'Shadowsocks' } } }),
        getProxyDelay: async (_proxy: string, _url: string, _timeout: number, signal?: AbortSignal) =>
          new Promise<never>((_resolve, reject) => {
            signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
          }),
      } as unknown as MihomoClient;
      const startedAt = Date.now();

      const result = await testProxyDelay(hangingClient, { proxy: 'HK-01', timeoutMs: 500, samples: 1 });

      expect(Date.now() - startedAt).toBeLessThan(3000);
      expect(result).toMatchObject({ status: 'PARTIAL', timedOut: true, completed: 0, total: 1 });
    });
  });

  // --- selectProxy ---

  describe('selectProxy', () => {
    it('returns COMMITTED on successful switch', async () => {
      const result = await selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true });

      expect(result.state).toBe('COMMITTED');
      expect(result.group).toBe('Proxy');
      expect(result.previous).toBe('HK-01');
      expect(result.requested).toBe('JP-01');
      expect(result.current).toBe('JP-01');
      expect(result.verified).toBe(true);
      expect(result.rollbackAttempted).toBe(false);
    });

    it('uses Adapter atomic persistence path even when runtime selection is already active', async () => {
      const calls: unknown[][] = [];
      const adapter = {
        selectProxyPersistent: async (...args: unknown[]) => {
          calls.push(args);
          return {
            ok: true,
            profileUid: 'profile-1',
            group: 'Proxy',
            previous: 'HK-01',
            requested: 'HK-01',
            runtimeState: 'HK-01',
            memoryState: 'HK-01',
            persistedState: 'HK-01',
            verified: true,
            guiRefreshEmitted: true,
            traySynced: true,
            autoCloseConnection: true,
            connectionsMatched: 0,
            connectionsClosed: 0,
          };
        },
      };

      const result = await selectProxy(
        client,
        { group: 'Proxy', proxy: 'HK-01', confirmed: true },
        adapter,
        'profile-1',
      );

      expect(calls).toEqual([['Proxy', 'HK-01', 'profile-1']]);
      expect(result).toMatchObject({
        state: 'COMMITTED',
        persistenceVerified: true,
        runtimeState: 'HK-01',
        memoryState: 'HK-01',
        persistedState: 'HK-01',
      });
      expect(mockServer.recordedRequests.filter((request) => request.method === 'PUT')).toHaveLength(0);
    });

    it('reconciles an applied PUT whose response times out as COMMITTED', async () => {
      mockServer.updateConfig({ selectResponseDelayMs: 300 });
      const shortTimeoutClient = new MihomoClient({
        controllerUrl: mockServer.url,
        controllerSecret: 'test-secret',
        requestTimeoutMs: 75,
        payload: { defaultLimit: 50, maxLimit: 200, summarizeByDefault: true },
      });

      const result = await selectProxy(shortTimeoutClient, { group: 'Proxy', proxy: 'JP-01', confirmed: true });

      expect(result).toMatchObject({ state: 'COMMITTED', current: 'JP-01', verified: true });
      expect(mockServer.currentProxy('Proxy')).toBe('JP-01');
    });

    it('uses official PUT /proxies/:group endpoint (not /name)', async () => {
      await selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true });

      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT');
      expect(puts.length).toBeGreaterThanOrEqual(1);
      // Path should be /proxies/Proxy, NOT /proxies/Proxy/name
      expect(puts[0].path).toBe('/proxies/Proxy');
      expect(puts[0].path).not.toContain('/name');
    });

    it('PUT body contains target proxy name', async () => {
      await selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true });

      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT');
      expect(puts[0].body).toBeDefined();
      const body = JSON.parse(puts[0].body!);
      expect(body.name).toBe('JP-01');
    });

    it('no-op when already selected returns COMMITTED', async () => {
      const result = await selectProxy(client, { group: 'Proxy', proxy: 'HK-01', confirmed: true });
      expect(result.state).toBe('COMMITTED');
      expect(result.verified).toBe(true);
      expect(result.rollbackAttempted).toBe(false);
      // Should NOT have sent a PUT
      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT');
      expect(puts.length).toBe(0);
    });

    it('returns ROLLED_BACK when verification fails', async () => {
      mockServer.updateConfig({ selectVerifyFailOnProxy: 'US-01' });

      const result = await selectProxy(client, { group: 'Proxy', proxy: 'US-01', confirmed: true });

      expect(result.state).toBe('ROLLED_BACK');
      expect(result.verified).toBe(false);
      expect(result.rollbackAttempted).toBe(true);
      expect(result.rollbackVerified).toBe(true);
      expect(result.current).toBe('HK-01'); // restored to previous
      expect(result.error?.code).toBe('RUNTIME_SWITCH_VERIFICATION_FAILED');
    });

    it('returns ROLLBACK_FAILED when rollback PUT succeeds but group.now not restored', async () => {
      // selectVerifyFailOnProxy prevents the switch from taking effect
      // rollbackVerifyFailOnGroup prevents the rollback from taking effect
      mockServer.updateConfig({
        selectVerifyFailOnProxy: 'US-01',
        rollbackVerifyFailOnGroup: 'Proxy',
      });

      const result = await selectProxy(client, { group: 'Proxy', proxy: 'US-01', confirmed: true });

      expect(result.state).toBe('ROLLBACK_FAILED');
      expect(result.verified).toBe(false);
      expect(result.rollbackAttempted).toBe(true);
      expect(result.rollbackVerified).toBe(false);
      expect(result.error?.code).toBe('ROLLBACK_FAILED');
    });

    it('throws GROUP_NOT_FOUND for non-existent group', async () => {
      await expect(
        selectProxy(client, { group: 'NonExistent', proxy: 'HK-01', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.GROUP_NOT_FOUND);
    });

    it('throws PROXY_NOT_SELECTABLE for non-Selector group', async () => {
      await expect(
        selectProxy(client, { group: 'Auto', proxy: 'HK-01', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.PROXY_NOT_SELECTABLE);
    });

    it('throws PROXY_NOT_IN_GROUP for proxy not in group', async () => {
      await expect(
        selectProxy(client, { group: 'Proxy', proxy: 'SG-01', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.PROXY_NOT_IN_GROUP);
    });

    it('throws APPROVAL_REQUIRED when confirmed is not true', async () => {
      await expect(
        selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: false })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.APPROVAL_REQUIRED);

      // No PUT should have been sent
      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT');
      expect(puts.length).toBe(0);
    });

    it('throws APPROVAL_REQUIRED when confirmed is missing', async () => {
      await expect(
        selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: undefined as never })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.APPROVAL_REQUIRED);
    });

    it('throws TRANSACTION_BUSY when same group is already locked', async () => {
      const lock = getGroupLock();
      lock.acquire('Proxy');

      await expect(
        selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.TRANSACTION_BUSY);

      lock.release('Proxy');
    });

    it('allows switching different groups concurrently', async () => {
      const lock = getGroupLock();
      lock.acquire('Proxy');

      const result = await selectProxy(client, { group: 'Streaming', proxy: 'US-01', confirmed: true });
      expect(result.state).toBe('COMMITTED');
      expect(result.requested).toBe('US-01');

      lock.release('Proxy');
    });

    it('releases lock after success', async () => {
      await selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true });
      expect(getGroupLock().isLocked('Proxy')).toBe(false);
    });

    it('releases lock after ROLLED_BACK', async () => {
      mockServer.updateConfig({ selectVerifyFailOnProxy: 'US-01' });
      await selectProxy(client, { group: 'Proxy', proxy: 'US-01', confirmed: true });
      expect(getGroupLock().isLocked('Proxy')).toBe(false);
    });

    it('releases lock after ROLLBACK_FAILED', async () => {
      mockServer.updateConfig({
        selectVerifyFailOnProxy: 'US-01',
        rollbackVerifyFailOnGroup: 'Proxy',
      });
      await selectProxy(client, { group: 'Proxy', proxy: 'US-01', confirmed: true });
      expect(getGroupLock().isLocked('Proxy')).toBe(false);
    });

    it('releases lock after error (GROUP_NOT_FOUND)', async () => {
      try {
        await selectProxy(client, { group: 'NonExistent', proxy: 'HK-01', confirmed: true });
      } catch {
        // expected
      }
      expect(getGroupLock().isLocked('NonExistent')).toBe(false);
    });
  });

  // --- Group Lock ---

  describe('GroupLock', () => {
    it('acquire and release', () => {
      const lock = getGroupLock();
      lock.acquire('TestGroup');
      expect(lock.isLocked('TestGroup')).toBe(true);
      lock.release('TestGroup');
      expect(lock.isLocked('TestGroup')).toBe(false);
    });

    it('throws TRANSACTION_BUSY when already locked', () => {
      const lock = getGroupLock();
      lock.acquire('TestGroup');
      expect(() => lock.acquire('TestGroup')).toThrow(ClashControlMcpError);
      lock.release('TestGroup');
    });

    it('withLock releases on error', async () => {
      const lock = getGroupLock();
      await expect(
        lock.withLock('TestGroup', async () => { throw new Error('test'); })
      ).rejects.toThrow('test');
      expect(lock.isLocked('TestGroup')).toBe(false);
    });
  });

  // --- Secret safety ---

  describe('secret safety', () => {
    it('MCP output does not contain test secret', async () => {
      const result = await selectProxy(client, { group: 'Proxy', proxy: 'JP-01', confirmed: true });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
      expect(json).not.toContain('Bearer');
    });

    it('delay test output does not contain secret', async () => {
      const result = await testProxyDelay(client, { proxy: 'HK-01', samples: 1 });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
    });
  });
});
