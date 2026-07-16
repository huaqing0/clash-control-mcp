/**
 * Integration tests for v0.2-B runtime ops: provider refresh and connection close.
 *
 * Uses MockMihomoServer - never touches real Clash or network.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { MockMihomoServer, type MockServerConfig } from './mock-mihomo-server.js';
import { MihomoClient } from '../src/mihomo-client.js';
import {
  refreshProxyProvider,
  refreshRuleProvider,
  closeConnection,
  getProviderLock,
} from '../src/tools/runtime-ops.js';
import { ErrorCode, ClashControlMcpError } from '../src/errors.js';
import type { ClashControlConfig } from '../src/config.js';

describe('v0.2-B Runtime Ops Integration Tests', () => {
  let mockServer: MockMihomoServer;
  let client: MihomoClient;

  const baseConfig: MockServerConfig = {
    proxyGroups: {
      Proxy: { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01', 'JP-01'] },
    },
    proxies: {
      'HK-01': { name: 'HK-01', type: 'Shadowsocks' },
      'JP-01': { name: 'JP-01', type: 'Shadowsocks' },
    },
    delayResult: { delay: 100 },
    proxyProviders: {
      'provider-A': {
        name: 'provider-A',
        type: 'Proxy',
        vehicleType: 'HTTP',
        proxies: [
          { name: 'node-1', type: 'Shadowsocks' },
          { name: 'node-2', type: 'Shadowsocks' },
        ],
      },
      'provider-B': {
        name: 'provider-B',
        type: 'Proxy',
        vehicleType: 'HTTP',
        proxies: [
          { name: 'node-3', type: 'Shadowsocks' },
        ],
      },
    },
    ruleProviders: {
      'rules-A': {
        name: 'rules-A',
        type: 'Rule',
        vehicleType: 'HTTP',
        behavior: 'domain',
        ruleCount: 100,
      },
    },
    connections: [
      {
        id: 'conn-1',
        upload: 100,
        download: 200,
        start: '2024-01-01',
        chains: ['HK-01'],
        rule: 'DOMAIN',
        metadata: {
          network: 'tcp',
          type: 'http',
          sourceIP: '127.0.0.1',
          destinationIP: '1.2.3.4',
          sourcePort: '1234',
          destinationPort: '443',
          host: 'example.com',
        },
      },
      {
        id: 'conn-2',
        upload: 50,
        download: 100,
        start: '2024-01-01',
        chains: ['DIRECT'],
        rule: 'DIRECT',
        metadata: {
          network: 'tcp',
          type: 'http',
          sourceIP: '127.0.0.1',
          destinationIP: '5.6.7.8',
          sourcePort: '1235',
          destinationPort: '443',
          host: 'test.com',
        },
      },
    ],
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
    const fresh = JSON.parse(JSON.stringify(baseConfig));
    mockServer.updateConfig({
      ...fresh,
      refreshProxyProviderFailOn: undefined,
      refreshRuleProviderFailOn: undefined,
      closeConnectionFailOnId: undefined,
    });
    mockServer.clearRequests();
    const lock = getProviderLock();
    for (const g of lock.lockedGroupNames) {
      lock.release(g);
    }
  });

  // --- refresh_proxy_provider ---

  describe('refreshProxyProvider', () => {
    it('returns COMMITTED on successful refresh', async () => {
      const result = await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });

      expect(result.state).toBe('COMMITTED');
      expect(result.provider).toBe('provider-A');
      expect(result.verified).toBe(true);
      expect(result.previousProxyCount).toBe(2);
      expect(result.currentProxyCount).toBe(2);
    });

    it('uses official PUT /providers/proxies/:name endpoint', async () => {
      await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });

      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT' && r.path.includes('/providers/proxies/'));
      expect(puts.length).toBe(1);
      expect(puts[0].path).toBe('/providers/proxies/provider-A');
    });

    it('throws APPROVAL_REQUIRED when confirmed is not true', async () => {
      await expect(
        refreshProxyProvider(client, { name: 'provider-A', confirmed: false })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.APPROVAL_REQUIRED);

      // No PUT should have been sent
      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT');
      expect(puts.length).toBe(0);
    });

    it('throws PROVIDER_NOT_FOUND for non-existent provider', async () => {
      await expect(
        refreshProxyProvider(client, { name: 'nonexistent', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.PROVIDER_NOT_FOUND);
    });

    it('returns FAILED when refresh request fails', async () => {
      mockServer.updateConfig({ refreshProxyProviderFailOn: 'provider-A' });

      const result = await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });

      expect(result.state).toBe('FAILED');
      expect(result.verified).toBe(false);
      expect(result.error).toBeDefined();
    });

    it('throws TRANSACTION_BUSY when same provider is already locked', async () => {
      const lock = getProviderLock();
      lock.acquire('provider-A');

      await expect(
        refreshProxyProvider(client, { name: 'provider-A', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.TRANSACTION_BUSY);

      lock.release('provider-A');
    });

    it('allows refreshing different providers concurrently', async () => {
      const lock = getProviderLock();
      lock.acquire('provider-A');

      const result = await refreshProxyProvider(client, { name: 'provider-B', confirmed: true });
      expect(result.state).toBe('COMMITTED');

      lock.release('provider-A');
    });

    it('releases lock after success', async () => {
      await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });
      expect(getProviderLock().isLocked('provider-A')).toBe(false);
    });

    it('releases lock after failure', async () => {
      mockServer.updateConfig({ refreshProxyProviderFailOn: 'provider-A' });
      await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });
      expect(getProviderLock().isLocked('provider-A')).toBe(false);
    });

    it('returns UNVERIFIED when the provider exists but no refresh change is observable', async () => {
      const unchangedProvider = {
        name: 'provider-A', type: 'Proxy', vehicleType: 'HTTP', proxies: [], updatedAt: 'unchanged',
      };
      const noChangeClient = {
        getProxyProviders: async () => ({ providers: { 'provider-A': unchangedProvider } }),
        refreshProxyProvider: async () => {},
      } as unknown as MihomoClient;

      const result = await refreshProxyProvider(noChangeClient, { name: 'provider-A', confirmed: true });
      expect(result).toMatchObject({ state: 'UNVERIFIED', verified: false });
    });

    it('reconciles a timed-out refresh as COMMITTED when the refresh marker changed', async () => {
      let reads = 0;
      const timeoutClient = {
        getProxyProviders: async () => ({ providers: {
          'provider-A': {
            name: 'provider-A', type: 'Proxy', vehicleType: 'HTTP', proxies: [],
            updatedAt: reads++ === 0 ? 'before' : 'after',
          },
        } }),
        refreshProxyProvider: async () => {
          throw new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'timed out', true);
        },
      } as unknown as MihomoClient;

      const result = await refreshProxyProvider(timeoutClient, { name: 'provider-A', confirmed: true });
      expect(result).toMatchObject({ state: 'COMMITTED', verified: true, currentUpdatedAt: 'after' });
    });
  });

  // --- refresh_rule_provider ---

  describe('refreshRuleProvider', () => {
    it('returns COMMITTED on successful refresh', async () => {
      const result = await refreshRuleProvider(client, { name: 'rules-A', confirmed: true });

      expect(result.state).toBe('COMMITTED');
      expect(result.provider).toBe('rules-A');
      expect(result.verified).toBe(true);
      expect(result.previousRuleCount).toBe(100);
    });

    it('uses official PUT /providers/rules/:name endpoint', async () => {
      await refreshRuleProvider(client, { name: 'rules-A', confirmed: true });

      const puts = mockServer.recordedRequests.filter(r => r.method === 'PUT' && r.path.includes('/providers/rules/'));
      expect(puts.length).toBe(1);
      expect(puts[0].path).toBe('/providers/rules/rules-A');
    });

    it('throws APPROVAL_REQUIRED when confirmed is not true', async () => {
      await expect(
        refreshRuleProvider(client, { name: 'rules-A', confirmed: false })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.APPROVAL_REQUIRED);
    });

    it('throws PROVIDER_NOT_FOUND for non-existent rule provider', async () => {
      await expect(
        refreshRuleProvider(client, { name: 'nonexistent', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.PROVIDER_NOT_FOUND);
    });

    it('returns FAILED when refresh request fails', async () => {
      mockServer.updateConfig({ refreshRuleProviderFailOn: 'rules-A' });

      const result = await refreshRuleProvider(client, { name: 'rules-A', confirmed: true });

      expect(result.state).toBe('FAILED');
      expect(result.error).toBeDefined();
    });
  });

  // --- close_connection ---

  describe('closeConnection', () => {
    it('returns COMMITTED on successful close', async () => {
      const result = await closeConnection(client, { connectionId: 'conn-1', confirmed: true });

      expect(result.state).toBe('COMMITTED');
      expect(result.connectionId).toBe('conn-1');
      expect(result.verified).toBe(true);
    });

    it('uses DELETE /connections/:id endpoint', async () => {
      await closeConnection(client, { connectionId: 'conn-1', confirmed: true });

      const deletes = mockServer.recordedRequests.filter(r => r.method === 'DELETE');
      expect(deletes.length).toBe(1);
      expect(deletes[0].path).toBe('/connections/conn-1');
    });

    it('throws APPROVAL_REQUIRED when confirmed is not true', async () => {
      await expect(
        closeConnection(client, { connectionId: 'conn-1', confirmed: false })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.APPROVAL_REQUIRED);

      // No DELETE should have been sent
      const deletes = mockServer.recordedRequests.filter(r => r.method === 'DELETE');
      expect(deletes.length).toBe(0);
    });

    it('throws CONNECTION_NOT_FOUND before DELETE when connection does not exist', async () => {
      await expect(
        closeConnection(client, { connectionId: 'nonexistent', confirmed: true })
      ).rejects.toMatchObject({ code: ErrorCode.CONNECTION_NOT_FOUND });
      expect(mockServer.recordedRequests.some(request => request.method === 'DELETE')).toBe(false);
    });

    it('verifies connection is removed after close', async () => {
      // conn-1 exists initially
      const connsBefore = await client.getConnections();
      expect(connsBefore.connections.some(c => c.id === 'conn-1')).toBe(true);

      await closeConnection(client, { connectionId: 'conn-1', confirmed: true });

      // conn-1 should be gone
      const connsAfter = await client.getConnections();
      expect(connsAfter.connections.some(c => c.id === 'conn-1')).toBe(false);
    });

    it('throws when connectionId is empty', async () => {
      await expect(
        closeConnection(client, { connectionId: '', confirmed: true })
      ).rejects.toSatisfy((err: unknown) => err instanceof ClashControlMcpError && err.code === ErrorCode.CONNECTION_NOT_FOUND);
    });

    it('returns UNVERIFIED instead of COMMITTED when the verification read fails', async () => {
      let reads = 0;
      const readFailureClient = {
        getConnections: async () => {
          reads++;
          if (reads === 1) return { connections: [{ id: 'conn-1' }] };
          throw new Error('verification read failed');
        },
        closeConnection: async () => {},
      } as unknown as MihomoClient;

      const result = await closeConnection(readFailureClient, { connectionId: 'conn-1', confirmed: true });
      expect(result).toMatchObject({ state: 'UNVERIFIED', verified: false });
    });

    it('reconciles a timed-out DELETE as COMMITTED when the connection is absent', async () => {
      let reads = 0;
      const timeoutClient = {
        getConnections: async () => ({ connections: reads++ === 0 ? [{ id: 'conn-1' }] : [] }),
        closeConnection: async () => {
          throw new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'timed out', true);
        },
      } as unknown as MihomoClient;

      const result = await closeConnection(timeoutClient, { connectionId: 'conn-1', confirmed: true });
      expect(result).toMatchObject({ state: 'COMMITTED', verified: true });
    });
  });

  // --- Secret safety ---

  describe('secret safety', () => {
    it('provider refresh output does not contain secret', async () => {
      const result = await refreshProxyProvider(client, { name: 'provider-A', confirmed: true });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
      expect(json).not.toContain('Bearer');
    });

    it('connection close output does not contain secret', async () => {
      const result = await closeConnection(client, { connectionId: 'conn-2', confirmed: true });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
    });
  });
});
