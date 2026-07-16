import { describe, expect, it } from 'vitest';
import type { MihomoClient } from '../src/mihomo-client.js';
import { listConnections, listProxyProviders, listRuleProviders } from '../src/tools/runtime-ops.js';

describe('runtime discovery tools', () => {
  it('lists proxy Provider names without subscription metadata or proxy credentials', async () => {
    const client = {
      getProxyProviders: async () => ({
        providers: {
          Subscription: {
            name: 'Subscription', type: 'Proxy', vehicleType: 'HTTP', updatedAt: 'now',
            subscriptionInfo: { url: 'https://secret.example/sub?token=secret' },
            proxies: [
              { name: 'node-a', type: 'Hysteria2', alive: true, server: 'secret.example' },
              { name: 'node-b', type: 'AnyTLS', alive: false, password: 'secret' },
            ],
          },
        },
      }),
    } as unknown as MihomoClient;

    const result = await listProxyProviders(client);
    expect(result.items).toEqual([{
      name: 'Subscription', type: 'Proxy', vehicleType: 'HTTP', refreshable: true, proxyCount: 2, aliveCount: 1, updatedAt: 'now',
    }]);
    expect(JSON.stringify(result)).not.toContain('secret.example');
    expect(JSON.stringify(result)).not.toContain('password');
  });

  it('lists and filters rule Provider summaries', async () => {
    const client = {
      getRuleProviders: async () => ({ providers: {
        ads: { name: 'ads', type: 'Rule', vehicleType: 'HTTP', behavior: 'Domain', ruleCount: 42, updatedAt: 'now' },
        local: { name: 'local', type: 'Rule', vehicleType: 'File', behavior: 'Classical', ruleCount: 3 },
      } }),
    } as unknown as MihomoClient;

    const result = await listRuleProviders(client, { filter: 'domain' });
    expect(result.total).toBe(1);
    expect(result.items[0]).toMatchObject({ name: 'ads', ruleCount: 42 });
  });

  it('lists connection IDs while redacting local paths and omitting source addresses', async () => {
    const client = {
      getConnections: async () => ({ downloadTotal: 2, uploadTotal: 1, connections: [{
        id: 'connection-1', upload: 1, download: 2, start: 'now', chains: ['node-a'], rule: 'MATCH',
        metadata: {
          network: 'tcp', type: 'http', sourceIP: '192.168.1.10', destinationIP: '1.1.1.1',
          sourcePort: '1234', destinationPort: '443', host: 'example.com', processPath: '/Users/alice/private/app',
        },
      }] }),
    } as unknown as MihomoClient;

    const result = await listConnections(client);
    expect(result.items[0]).toMatchObject({ id: 'connection-1', host: 'example.com', network: 'tcp' });
    expect(JSON.stringify(result)).not.toContain('192.168.1.10');
    expect(JSON.stringify(result)).not.toContain('/Users/alice');
  });
});
