import { describe, expect, it } from 'vitest';
import type { MihomoClient } from '../src/mihomo-client.js';
import { getProxyGroup } from '../src/tools/proxies.js';

describe('proxy group detail tool', () => {
  it('returns safe candidate details for an existing group', async () => {
    const client = {
      getProxies: async () => ({ proxies: {
        GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'node-a', all: ['node-a'] },
        'node-a': { name: 'node-a', type: 'Hysteria2', alive: true, server: 'secret.example' },
      } }),
    } as unknown as MihomoClient;

    const result = await getProxyGroup(client, 'GLOBAL');
    expect(result).toMatchObject({ total: 1, returned: 1 });
    expect(JSON.stringify(result)).not.toContain('secret.example');
  });

  it('rejects a missing group instead of returning a successful unknown summary', async () => {
    const client = {
      getProxies: async () => ({ proxies: {} }),
    } as unknown as MihomoClient;

    await expect(getProxyGroup(client, 'missing')).rejects.toMatchObject({
      code: 'GROUP_NOT_FOUND',
      recoverable: false,
    });
  });
});
