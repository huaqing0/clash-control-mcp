import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer, type Server } from 'node:net';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]),
}));

vi.mock('node:child_process', () => ({
  execFile: vi.fn((
    _command: string,
    _args: string[],
    _options: unknown,
    callback: (error: Error | null, stdout: string) => void,
  ) => callback(null, '   gateway: 192.0.2.1\n')),
}));

vi.mock('node:os', async (importOriginal) => {
  const original = await importOriginal<typeof import('node:os')>();
  return { ...original, platform: () => 'darwin' };
});

import { runHealthChecks } from '../src/health-check.js';
import type { MihomoClient } from '../src/mihomo-client.js';

let server: Server | null = null;
afterEach(async () => {
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  server = null;
});

describe('production health probes', () => {
  it('reports real probe success instead of hard-coded unimplemented failures', async () => {
    server = createServer();
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('test port unavailable');

    const client = {
      getVersion: async () => ({ version: 'test' }),
      getProxies: async () => ({ proxies: { GLOBAL: { type: 'Selector' } } }),
      getConfigs: async () => ({ mode: 'rule', 'mixed-port': address.port }),
      getProxyDelay: async () => ({ delay: 42 }),
    } as unknown as MihomoClient;

    const result = await runHealthChecks(client, {
      requireNetworkChecks: true,
      vergeGuiSyncVerified: true,
    });

    expect(result.healthy).toBe(true);
    expect(result.state).toBe('HEALTHY');
    expect(result.checks.filter((check) => check.status === 'unhealthy')).toEqual([]);
    expect(result.checks.find((check) => check.name === 'dns_resolution')?.status).toBe('healthy');
    expect(result.checks.find((check) => check.name === 'default_gateway')?.status).toBe('healthy');
    expect(result.checks.find((check) => check.name === 'allowlisted_test_url')?.status).toBe('healthy');
    expect(result.checks.find((check) => check.name === 'verge_gui_sync')?.status).toBe('healthy');
  });

  it('fails closed when authenticated GUI synchronization evidence is missing', async () => {
    server = createServer();
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('test port unavailable');
    const client = {
      getVersion: async () => ({ version: 'test' }),
      getProxies: async () => ({ proxies: { GLOBAL: { type: 'Selector' } } }),
      getConfigs: async () => ({ mode: 'rule', 'mixed-port': address.port }),
      getProxyDelay: async () => ({ delay: 42 }),
    } as unknown as MihomoClient;

    const result = await runHealthChecks(client, { requireNetworkChecks: true });

    expect(result.healthy).toBe(false);
    expect(result.checks.find((check) => check.name === 'verge_gui_sync')?.status).toBe('unhealthy');
  });
});
