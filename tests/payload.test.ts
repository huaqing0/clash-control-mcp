import { describe, it, expect } from 'vitest';
import { summarizeProxyGroups, summarizeConnections, getProxyGroupDetail, paginateConnections } from '../src/payload.js';
import type { MihomoProxiesResponse, MihomoConnectionsResponse } from '../src/mihomo/types.js';

describe('payload', () => {
  describe('summarizeProxyGroups', () => {
    it('summarizes policy groups', () => {
      const data: MihomoProxiesResponse = {
        proxies: {
          GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'HK-01', all: ['HK-01', 'JP-01', 'US-01'] },
          Auto: { name: 'Auto', type: 'URLTest', now: 'JP-01', all: ['HK-01', 'JP-01'] },
          Direct: { name: 'Direct', type: 'Direct' },
          'HK-01': { name: 'HK-01', type: 'Shadowsocks' },
        },
      };
      const result = summarizeProxyGroups(data);
      expect(result).toHaveLength(2);
      expect(result[0].name).toBe('GLOBAL');
      expect(result[0].type).toBe('Selector');
      expect(result[0].current).toBe('HK-01');
      expect(result[0].candidateCount).toBe(3);
    });

    it('returns empty for no groups', () => {
      const data: MihomoProxiesResponse = { proxies: { Direct: { name: 'Direct', type: 'Direct' } } };
      const result = summarizeProxyGroups(data);
      expect(result).toHaveLength(0);
    });
  });

  describe('getProxyGroupDetail', () => {
    it('returns paginated candidates', () => {
      const all = Array.from({ length: 10 }, (_, i) => `proxy-${i}`);
      const data: MihomoProxiesResponse = {
        proxies: {
          GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'proxy-0', all },
          ...Object.fromEntries(all.map((n) => [n, { name: n, type: 'Shadowsocks' }])),
        },
      };
      const result = getProxyGroupDetail(data, 'GLOBAL', { limit: 3 });
      expect(result).toHaveProperty('total', 10);
      expect(result).toHaveProperty('returned', 3);
      expect(result).toHaveProperty('nextCursor');
    });

    it('applies filter', () => {
      const data: MihomoProxiesResponse = {
        proxies: {
          GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'HK-01', all: ['HK-01', 'JP-01', 'US-01'] },
          'HK-01': { name: 'HK-01', type: 'Shadowsocks' },
          'JP-01': { name: 'JP-01', type: 'Shadowsocks' },
          'US-01': { name: 'US-01', type: 'Shadowsocks' },
        },
      };
      const result = getProxyGroupDetail(data, 'GLOBAL', { filter: 'HK' });
      expect(result).toHaveProperty('total', 1);
    });
  });

  describe('summarizeConnections', () => {
    it('summarizes connections with top domains', () => {
      const data: MihomoConnectionsResponse = {
        downloadTotal: 1000,
        uploadTotal: 500,
        connections: [
          { id: '1', upload: 100, download: 200, start: '2024-01-01', chains: ['HK-01', 'GLOBAL'], rule: 'Domain', metadata: { network: 'tcp', type: 'http', sourceIP: '127.0.0.1', destinationIP: '1.2.3.4', sourcePort: '1234', destinationPort: '443', host: 'example.com' } },
          { id: '2', upload: 50, download: 300, start: '2024-01-01', chains: ['JP-01', 'GLOBAL'], rule: 'Domain', metadata: { network: 'tcp', type: 'http', sourceIP: '127.0.0.1', destinationIP: '5.6.7.8', sourcePort: '1235', destinationPort: '443', host: 'test.com' } },
        ],
      };
      const result = summarizeConnections(data);
      expect(result.total).toBe(2);
      expect(result.uploadBytes).toBe(150);
      expect(result.downloadBytes).toBe(500);
      expect(result.topDomains).toHaveLength(2);
    });
  });

  describe('paginateConnections', () => {
    it('paginates connections', () => {
      const connections = Array.from({ length: 10 }, (_, i) => ({
        id: String(i),
        upload: 0,
        download: 0,
        start: '2024-01-01',
        chains: [],
        rule: '',
        metadata: { network: 'tcp', type: 'http', sourceIP: '', destinationIP: '', sourcePort: '', destinationPort: '', host: `host-${i}.com` },
      }));
      const data: MihomoConnectionsResponse = { downloadTotal: 0, uploadTotal: 0, connections };
      const result = paginateConnections(data, { limit: 3 });
      expect(result.total).toBe(10);
      expect(result.returned).toBe(3);
      expect(result.nextCursor).toBeDefined();
    });
  });
});
