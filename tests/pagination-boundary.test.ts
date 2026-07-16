/**
 * P1-4: Pagination boundary tests.
 * Tests negative, NaN, oversized limit, invalid cursor.
 */

import { describe, it, expect } from 'vitest';
import { paginateConnections, getProxyGroupDetail, paginateItems } from '../src/payload.js';
import type { MihomoProxiesResponse, MihomoConnectionsResponse } from '../src/mihomo/types.js';

describe('pagination boundary tests', () => {
  const mockConnections: MihomoConnectionsResponse = {
    downloadTotal: 1000,
    uploadTotal: 500,
    connections: Array.from({ length: 10 }, (_, i) => ({
      id: String(i),
      upload: 0,
      download: 0,
      start: '2024-01-01',
      chains: [],
      rule: '',
      metadata: {
        network: 'tcp',
        type: 'http',
        sourceIP: '',
        destinationIP: '',
        sourcePort: '',
        destinationPort: '',
        host: `host-${i}.com`,
      },
    })),
  };

  describe('paginateConnections', () => {
    it('handles negative limit (treats as 0 items)', () => {
      const result = paginateConnections(mockConnections, { limit: -5 });
      expect(result.returned).toBe(0);
    });

    it('handles NaN limit (falls back to default)', () => {
      const result = paginateConnections(mockConnections, { limit: NaN });
      expect(result.returned).toBe(10);
    });

    it('handles oversized limit (capped at maxLimit 200)', () => {
      const result = paginateConnections(mockConnections, { limit: 99999 });
      expect(result.returned).toBe(10); // only 10 available
      expect(result.total).toBe(10);
    });

    it('handles invalid cursor (treats as 0)', () => {
      const result = paginateConnections(mockConnections, { cursor: 'invalid', limit: 3 });
      expect(result.returned).toBe(3);
    });

    it('handles cursor beyond data range', () => {
      const result = paginateConnections(mockConnections, { cursor: '999', limit: 3 });
      expect(result.returned).toBe(0);
    });

    it('handles zero limit', () => {
      const result = paginateConnections(mockConnections, { limit: 0 });
      expect(result.returned).toBe(0);
    });
  });

  describe('paginateItems', () => {
    const items = ['alpha', 'beta', 'gamma', 'delta'];

    it('returns a stable cursor for the next page', () => {
      const first = paginateItems(items, { limit: 2 });
      expect(first).toMatchObject({ total: 4, returned: 2, nextCursor: '2', items: ['alpha', 'beta'] });
      const second = paginateItems(items, { limit: 2, cursor: first.nextCursor });
      expect(second).toMatchObject({ total: 4, returned: 2, items: ['gamma', 'delta'] });
      expect(second.nextCursor).toBeUndefined();
    });

    it('filters before paginating', () => {
      const result = paginateItems(items, { filter: 'ta', limit: 1 }, (item, filter) => item.includes(filter));
      expect(result).toMatchObject({ total: 2, returned: 1, items: ['beta'], nextCursor: '1' });
    });
  });

  describe('getProxyGroupDetail', () => {
    const mockProxies: MihomoProxiesResponse = {
      proxies: {
        GLOBAL: {
          name: 'GLOBAL',
          type: 'Selector',
          now: 'p0',
          all: Array.from({ length: 10 }, (_, i) => `p${i}`),
        },
        ...Object.fromEntries(
          Array.from({ length: 10 }, (_, i) => [`p${i}`, { name: `p${i}`, type: 'Shadowsocks' }])
        ),
      },
    };

    it('handles negative limit', () => {
      const result = getProxyGroupDetail(mockProxies, 'GLOBAL', { limit: -1 });
      expect(result).toHaveProperty('returned');
      expect((result as { returned: number }).returned).toBe(0);
    });

    it('handles NaN limit', () => {
      const result = getProxyGroupDetail(mockProxies, 'GLOBAL', { limit: NaN });
      expect(result).toHaveProperty('returned');
      expect((result as { returned: number }).returned).toBe(10);
    });

    it('handles oversized limit (capped)', () => {
      const result = getProxyGroupDetail(mockProxies, 'GLOBAL', { limit: 99999 });
      expect(result).toHaveProperty('returned');
      expect((result as { returned: number }).returned).toBeLessThanOrEqual(200);
    });

    it('handles invalid cursor', () => {
      const result = getProxyGroupDetail(mockProxies, 'GLOBAL', { cursor: 'xyz', limit: 3 });
      expect(result).toHaveProperty('returned');
    });

    it('handles non-existent group', () => {
      const result = getProxyGroupDetail(mockProxies, 'NonExistent');
      // Returns a summary with 0 candidates
      expect(result).toBeDefined();
    });
  });
});
