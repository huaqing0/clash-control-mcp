/**
 * Payload summarizer - transform large Mihomo responses into compact summaries.
 * Per v2.3.1 §13: all list tools must default to summary mode.
 */

import type {
  MihomoProxiesResponse,
  MihomoProxy,
  MihomoConnectionsResponse,
  MihomoConnection,
  ProxyGroupSummary,
  ConnectionsSummary,
  PaginatedResult,
  PaginationParams,
} from './mihomo/types.js';
import { redactValue } from './redaction.js';

const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance']);
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function normalizeLimit(limit: number | undefined): number {
  if (limit === undefined || !Number.isFinite(limit)) return DEFAULT_LIMIT;
  return Math.min(Math.max(Math.trunc(limit), 0), MAX_LIMIT);
}

function normalizeCursor(cursor: string | undefined): number {
  if (!cursor) return 0;
  const parsed = Number.parseInt(cursor, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

export function paginateItems<T>(
  items: T[],
  params: PaginationParams = {},
  matchesFilter?: (item: T, filter: string) => boolean
): PaginatedResult<T> {
  const filter = params.filter?.trim().toLowerCase();
  const filtered = filter && matchesFilter ? items.filter((item) => matchesFilter(item, filter)) : items;
  const limit = normalizeLimit(params.limit);
  const startIndex = normalizeCursor(params.cursor);
  const page = filtered.slice(startIndex, startIndex + limit);
  const nextCursor = startIndex + limit < filtered.length ? String(startIndex + limit) : undefined;
  return {
    total: filtered.length,
    returned: page.length,
    nextCursor,
    items: page,
  };
}

/**
 * Summarize proxy groups from /proxies response.
 */
export function summarizeProxyGroups(proxies: MihomoProxiesResponse): ProxyGroupSummary[] {
  const groups: ProxyGroupSummary[] = [];
  for (const [name, proxy] of Object.entries(proxies.proxies)) {
    if (GROUP_TYPES.has(proxy.type)) {
      groups.push({
        name,
        type: proxy.type,
        current: proxy.now ?? 'none',
        candidateCount: proxy.all?.length ?? 0,
      });
    }
  }
  return groups;
}

/**
 * Get a specific proxy group with its candidates (paginated).
 */
export function getProxyGroupDetail(
  proxies: MihomoProxiesResponse,
  groupName: string,
  params: PaginationParams = {}
): PaginatedResult<Partial<MihomoProxy>> | ProxyGroupSummary {
  const group = proxies.proxies[groupName];
  if (!group || !GROUP_TYPES.has(group.type)) {
    return summarizeProxyGroups({ proxies: {} })[0] ?? { name: groupName, type: 'unknown', current: 'none', candidateCount: 0 };
  }

  let candidates = group.all ?? [];
  const limit = normalizeLimit(params.limit);
  const filter = params.filter?.toLowerCase();

  if (filter) {
    candidates = candidates.filter((name) => name.toLowerCase().includes(filter));
  }

  const total = candidates.length;
  const startIndex = normalizeCursor(params.cursor);
  const items = candidates.slice(startIndex, startIndex + limit);
  const nextCursor = startIndex + limit < total ? String(startIndex + limit) : undefined;

  const detailedItems = items.map((name) => {
    const p = proxies.proxies[name];
    if (!p) return { name };
    return {
      name,
      type: p.type,
      alive: p.alive,
      history: p.history?.slice(-3),
    };
  });

  return {
    total,
    returned: detailedItems.length,
    nextCursor,
    items: redactValue(detailedItems) as Partial<MihomoProxy>[],
  };
}

/**
 * Summarize connections from /connections response.
 */
export function summarizeConnections(conns: MihomoConnectionsResponse): ConnectionsSummary {
  const connections = conns.connections ?? [];

  // Aggregate by host
  const byHost = new Map<string, { upload: number; download: number }>();
  for (const conn of connections) {
    const host = conn.metadata.host || conn.metadata.destinationIP || 'unknown';
    const existing = byHost.get(host) ?? { upload: 0, download: 0 };
    existing.upload += conn.upload;
    existing.download += conn.download;
    byHost.set(host, existing);
  }

  const topDomains = Array.from(byHost.entries())
    .map(([host, traffic]) => ({ host, upload: traffic.upload, download: traffic.download }))
    .sort((a, b) => b.upload + b.download - (a.upload + a.download))
    .slice(0, 10);

  // Aggregate by chain
  const byChain = new Map<string, number>();
  for (const conn of connections) {
    const chain = conn.chains.join(' -> ');
    byChain.set(chain, (byChain.get(chain) ?? 0) + 1);
  }

  const topChains = Array.from(byChain.entries())
    .map(([chain, count]) => ({ chain, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  return {
    total: connections.length,
    uploadBytes: connections.reduce((sum, c) => sum + c.upload, 0),
    downloadBytes: connections.reduce((sum, c) => sum + c.download, 0),
    downloadTotal: conns.downloadTotal,
    uploadTotal: conns.uploadTotal,
    topDomains,
    topChains,
  };
}

/**
 * Paginate connections.
 */
export function paginateConnections(
  conns: MihomoConnectionsResponse,
  params: PaginationParams = {}
): PaginatedResult<Partial<MihomoConnection>> {
  let connections = conns.connections ?? [];
  const limit = normalizeLimit(params.limit);
  const filter = params.filter?.toLowerCase();

  if (filter) {
    connections = connections.filter((c) => {
      const host = c.metadata.host || c.metadata.destinationIP || '';
      return host.toLowerCase().includes(filter);
    });
  }

  const total = connections.length;
  const startIndex = normalizeCursor(params.cursor);
  const items = connections.slice(startIndex, startIndex + limit).map((c) => ({
    id: c.id,
    upload: c.upload,
    download: c.download,
    start: c.start,
    chains: c.chains,
    rule: c.rule,
    host: c.metadata.host || c.metadata.destinationIP,
    network: c.metadata.network,
    processPath: c.metadata.processPath,
  }));
  const nextCursor = startIndex + limit < total ? String(startIndex + limit) : undefined;

  return {
    total,
    returned: items.length,
    nextCursor,
    items: redactValue(items) as Partial<MihomoConnection>[],
  };
}
