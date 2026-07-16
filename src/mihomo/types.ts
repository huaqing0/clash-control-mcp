/**
 * Type definitions for Mihomo External Controller API responses.
 * Based on Mihomo v1.19.x (meta) API.
 */

export interface MihomoVersion {
  meta: boolean;
  version: string;
}

export interface MihomoProxy {
  name: string;
  type: string;
  udp?: boolean;
  history?: Array<{ time: string; delay: number }>;
  all?: string[];
  now?: string;
  alive?: boolean;
}

export interface MihomoProxiesResponse {
  proxies: Record<string, MihomoProxy>;
}

export interface MihomoConfig {
  'mixed-port'?: number;
  'port'?: number;
  'socks-port'?: number;
  'redir-port'?: number;
  'allow-lan'?: boolean;
  'bind-address'?: string;
  mode?: string;
  'log-level'?: string;
  'ipv6'?: boolean;
  'unified-delay'?: boolean;
  'sniffing'?: boolean;
  'find-process-mode'?: string;
  tun?: Record<string, unknown>;
  dns?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface MihomoProxyProvider {
  name: string;
  type: string;
  vehicleType: string;
  proxies: MihomoProxy[];
  updatedAt?: string;
  subscriptionInfo?: unknown;
}

export interface MihomoProxyProvidersResponse {
  providers: Record<string, MihomoProxyProvider>;
}

export interface MihomoRuleProvider {
  name: string;
  type: string;
  vehicleType: string;
  behavior: string;
  ruleCount: number;
  updatedAt?: string;
}

export interface MihomoRuleProvidersResponse {
  providers: Record<string, MihomoRuleProvider>;
}

export interface MihomoRule {
  type: string;
  payload?: string;
  proxy: string;
}

export interface MihomoRulesResponse {
  rules: MihomoRule[];
}

export interface MihomoConnection {
  id: string;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload?: string;
  metadata: {
    network: string;
    type: string;
    sourceIP: string;
    destinationIP: string;
    sourcePort: string;
    destinationPort: string;
    host?: string;
    processPath?: string;
    [key: string]: unknown;
  };
}

export interface MihomoConnectionsResponse {
  downloadTotal: number;
  uploadTotal: number;
  connections: MihomoConnection[];
  memory?: number;
}

export interface MihomoDelayResult {
  delay?: number;
  message?: string;
}

// --- Payload types (for summarization) ---

export interface ProxyGroupSummary {
  name: string;
  type: string;
  current: string;
  candidateCount: number;
}

export interface ConnectionsSummary {
  total: number;
  uploadBytes: number;
  downloadBytes: number;
  downloadTotal: number;
  uploadTotal: number;
  topDomains: Array<{ host: string; upload: number; download: number }>;
  topChains: Array<{ chain: string; count: number }>;
}

export interface PaginationParams {
  limit?: number;
  cursor?: string;
  filter?: string;
  summary?: boolean;
}

export interface PaginatedResult<T> {
  total: number;
  returned: number;
  nextCursor?: string;
  items: T[];
}
