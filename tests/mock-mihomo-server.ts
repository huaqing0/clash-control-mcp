/**
 * Mock Mihomo Server for testing.
 *
 * Simulates Mihomo External Controller API for:
 * - GET /version
 * - GET /proxies (returns configurable proxy state)
 * - GET /proxies/:name/delay (returns configurable delay)
 * - PUT /proxies/:group (selects proxy, updates state) -- official endpoint
 *
 * Records all requests for test assertions.
 * All test-only. Never used in production.
 */

import { createServer, type Server as HttpServer, type IncomingMessage, type ServerResponse } from 'node:http';

export interface MockProxy {
  name: string;
  type: string;
  all?: string[];
  now?: string;
  alive?: boolean;
  history?: Array<{ time: string; delay: number }>;
}

export interface MockProxyProvider {
  name: string;
  type: string;
  vehicleType: string;
  proxies: MockProxy[];
  updatedAt?: string;
}

export interface MockRuleProvider {
  name: string;
  type: string;
  vehicleType: string;
  behavior: string;
  ruleCount: number;
  updatedAt?: string;
}

export interface MockConnection {
  id: string;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  metadata: {
    network: string;
    type: string;
    sourceIP: string;
    destinationIP: string;
    sourcePort: string;
    destinationPort: string;
    host?: string;
  };
}

export interface MockServerConfig {
  proxyGroups: Record<string, MockProxy>;
  proxies: Record<string, MockProxy>;
  delayResult?: { delay?: number; message?: string };
  delayFailOnProxy?: string;
  selectFailOnGroup?: string;
  selectVerifyFailOnProxy?: string;
  rollbackVerifyFailOnGroup?: string;
  selectResponseDelayMs?: number;
  // v0.2-B: providers and connections
  proxyProviders?: Record<string, MockProxyProvider>;
  ruleProviders?: Record<string, MockRuleProvider>;
  connections?: MockConnection[];
  refreshProxyProviderFailOn?: string;
  refreshRuleProviderFailOn?: string;
  closeConnectionFailOnId?: string;
  // v0.3-B: config reload
  runtimeConfig?: Record<string, unknown>;
  reloadShouldFail?: boolean;
}

export interface RecordedRequest {
  method: string;
  path: string;
  body?: string;
}

export class MockMihomoServer {
  private server: HttpServer;
  private config: MockServerConfig;
  readonly port: number;
  private readonly requests: RecordedRequest[] = [];

  constructor(config: MockServerConfig, port = 0) {
    this.config = config;
    this.port = port;
    this.server = createServer((req, res) => this.handleRequest(req, res));
  }

  start(): Promise<void> {
    return new Promise((resolve) => {
      this.server.listen(this.port, '127.0.0.1', () => {
        const addr = this.server.address();
        if (addr && typeof addr === 'object') {
          (this as { port: number }).port = addr.port;
        }
        resolve();
      });
    });
  }

  stop(): Promise<void> {
    return new Promise((resolve) => {
      this.server.close(() => resolve());
    });
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  updateConfig(updates: Partial<MockServerConfig>): void {
    this.config = { ...this.config, ...updates };
    for (const key of Object.keys(updates) as Array<keyof MockServerConfig>) {
      if (updates[key] === undefined) {
        delete this.config[key];
      }
    }
  }

  /** Get all recorded requests for test assertions */
  get recordedRequests(): RecordedRequest[] {
    return [...this.requests];
  }

  /** Clear recorded requests */
  clearRequests(): void {
    this.requests.length = 0;
  }

  currentProxy(group: string): string | undefined {
    return this.config.proxyGroups[group]?.now;
  }

  private handleRequest(req: IncomingMessage, res: ServerResponse): void {
    const url = req.url ?? '';
    const method = req.method ?? 'GET';

    res.setHeader('Content-Type', 'application/json');

    // Auth check
    const auth = req.headers['authorization'];
    if (!auth || auth !== `Bearer test-secret`) {
      res.writeHead(401);
      res.end(JSON.stringify({ message: 'Unauthorized' }));
      return;
    }

    // GET /version
    if (url === '/version' && method === 'GET') {
      this.requests.push({ method, path: url });
      res.writeHead(200);
      res.end(JSON.stringify({ meta: true, version: 'v1.19.25-mock' }));
      return;
    }

    // GET /proxies
    if (url === '/proxies' && method === 'GET') {
      this.requests.push({ method, path: url });
      const allProxies = { ...this.config.proxies, ...this.config.proxyGroups };
      res.writeHead(200);
      res.end(JSON.stringify({ proxies: allProxies }));
      return;
    }

    // GET /proxies/:name/delay
    const delayMatch = url.match(/^\/proxies\/([^/]+)\/delay/);
    if (delayMatch && method === 'GET') {
      const proxyName = decodeURIComponent(delayMatch[1]);
      this.requests.push({ method, path: url });
      if (this.config.delayFailOnProxy === proxyName) {
        res.writeHead(200);
        res.end(JSON.stringify({ message: 'timeout' }));
        return;
      }
      const delay = this.config.delayResult?.delay ?? 100;
      res.writeHead(200);
      res.end(JSON.stringify({ delay }));
      return;
    }

    // PUT /proxies/:group (official endpoint, NOT /name)
    const selectMatch = url.match(/^\/proxies\/([^/]+)$/);
    if (selectMatch && method === 'PUT') {
      const groupName = decodeURIComponent(selectMatch[1]);
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        this.requests.push({ method, path: url, body });

        try {
          const { name: proxyName } = JSON.parse(body) as { name: string };

          // Simulate failure
          if (this.config.selectFailOnGroup === groupName) {
            res.writeHead(400);
            res.end(JSON.stringify({ message: 'Bad request' }));
            return;
          }

          // Update the group's 'now'
          if (this.config.proxyGroups[groupName]) {
            // If selectVerifyFailOnProxy is set and matches, don't update 'now' (verify failure)
            if (this.config.selectVerifyFailOnProxy === proxyName) {
              // Don't update - simulate verify failure
            } else if (this.config.rollbackVerifyFailOnGroup === groupName) {
              // Rollback PUT succeeds (204) but group.now doesn't change back
              // This simulates a broken state where rollback appears to work but doesn't
              this.config.proxyGroups[groupName].now = 'BROKEN_STATE';
            } else {
              this.config.proxyGroups[groupName].now = proxyName;
            }
          }

          const finishResponse = () => {
            if (res.destroyed) return;
            res.writeHead(204);
            res.end();
          };
          if (this.config.selectResponseDelayMs) {
            setTimeout(finishResponse, this.config.selectResponseDelayMs);
          } else {
            finishResponse();
          }
          return;
        } catch {
          res.writeHead(400);
          res.end(JSON.stringify({ message: 'Invalid body' }));
          return;
        }
      });
      return;
    }

    // GET /providers/proxies
    if (url === '/providers/proxies' && method === 'GET') {
      this.requests.push({ method, path: url });
      res.writeHead(200);
      res.end(JSON.stringify({ providers: this.config.proxyProviders ?? {} }));
      return;
    }

    // GET /providers/rules
    if (url === '/providers/rules' && method === 'GET') {
      this.requests.push({ method, path: url });
      res.writeHead(200);
      res.end(JSON.stringify({ providers: this.config.ruleProviders ?? {} }));
      return;
    }

    // GET /connections
    if (url === '/connections' && method === 'GET') {
      this.requests.push({ method, path: url });
      res.writeHead(200);
      res.end(JSON.stringify({
        downloadTotal: 1000,
        uploadTotal: 500,
        connections: this.config.connections ?? [],
      }));
      return;
    }

    // GET /configs
    if (url === '/configs' && method === 'GET') {
      this.requests.push({ method, path: url });
      res.writeHead(200);
      res.end(JSON.stringify(this.config.runtimeConfig ?? { mode: 'rule', 'mixed-port': 7890, 'log-level': 'info' }));
      return;
    }

    // PUT /configs (reload)
    if (url.startsWith('/configs') && method === 'PUT') {
      this.requests.push({ method, path: url });
      if (this.config.reloadShouldFail) {
        res.writeHead(500);
        res.end(JSON.stringify({ message: 'Reload failed' }));
        return;
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // PUT /providers/proxies/:name (refresh proxy provider)
    const refreshProxyMatch = url.match(/^\/providers\/proxies\/([^/]+)$/);
    if (refreshProxyMatch && method === 'PUT') {
      const providerName = decodeURIComponent(refreshProxyMatch[1]);
      this.requests.push({ method, path: url, body: '' });
      if (this.config.refreshProxyProviderFailOn === providerName) {
        res.writeHead(500);
        res.end(JSON.stringify({ message: 'Refresh failed' }));
        return;
      }
      // Update updatedAt to simulate refresh
      if (this.config.proxyProviders?.[providerName]) {
        this.config.proxyProviders[providerName].updatedAt = new Date().toISOString();
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // PUT /providers/rules/:name (refresh rule provider)
    const refreshRuleMatch = url.match(/^\/providers\/rules\/([^/]+)$/);
    if (refreshRuleMatch && method === 'PUT') {
      const providerName = decodeURIComponent(refreshRuleMatch[1]);
      this.requests.push({ method, path: url, body: '' });
      if (this.config.refreshRuleProviderFailOn === providerName) {
        res.writeHead(500);
        res.end(JSON.stringify({ message: 'Refresh failed' }));
        return;
      }
      if (this.config.ruleProviders?.[providerName]) {
        this.config.ruleProviders[providerName].updatedAt = new Date().toISOString();
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // DELETE /connections/:id (close single connection)
    const closeConnMatch = url.match(/^\/connections\/([^/]+)$/);
    if (closeConnMatch && method === 'DELETE') {
      const connId = decodeURIComponent(closeConnMatch[1]);
      this.requests.push({ method, path: url });
      if (this.config.closeConnectionFailOnId === connId) {
        res.writeHead(404);
        res.end(JSON.stringify({ message: 'Connection not found' }));
        return;
      }
      // Remove connection from list
      if (this.config.connections) {
        this.config.connections = this.config.connections.filter(c => c.id !== connId);
      }
      res.writeHead(204);
      res.end();
      return;
    }

    // 404
    this.requests.push({ method, path: url });
    res.writeHead(404);
    res.end(JSON.stringify({ message: 'Not found' }));
  }
}
