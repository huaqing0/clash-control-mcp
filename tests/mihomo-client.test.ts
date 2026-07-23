/**
 * P0-1 + P1-1 regression: MihomoClient tests.
 * Tests error mapping, cause chain traversal, and secret safety.
 */

import { describe, it, expect } from 'vitest';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fromFetchError, ErrorCode, normalizeError } from '../src/errors.js';
import { MihomoClient } from '../src/mihomo-client.js';

const unixIt = process.platform === 'win32' ? it.skip : it;

function clientConfig(controllerUrl: string, controllerSecret: string, controllerSocket?: string) {
  return {
    controllerUrl,
    controllerSecret,
    controllerSocket,
    requestTimeoutMs: 250,
    payload: { defaultLimit: 50, maxLimit: 200, summarizeByDefault: true },
  };
}

describe('fromFetchError cause chain traversal (P1-1)', () => {
  it('maps ECONNREFUSED in cause.code to CONTROLLER_UNREACHABLE', () => {
    // Simulate Node.js fetch() wrapping: TypeError -> cause has code
    const inner = new Error('connect ECONNREFUSED 127.0.0.1:9999') as Error & { code?: string };
    inner.code = 'ECONNREFUSED';
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://127.0.0.1:9999/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
    expect(result.recoverable).toBe(true);
  });

  it('maps ECONNRESET to CONTROLLER_UNREACHABLE', () => {
    const inner = new Error('read ECONNRESET') as Error & { code?: string };
    inner.code = 'ECONNRESET';
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://127.0.0.1:9999/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
  });

  it('maps EHOSTUNREACH to CONTROLLER_UNREACHABLE', () => {
    const inner = new Error('connect EHOSTUNREACH') as Error & { code?: string };
    inner.code = 'EHOSTUNREACH';
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://10.0.0.1:9999/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
  });

  it('maps ENOENT to CONTROLLER_UNREACHABLE', () => {
    const inner = new Error('connect ENOENT') as Error & { code?: string };
    inner.code = 'ENOENT';
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://127.0.0.1:9999/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
  });

  it('maps AbortError to CONTROLLER_TIMEOUT', () => {
    const abortErr = new Error('The operation was aborted');
    abortErr.name = 'AbortError';
    const result = fromFetchError('http://127.0.0.1:9097/version', abortErr);
    expect(result.code).toBe(ErrorCode.CONTROLLER_TIMEOUT);
  });

  it('maps timeout message in cause chain to CONTROLLER_TIMEOUT', () => {
    const inner = new Error('Request timed out');
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://127.0.0.1:9097/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_TIMEOUT);
  });

  it('maps "fetch failed" without code to CONTROLLER_UNREACHABLE', () => {
    const outer = new TypeError('fetch failed');
    const result = fromFetchError('http://127.0.0.1:9999/version', outer);
    expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
  });

  it('maps truly unknown errors to INTERNAL_ERROR', () => {
    const result = fromFetchError('http://127.0.0.1:9097/version', { weird: 'object' });
    expect(result.code).toBe(ErrorCode.INTERNAL_ERROR);
  });

  it('does not leak secrets in error details', () => {
    const errWithSecret = new Error('Bearer test-secret-token-xyz failed');
    const result = fromFetchError('http://127.0.0.1:9097/version', errWithSecret);
    const json = JSON.stringify(result);
    expect(json).not.toContain('test-secret-token');
  });

  it('does not leak secrets in cause chain', () => {
    const inner = new Error('connect ECONNREFUSED with token=secret-abc');
    inner.code = 'ECONNREFUSED';
    const outer = new TypeError('fetch failed') as Error & { cause?: unknown };
    outer.cause = inner;

    const result = fromFetchError('http://127.0.0.1:9999/version', outer);
    const json = JSON.stringify(result);
    expect(json).not.toContain('secret-abc');
  });
});

describe('normalizeError', () => {
  it('redacts Error messages with token params', () => {
    const err = new Error('Failed with token=secret-value-123');
    const result = normalizeError(err);
    expect(result).not.toContain('secret-value-123');
    expect(result).toContain('***');
  });

  it('redacts Bearer tokens', () => {
    const err = new Error('Bearer abc-def-ghi failed');
    const result = normalizeError(err);
    expect(result).not.toContain('abc-def-ghi');
  });

  it('handles null', () => {
    expect(normalizeError(null)).toBe('unknown error');
  });

  it('handles undefined', () => {
    expect(normalizeError(undefined)).toBe('unknown error');
  });

  it('handles objects', () => {
    expect(normalizeError({ code: 42 })).toBe('[object Object]');
  });
});

describe('MihomoClient transport integration', () => {
  unixIt('falls back from refused TCP to a Unix socket', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-socket-'));
    const socketPath = join(directory, 'mihomo.sock');
    const socketServer = createServer((request, response) => {
      expect(request.headers.authorization).toBe('Bearer test-secret');
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ meta: true, version: 'mock-socket-version' }));
    });
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));

    try {
      const client = new MihomoClient(clientConfig('http://127.0.0.1:65534', 'test-secret', socketPath));
      await expect(client.getVersion()).resolves.toMatchObject({ version: 'mock-socket-version' });
    } finally {
      await new Promise<void>((resolve) => socketServer.close(() => resolve()));
      rmSync(directory, { recursive: true, force: true });
    }
  });

  unixIt('does not fall back to the Unix socket after HTTP 401', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-auth-'));
    const socketPath = join(directory, 'mihomo.sock');
    let socketRequests = 0;
    const tcpServer = createServer((_request, response) => {
      response.writeHead(401);
      response.end();
    });
    const socketServer = createServer((_request, response) => {
      socketRequests++;
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ meta: true, version: 'should-not-be-used' }));
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));
    const address = tcpServer.address();
    if (!address || typeof address === 'string') throw new Error('TCP test server did not expose a port');

    try {
      const client = new MihomoClient(clientConfig(`http://127.0.0.1:${address.port}`, 'wrong-secret', socketPath));
      await expect(client.getVersion()).rejects.toMatchObject({ code: ErrorCode.CONTROLLER_UNAUTHORIZED });
      expect(socketRequests).toBe(0);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => tcpServer.close(() => resolve())),
        new Promise<void>((resolve) => socketServer.close(() => resolve())),
      ]);
      rmSync(directory, { recursive: true, force: true });
    }
  });

  unixIt('falls back to the Unix socket for proxy selection PUT', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-put-socket-'));
    const socketPath = join(directory, 'mihomo.sock');
    let receivedBody = '';
    const socketServer = createServer((request, response) => {
      expect(request.method).toBe('PUT');
      expect(request.url).toBe('/proxies/Proxy');
      expect(request.headers.authorization).toBe('Bearer test-secret');
      request.on('data', chunk => { receivedBody += chunk.toString(); });
      request.on('end', () => {
        response.writeHead(204);
        response.end();
      });
    });
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));

    try {
      const client = new MihomoClient(clientConfig('http://127.0.0.1:65534', 'test-secret', socketPath));
      await expect(client.selectProxy('Proxy', 'JP-01')).resolves.toBeUndefined();
      expect(JSON.parse(receivedBody)).toEqual({ name: 'JP-01' });
    } finally {
      await new Promise<void>((resolve) => socketServer.close(() => resolve()));
      rmSync(directory, { recursive: true, force: true });
    }
  });

  unixIt('does not use the Unix socket for proxy selection after HTTP 401', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-put-auth-'));
    const socketPath = join(directory, 'mihomo.sock');
    let socketRequests = 0;
    const tcpServer = createServer((_request, response) => {
      response.writeHead(401);
      response.end();
    });
    const socketServer = createServer((_request, response) => {
      socketRequests++;
      response.writeHead(204);
      response.end();
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));
    const address = tcpServer.address();
    if (!address || typeof address === 'string') throw new Error('TCP test server did not expose a port');

    try {
      const client = new MihomoClient(clientConfig(`http://127.0.0.1:${address.port}`, 'wrong-secret', socketPath));
      await expect(client.selectProxy('Proxy', 'JP-01')).rejects.toMatchObject({ code: ErrorCode.CONTROLLER_UNAUTHORIZED });
      expect(socketRequests).toBe(0);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => tcpServer.close(() => resolve())),
        new Promise<void>((resolve) => socketServer.close(() => resolve())),
      ]);
      rmSync(directory, { recursive: true, force: true });
    }
  });

  unixIt('falls back to the Unix socket for v0.2-B PUT and DELETE operations', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-runtime-ops-socket-'));
    const socketPath = join(directory, 'mihomo.sock');
    const requests: Array<{ method?: string; url?: string }> = [];
    const socketServer = createServer((request, response) => {
      requests.push({ method: request.method, url: request.url });
      request.resume();
      request.on('end', () => {
        response.writeHead(204);
        response.end();
      });
    });
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));

    try {
      const client = new MihomoClient(clientConfig('http://127.0.0.1:65534', 'test-secret', socketPath));
      await client.refreshProxyProvider('provider A');
      await client.refreshRuleProvider('rules A');
      await client.closeConnection('connection/1');

      expect(requests).toEqual([
        { method: 'PUT', url: '/providers/proxies/provider%20A' },
        { method: 'PUT', url: '/providers/rules/rules%20A' },
        { method: 'DELETE', url: '/connections/connection%2F1' },
      ]);
    } finally {
      await new Promise<void>((resolve) => socketServer.close(() => resolve()));
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rejects a Controller response whose declared size exceeds the hard limit', async () => {
    const tcpServer = createServer((_request, response) => {
      response.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(16 * 1024 * 1024 + 1),
      });
      response.end('{}');
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const address = tcpServer.address();
    if (!address || typeof address === 'string') throw new Error('TCP test server did not expose a port');

    try {
      const client = new MihomoClient(clientConfig(
        `http://127.0.0.1:${address.port}`,
        'test-secret',
      ));
      await expect(client.getVersion()).rejects.toMatchObject({
        code: ErrorCode.PAYLOAD_LIMIT_EXCEEDED,
      });
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });

  it('does not return a raw Controller secret echoed in a non-JSON body', async () => {
    const secret = 'raw-controller-secret-value';
    const tcpServer = createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end(`unexpected response containing ${secret}`);
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const address = tcpServer.address();
    if (!address || typeof address === 'string') throw new Error('TCP test server did not expose a port');

    try {
      const client = new MihomoClient(clientConfig(
        `http://127.0.0.1:${address.port}`,
        secret,
      ));
      const error = await client.getVersion().catch((caught) => caught);
      expect(JSON.stringify(error)).not.toContain(secret);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });

  unixIt('enforces a total Unix-socket deadline even when bytes keep arriving', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-socket-deadline-'));
    const socketPath = join(directory, 'mihomo.sock');
    const intervals = new Set<ReturnType<typeof setInterval>>();
    const socketServer = createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.write('{"meta":');
      const interval = setInterval(() => response.write(' '), 30);
      intervals.add(interval);
      response.on('close', () => {
        clearInterval(interval);
        intervals.delete(interval);
      });
    });
    await new Promise<void>((resolve) => socketServer.listen(socketPath, resolve));

    try {
      const client = new MihomoClient({
        ...clientConfig('http://127.0.0.1:65534', 'test-secret', socketPath),
        requestTimeoutMs: 100,
      });
      const startedAt = Date.now();
      await expect(client.getVersion()).rejects.toMatchObject({
        code: ErrorCode.CONTROLLER_TIMEOUT,
      });
      expect(Date.now() - startedAt).toBeLessThan(350);
    } finally {
      for (const interval of intervals) clearInterval(interval);
      await new Promise<void>((resolve) => socketServer.close(() => resolve()));
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
