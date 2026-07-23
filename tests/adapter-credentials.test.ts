/**
 * Tests for adapter-credentials.ts (v0.5-D 整改 P1-1/P1-2)
 *
 * 凭据文件安全读取模块测试 — fail-closed + 严格 schema 校验。
 * 使用临时目录模拟凭据文件，验证权限校验和 schema 解析。
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, symlinkSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';

import {
  defaultCredentialsPath,
  readCredentialsSecure,
  resolveAdapterConfig,
  type AdapterCredentials,
} from '../src/adapter-credentials.js';

const VALID_TOKEN = '0123456789abcdef0123456789abcdef'; // 32 chars
const VALID_ENDPOINT = 'http://127.0.0.1:33331';
const VALID_UUID = '12345678-1234-1234-1234-123456789abc';

function makeValidCredentials(overrides: Partial<AdapterCredentials> = {}): AdapterCredentials {
  return {
    protocolVersion: 'v1',
    endpoint: VALID_ENDPOINT,
    token: VALID_TOKEN,
    createdAt: Date.now(),
    installationId: VALID_UUID,
    ...overrides,
  };
}

/** 写入凭据文件并强制 mode 0600 */
function writeCreds(path: string, creds: unknown, mode = 0o600): void {
  writeFileSync(path, typeof creds === 'string' ? creds : JSON.stringify(creds), { mode });
  chmodSync(path, mode);
}

describe('adapter-credentials', () => {
  describe('defaultCredentialsPath', () => {
    it('returns the fixed macOS path under ~/Library/Application Support', () => {
      const path = defaultCredentialsPath();
      expect(path).toContain('Library/Application Support/clash-control-mcp/adapter/credentials.json');
    });
  });

  describe('readCredentialsSecure', () => {
    let tempDir: string;

    beforeEach(() => {
      tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-'));
    });

    afterEach(() => {
      rmSync(tempDir, { recursive: true, force: true });
    });

    it('reads a valid credentials file with 0600 permissions', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials());

      const result = readCredentialsSecure(credPath);
      expect(result.token).toBe(VALID_TOKEN);
      expect(result.protocolVersion).toBe('v1');
      expect(result.endpoint).toBe(VALID_ENDPOINT);
      expect(result.installationId).toBe(VALID_UUID);
    });

    it('rejects a symlink credentials file (O_NOFOLLOW + lstat pre-check)', () => {
      const realPath = join(tempDir, 'real.json');
      const linkPath = join(tempDir, 'credentials.json');
      writeCreds(realPath, makeValidCredentials());
      symlinkSync(realPath, linkPath);

      expect(() => readCredentialsSecure(linkPath)).toThrow(/symlink|no-follow|failed to open/i);
    });

    it('rejects credentials with a short token (< 32 chars)', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ token: 'short' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/token/);
    });

    it('rejects credentials with non-loopback endpoint', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'http://192.168.1.1:33331' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/loopback/);
    });

    it('rejects credentials with https endpoint', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'https://127.0.0.1:33331' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/http scheme/);
    });

    it('rejects credentials with missing required fields', () => {
      const credPath = join(tempDir, 'credentials.json');
      const incomplete = {
        protocolVersion: 'v1',
        endpoint: VALID_ENDPOINT,
        token: VALID_TOKEN,
        createdAt: Date.now(),
        // installationId missing
      };
      writeCreds(credPath, incomplete);

      expect(() => readCredentialsSecure(credPath)).toThrow(/missing required field/);
    });

    it('rejects alternate loopback spellings because the embedded listener endpoint is fixed', () => {
      for (const endpoint of ['http://localhost:33331', 'http://[::1]:33331']) {
        const credPath = join(tempDir, `creds_${Math.random().toString(36).slice(2)}.json`);
        writeCreds(credPath, makeValidCredentials({ endpoint }));

        expect(() => readCredentialsSecure(credPath)).toThrow(/exactly/);
      }
    });

    it('rejects invalid JSON', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, 'not valid json {{{');

      expect(() => readCredentialsSecure(credPath)).toThrow(/parse/);
    });

    // === P1-2: 严格 schema 校验新增测试 ===

    it('rejects non-object JSON (array)', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, [1, 2, 3]);

      expect(() => readCredentialsSecure(credPath)).toThrow(/object/);
    });

    it('rejects non-object JSON (null)', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, 'null');

      expect(() => readCredentialsSecure(credPath)).toThrow(/object/);
    });

    it('rejects unsupported protocolVersion', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ protocolVersion: 'v99' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/not in supported list/);
    });

    it('rejects empty protocolVersion', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ protocolVersion: '' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/non-empty string/);
    });

    it('rejects non-string protocolVersion (number coercion not allowed)', () => {
      const credPath = join(tempDir, 'credentials.json');
      const creds = makeValidCredentials();
      (creds as unknown as Record<string, unknown>).protocolVersion = 1;
      writeCreds(credPath, creds);

      expect(() => readCredentialsSecure(credPath)).toThrow(/protocolVersion/);
    });

    it('rejects endpoint with path', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'http://127.0.0.1:33331/foo' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/path/);
    });

    it('rejects endpoint with query string', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'http://127.0.0.1:33331?token=x' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/query/);
    });

    it('rejects endpoint with fragment', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'http://127.0.0.1:33331#frag' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/fragment/);
    });

    it('rejects endpoint with credentials in URL', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ endpoint: 'http://user:pass@127.0.0.1:33331' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/credentials/);
    });

    it('rejects non-string token (number coercion not allowed)', () => {
      const credPath = join(tempDir, 'credentials.json');
      const creds = makeValidCredentials();
      (creds as unknown as Record<string, unknown>).token = 1234567890123456;
      writeCreds(credPath, creds);

      expect(() => readCredentialsSecure(credPath)).toThrow(/token/);
    });

    it('rejects createdAt as string (number coercion not allowed)', () => {
      const credPath = join(tempDir, 'credentials.json');
      const creds = makeValidCredentials();
      (creds as unknown as Record<string, unknown>).createdAt = String(Date.now());
      writeCreds(credPath, creds);

      expect(() => readCredentialsSecure(credPath)).toThrow(/createdAt/);
    });

    it('rejects createdAt before minimum (2024-01-01)', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ createdAt: 1 }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/before minimum/);
    });

    it('rejects createdAt in the future', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ createdAt: Date.now() + 100_000 }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/future/);
    });

    it('rejects non-UUID installationId', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ installationId: 'not-a-uuid' }));

      expect(() => readCredentialsSecure(credPath)).toThrow(/UUID/);
    });

    it('rejects non-string installationId (coercion not allowed)', () => {
      const credPath = join(tempDir, 'credentials.json');
      const creds = makeValidCredentials();
      (creds as unknown as Record<string, unknown>).installationId = 12345;
      writeCreds(credPath, creds);

      expect(() => readCredentialsSecure(credPath)).toThrow(/UUID/);
    });

    it('accepts a real random UUID for installationId', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials({ installationId: randomUUID() }));

      const result = readCredentialsSecure(credPath);
      expect(result.installationId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    });

    it('rejects credentials file with mode 0644', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials(), 0o644);

      expect(() => readCredentialsSecure(credPath)).toThrow(/mode/);
    });

    it('rejects credentials file that is a directory', () => {
      const dirPath = join(tempDir, 'credentials.json');
      mkdirSync(dirPath);

      expect(() => readCredentialsSecure(dirPath)).toThrow(/regular file|EISDIR|failed to open/i);
    });

    it('rejects credentials file larger than 4 KiB', () => {
      const credPath = join(tempDir, 'credentials.json');
      const creds = makeValidCredentials();
      // Add a huge unknown field to exceed 4KB
      (creds as unknown as Record<string, unknown>).junk = 'x'.repeat(5000);
      writeCreds(credPath, creds);

      expect(() => readCredentialsSecure(credPath)).toThrow(/size|exceeds/i);
    });

    it('reports clear error when file does not exist', () => {
      const credPath = join(tempDir, 'nonexistent.json');

      expect(() => readCredentialsSecure(credPath)).toThrow(/not found/);
    });
  });

  describe('resolveAdapterConfig (fail-closed)', () => {
    let tempDir: string;
    let originalHome: string | undefined;

    beforeEach(() => {
      tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-'));
      originalHome = process.env.HOME;
      process.env.HOME = tempDir;
    });

    afterEach(() => {
      rmSync(tempDir, { recursive: true, force: true });
      if (originalHome === undefined) delete process.env.HOME;
      else process.env.HOME = originalHome;
      // 清理可能残留的 env
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN;
      delete process.env.CLASH_VERGE_ADAPTER_URL;
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;
      delete process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS;
    });

    it('returns null when no credentials file and no env var', () => {
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN;
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;

      const result = resolveAdapterConfig();
      expect(result).toBeNull();
    });

    it('falls back to env var when default credentials file is missing', () => {
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;

      process.env.CLASH_VERGE_ADAPTER_TOKEN = VALID_TOKEN;
      process.env.CLASH_VERGE_ADAPTER_URL = VALID_ENDPOINT;

      const result = resolveAdapterConfig();
      expect(result).not.toBeNull();
      expect(result!.token).toBe(VALID_TOKEN);
      expect(result!.url).toBe(VALID_ENDPOINT);
    });

    it('strictly parses the Adapter timeout', () => {
      process.env.CLASH_VERGE_ADAPTER_TOKEN = VALID_TOKEN;
      process.env.CLASH_VERGE_ADAPTER_URL = VALID_ENDPOINT;
      process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS = '45000';
      expect(resolveAdapterConfig()!.timeoutMs).toBe(45_000);

      process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS = '45seconds';
      expect(() => resolveAdapterConfig()).toThrow(/CLASH_VERGE_ADAPTER_TIMEOUT_MS/);

      process.env.CLASH_VERGE_ADAPTER_TIMEOUT_MS = '999999';
      expect(() => resolveAdapterConfig()).toThrow(/CLASH_VERGE_ADAPTER_TIMEOUT_MS/);
    });

    // === P1-1: fail-closed 新增测试 ===

    it('THROWS when explicit TOKEN_FILE points to non-existent file (no fallback)', () => {
      const missing = join(tempDir, 'missing.json');
      process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE = missing;

      expect(() => resolveAdapterConfig()).toThrow(/does not exist/);
    });

    it('THROWS when explicit TOKEN_FILE points to invalid credentials (no fallback)', () => {
      const credPath = join(tempDir, 'credentials.json');
      // 缺少 installationId
      writeCreds(credPath, {
        protocolVersion: 'v1',
        endpoint: VALID_ENDPOINT,
        token: VALID_TOKEN,
        createdAt: Date.now(),
      });

      process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE = credPath;
      expect(() => resolveAdapterConfig()).toThrow(/missing required field/);
    });

    it('THROWS when default credentials file exists but is invalid (no fallback to env)', () => {
      // 默认路径文件存在但无效 — 无法直接测试默认路径（在 ~/Library/...）
      // 改为通过显式 TOKEN_FILE 模拟"文件存在但无效"场景
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, {
        protocolVersion: 'v1',
        endpoint: 'http://192.168.1.1:33331', // 非 loopback
        token: VALID_TOKEN,
        createdAt: Date.now(),
        installationId: VALID_UUID,
      });

      process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE = credPath;
      // 即使设置了合法 env var，也不得回退
      process.env.CLASH_VERGE_ADAPTER_TOKEN = VALID_TOKEN;
      process.env.CLASH_VERGE_ADAPTER_URL = VALID_ENDPOINT;

      expect(() => resolveAdapterConfig()).toThrow(/loopback/);
    });

    it('THROWS when env token is too short (fail-closed, not null)', () => {
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;
      process.env.CLASH_VERGE_ADAPTER_TOKEN = 'short';

      expect(() => resolveAdapterConfig()).toThrow(/token length/i);
    });

    it('THROWS when env URL is non-loopback (fail-closed)', () => {
      delete process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE;
      process.env.CLASH_VERGE_ADAPTER_TOKEN = VALID_TOKEN;
      process.env.CLASH_VERGE_ADAPTER_URL = 'http://192.168.1.1:33331';

      expect(() => resolveAdapterConfig()).toThrow(/loopback/);
    });

    it('returns config with protocolVersion when credentials file is valid', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, makeValidCredentials());

      process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE = credPath;
      const result = resolveAdapterConfig();
      expect(result).not.toBeNull();
      expect(result!.protocolVersion).toBe('v1');
      expect(result!.token).toBe(VALID_TOKEN);
    });

    it('rejects credentials with unknown fields', () => {
      const credPath = join(tempDir, 'credentials.json');
      writeCreds(credPath, { ...makeValidCredentials(), unexpected: true });
      process.env.CLASH_VERGE_ADAPTER_TOKEN_FILE = credPath;
      expect(() => resolveAdapterConfig()).toThrow(/unknown fields/);
    });
  });
});
