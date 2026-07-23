/**
 * Tests for adapter-install-lib.mjs (v0.5-D 整改 P1-4)
 *
 * 覆盖：
 *   - Codex/ZCode/TRAE 更新不破坏其他 MCP 配置
 *   - 重复 install/upgrade/uninstall 幂等
 *   - 安装事务故障注入（凭据写入失败、路径不可创建）
 *   - 安装后启动 MCP initialize/tools-list 握手
 *
 * 通过 vi.mock('node:os') 重定向 homedir() 到临时目录来隔离客户端配置文件。
 */

import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';

// 必须在导入 adapter-install-lib 之前 mock node:os
vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => process.env.TEST_HOME || actual.homedir(),
  };
});

import {
  mkdtempSync, writeFileSync, readFileSync, mkdirSync, rmSync, chmodSync,
  existsSync, statSync, readdirSync, symlinkSync,
  unlinkSync, linkSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';

import {
  configureCodex,
  configureZcode,
  configureTrae,
  uninstallCodex,
  uninstallZcode,
  uninstallTrae,
  writeCredentialsAtomic,
  readCredentialsStrict,
  spawnMcpAndHandshake,
  removeCredentialsAndLeases,
  MCP_SERVER_KEY,
  acquireAdapterOperationLock,
  findLatestOfficialBackupManifest,
  getClientConfigPaths,
  resolveManagedClientSelection,
  restoreClientConfigBackup,
  verifyControllerReadOnly,
  verifyControllerNetworkReadOnly,
  CREDENTIALS_PATH,
  nodePath,
  serverEntry,
} from '../scripts/adapter-install-lib.mjs';
import { parseCodexMcpServer, verifyTrae } from '../scripts/verify-adapter-install.mjs';

const VALID_TOKEN = '0123456789abcdef0123456789abcdef'; // 32 chars
const VALID_ENDPOINT = 'http://127.0.0.1:33331';
const VALID_UUID = '12345678-1234-1234-1234-123456789abc';
const TOKEN_FILE_PATH = CREDENTIALS_PATH;

const controller = {
  controllerUrl: 'http://127.0.0.1:9097',
  controllerSecret: 'test-controller-secret-32chars!!',
};

function makeValidCreds() {
  return {
    protocolVersion: 'v1',
    endpoint: VALID_ENDPOINT,
    token: VALID_TOKEN,
    createdAt: Date.now(),
    installationId: VALID_UUID,
  };
}

describe('Codex canonical MCP TOML verification', () => {
  it('accepts the marker-free structure emitted by codex mcp add', () => {
    const parsed = parseCodexMcpServer(`
[mcp_servers."clash-control"]
command = "/usr/local/bin/node"
args = ["/opt/clash-control-mcp/dist/index.js"]
startup_timeout_sec = 30

[mcp_servers."clash-control".env]
CLASH_CONTROLLER_URL = "http://127.0.0.1:9097"
CLASH_CONTROLLER_SECRET = "private"
CLASH_VERGE_ADAPTER_TOKEN_FILE = "${TOKEN_FILE_PATH}"
`);
    expect(parsed).toEqual({
      command: '/usr/local/bin/node',
      args: ['/opt/clash-control-mcp/dist/index.js'],
      controllerUrl: 'http://127.0.0.1:9097',
      controllerSecret: 'private',
      tokenFile: TOKEN_FILE_PATH,
    });
  });

  it('rejects duplicate clash-control tables', () => {
    const table = `
[mcp_servers.clash-control]
command = "/usr/local/bin/node"
args = ["/opt/clash-control-mcp/dist/index.js"]
[mcp_servers.clash-control.env]
CLASH_CONTROLLER_URL = "http://127.0.0.1:9097"
CLASH_CONTROLLER_SECRET = "private"
CLASH_VERGE_ADAPTER_TOKEN_FILE = "${TOKEN_FILE_PATH}"
`;
    expect(parseCodexMcpServer(`${table}\n${table}`)).toBeNull();
  });
});

describe('adapter-install-lib', () => {
  let tempHome: string;

  beforeEach(() => {
    tempHome = mkdtempSync(join(tmpdir(), 'adapter-install-home-'));
    process.env.TEST_HOME = tempHome;
    process.env.TRAE_MCP_CONFIG = join(tempHome, '.trae', 'mcp.json');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    delete process.env.TEST_HOME;
    delete process.env.TRAE_MCP_CONFIG;
    rmSync(tempHome, { recursive: true, force: true });
  });

  describe('managed client lifecycle binding', () => {
    it('reuses the verified client set when --clients is omitted', () => {
      expect(resolveManagedClientSelection(
        ['codex', 'zcode', 'trae'],
        false,
        ['trae', 'codex'],
      )).toEqual(['trae', 'codex']);
    });

    it('accepts only an order-independent exact explicit client set', () => {
      expect(resolveManagedClientSelection(
        ['zcode', 'codex'],
        true,
        ['codex', 'zcode'],
      )).toEqual(['codex', 'zcode']);
      expect(() => resolveManagedClientSelection(
        ['codex'],
        true,
        ['codex', 'zcode'],
      )).toThrow(/exactly match/);
      expect(() => resolveManagedClientSelection(
        ['codex', 'zcode', 'trae'],
        true,
        ['codex', 'zcode'],
      )).toThrow(/exactly match/);
    });

    it('rejects missing, duplicate, or unknown recorded client sets', () => {
      expect(() => resolveManagedClientSelection([], false, []))
        .toThrow(/missing or empty/);
      expect(() => resolveManagedClientSelection([], false, ['codex', 'codex']))
        .toThrow(/duplicates/);
      expect(() => resolveManagedClientSelection([], false, ['codex', 'unknown']))
        .toThrow(/unknown client/);
    });
  });

  describe('client config rollback', () => {
    it('restores an existing config byte-for-byte and is idempotent', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      const original = `${JSON.stringify({ keep: true }, null, 2)}\n`;
      writeFileSync(zcodeConfig, original, { mode: 0o600 });

      const change = await configureZcode(controller, TOKEN_FILE_PATH, false);
      expect(readFileSync(zcodeConfig, 'utf8')).not.toBe(original);

      await expect(restoreClientConfigBackup(change)).resolves.toMatchObject({
        status: 'RESTORED',
        configPath: zcodeConfig,
      });
      expect(readFileSync(zcodeConfig, 'utf8')).toBe(original);
      await expect(restoreClientConfigBackup(change)).resolves.toMatchObject({
        status: 'ALREADY_RESTORED',
      });
      unlinkSync(change.backupPath);
      await expect(restoreClientConfigBackup(change)).resolves.toMatchObject({
        status: 'ALREADY_RESTORED',
      });
    });

    it('removes a config created by the failed operation and is idempotent', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      const change = await configureZcode(controller, TOKEN_FILE_PATH, false);
      expect(existsSync(zcodeConfig)).toBe(true);

      await expect(restoreClientConfigBackup(change)).resolves.toMatchObject({
        status: 'REMOVED',
      });
      expect(existsSync(zcodeConfig)).toBe(false);
      await expect(restoreClientConfigBackup(change)).resolves.toMatchObject({
        status: 'ALREADY_REMOVED',
      });
    });

    it('fails closed instead of overwriting a user change made after installation', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      writeFileSync(zcodeConfig, '{"keep":true}\n', { mode: 0o600 });
      const change = await configureZcode(controller, TOKEN_FILE_PATH, false);
      const userChange = '{"user":"changed-after-install"}\n';
      writeFileSync(zcodeConfig, userChange, { mode: 0o600 });

      await expect(restoreClientConfigBackup(change)).rejects.toThrow(
        /changed after installation/,
      );
      expect(readFileSync(zcodeConfig, 'utf8')).toBe(userChange);
    });

    it('fails closed when the recorded backup is missing', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      writeFileSync(zcodeConfig, '{"keep":true}\n', { mode: 0o600 });
      const change = await configureZcode(controller, TOKEN_FILE_PATH, false);
      expect(change.backupPath).toBeTruthy();
      unlinkSync(change.backupPath);

      await expect(restoreClientConfigBackup(change)).rejects.toThrow(
        /failed to open client config safely/,
      );
      expect(readFileSync(zcodeConfig, 'utf8')).toContain(MCP_SERVER_KEY);
    });
  });

  describe('read-only Controller network verification', () => {
    it('rejects an empty successful Controller response', async () => {
      vi.stubGlobal('fetch', vi.fn()
        .mockResolvedValueOnce(new Response('', { status: 200 }))
        .mockResolvedValueOnce(new Response(JSON.stringify({ proxies: {} }), { status: 200 })));

      await expect(verifyControllerReadOnly(controller)).resolves.toBe(false);
    });

    it('uses the delay endpoint without changing proxy selection', async () => {
      const fetchMock = vi.fn()
        .mockResolvedValueOnce(new Response(JSON.stringify({
          proxies: { GLOBAL: { type: 'Selector', now: 'Proxy A' } },
        }), { status: 200, headers: { 'content-type': 'application/json' } }))
        .mockResolvedValueOnce(new Response(JSON.stringify({ delay: 123 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }));
      vi.stubGlobal('fetch', fetchMock);

      await expect(verifyControllerNetworkReadOnly(controller)).resolves.toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      const delayUrl = new URL(String(fetchMock.mock.calls[1][0]));
      expect(delayUrl.pathname).toBe('/proxies/GLOBAL/delay');
      expect(delayUrl.searchParams.get('url')).toBe('https://www.gstatic.com/generate_204');
      expect(fetchMock.mock.calls.every((call) => (call[1] as RequestInit).method === undefined)).toBe(true);
    });

    it('rejects a non-loopback Controller before issuing a request', async () => {
      const fetchMock = vi.fn();
      vi.stubGlobal('fetch', fetchMock);
      await expect(verifyControllerNetworkReadOnly({
        controllerUrl: 'http://192.0.2.10:9090',
        controllerSecret: 'redacted',
      })).rejects.toThrow(/loopback/);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });

  // ===========================================================================
  // P1-4: Codex/ZCode/TRAE 更新不破坏其他 MCP 配置
  // ===========================================================================

  describe('client config non-destruction: configure preserves other MCP servers', () => {
    it('configureCodex preserves existing [mcp_servers.other] and user content', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      const existing = [
        '# user config',
        'model = "gpt-4"',
        '',
        '[mcp_servers.other]',
        'command = "node"',
        'args = ["other.js"]',
        '',
        '[mcp_servers.other.env]',
        'API_KEY = "secret"',
        '',
      ].join('\n');
      writeFileSync(codexConfig, existing, { mode: 0o600 });

      await configureCodex(controller, TOKEN_FILE_PATH, false);

      const updated = readFileSync(codexConfig, 'utf8');
      // other server preserved
      expect(updated).toContain('[mcp_servers.other]');
      expect(updated).toContain('API_KEY = "secret"');
      // user content preserved
      expect(updated).toContain('model = "gpt-4"');
      // our managed block added
      expect(updated).toContain(`[mcp_servers.${MCP_SERVER_KEY}]`);
      expect(updated).toContain('CLASH_VERGE_ADAPTER_TOKEN_FILE');
      expect(updated).toContain('CLASH_CONTROLLER_URL');
      expect(updated).toContain('CLASH_CONTROLLER_SECRET');
    });

    it('configureCodex refuses an unmanaged clash-control table', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      const existing = '[mcp_servers.clash-control]\ncommand = "custom"\n';
      writeFileSync(codexConfig, existing, { mode: 0o600 });

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/unmanaged Codex/);
      expect(readFileSync(codexConfig, 'utf8')).toBe(existing);
    });

    it('configureCodex safely adopts the marker-free table emitted by codex mcp add', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      const existing = [
        'model = "keep"',
        '',
        '[mcp_servers.other]',
        'command = "other"',
        '',
        '[mcp_servers."clash-control"]',
        `command = ${JSON.stringify(nodePath())}`,
        `args = [${JSON.stringify(serverEntry())}]`,
        'startup_timeout_sec = 30.0',
        'enabled = true',
        '',
        '[mcp_servers."clash-control".env]',
        `CLASH_CONTROLLER_URL = ${JSON.stringify(controller.controllerUrl)}`,
        `CLASH_CONTROLLER_SECRET = ${JSON.stringify(controller.controllerSecret)}`,
        `CLASH_VERGE_ADAPTER_TOKEN_FILE = ${JSON.stringify(TOKEN_FILE_PATH)}`,
        '',
      ].join('\n');
      writeFileSync(codexConfig, existing, { mode: 0o600 });

      await configureCodex(controller, TOKEN_FILE_PATH, false);

      const updated = readFileSync(codexConfig, 'utf8');
      expect(updated).toContain('model = "keep"');
      expect(updated).toContain('[mcp_servers.other]');
      expect(updated.match(/\[mcp_servers\.clash-control\]/g)).toHaveLength(1);
      expect(updated).toContain('# BEGIN clash-control-mcp (managed)');
      expect(updated).not.toContain('[mcp_servers."clash-control"]');
    });

    it('configureCodex refuses a marker-free lookalike with another token file', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      const existing = [
        '[mcp_servers.clash-control]',
        `command = ${JSON.stringify(nodePath())}`,
        `args = [${JSON.stringify(serverEntry())}]`,
        '',
        '[mcp_servers.clash-control.env]',
        `CLASH_CONTROLLER_URL = ${JSON.stringify(controller.controllerUrl)}`,
        `CLASH_CONTROLLER_SECRET = ${JSON.stringify(controller.controllerSecret)}`,
        'CLASH_VERGE_ADAPTER_TOKEN_FILE = "/tmp/not-ours.json"',
        '',
      ].join('\n');
      writeFileSync(codexConfig, existing, { mode: 0o600 });

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/unmanaged Codex/);
      expect(readFileSync(codexConfig, 'utf8')).toBe(existing);
    });

    it.each([
      `[mcp_servers . 'clash-control']\ncommand = 'python'\n`,
      `mcp_servers.clash-control.command = 'python'\n`,
      `mcp_servers . 'clash-control' = { command = 'python' }\n`,
    ])('configureCodex refuses equivalent unmanaged TOML key syntax', async (existing) => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(codexConfig, existing, { mode: 0o600 });

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/unmanaged Codex/);
      expect(readFileSync(codexConfig, 'utf8')).toBe(existing);
    });

    it('configureCodex refuses a symlinked config without touching its target', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      const target = join(tempHome, 'dotfiles-config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(target, 'model = "keep"\n', { mode: 0o600 });
      symlinkSync(target, codexConfig);

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/non-symlink/);
      expect(readFileSync(target, 'utf8')).toBe('model = "keep"\n');
    });

    it('configureCodex refuses a hard-linked config that contains secrets', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      const linkedSource = join(tempHome, 'shared-config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(linkedSource, 'model = "keep"\n', { mode: 0o600 });
      linkSync(linkedSource, codexConfig);

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/link count 1/);
      expect(readFileSync(linkedSource, 'utf8')).toBe('model = "keep"\n');
    });

    it('configureCodex refuses an existing config whose mode can expose secrets', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(codexConfig, 'model = "keep"\n', { mode: 0o644 });
      chmodSync(codexConfig, 0o644);

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/mode 644 != 0600/);
      expect(readFileSync(codexConfig, 'utf8')).toBe('model = "keep"\n');
    });

    it('configureCodex refuses a group/world-writable config directory', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(codexConfig, 'model = "keep"\n', { mode: 0o600 });
      chmodSync(dirname(codexConfig), 0o777);

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/group\/world writable/);
      expect(readFileSync(codexConfig, 'utf8')).toBe('model = "keep"\n');
    });

    it('configureCodex detects a symlink swap after its safe read and never touches the target', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      const victim = join(tempHome, 'victim.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(codexConfig, 'model = "original"\n', { mode: 0o600 });
      writeFileSync(victim, 'must survive\n', { mode: 0o600 });

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false, {
        beforeWrite: async () => {
          unlinkSync(codexConfig);
          symlinkSync(victim, codexConfig);
        },
      })).rejects.toThrow(/non-symlink|open client config safely|changed during operation/);

      expect(readFileSync(victim, 'utf8')).toBe('must survive\n');
    });

    it('configureCodex detects an in-place concurrent config change before replacement', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      writeFileSync(codexConfig, 'model = "original"\n', { mode: 0o600 });

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false, {
        beforeWrite: async () => {
          writeFileSync(codexConfig, 'model = "concurrent"\n', { mode: 0o600 });
        },
      })).rejects.toThrow(/changed during operation/);

      expect(readFileSync(codexConfig, 'utf8')).toBe('model = "concurrent"\n');
    });

    it('configureCodex refuses a symlinked parent directory', async () => {
      const victimDir = mkdtempSync(join(tmpdir(), 'adapter-config-victim-'));
      try {
        symlinkSync(victimDir, join(tempHome, '.codex'));
        await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).rejects.toThrow(/symlink/);
        expect(existsSync(join(victimDir, 'config.toml'))).toBe(false);
      } finally {
        rmSync(victimDir, { recursive: true, force: true });
      }
    });

    it('persists the outer rollback intent before replacing a client config', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      const original = 'model = "keep"\n';
      writeFileSync(codexConfig, original, { mode: 0o600 });
      let callbackSawOriginal = false;

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false, {
        beforeWrite: async ({
          backupPath,
          installedHash,
          originalHash,
        }: {
          backupPath: string;
          installedHash: string;
          originalHash: string;
        }) => {
          callbackSawOriginal = readFileSync(codexConfig, 'utf8') === original;
          expect(readFileSync(backupPath, 'utf8')).toBe(original);
          expect(installedHash).toMatch(/^[a-f0-9]{64}$/);
          expect(originalHash).toMatch(/^[a-f0-9]{64}$/);
          throw new Error('outer journal unavailable');
        },
      })).rejects.toThrow(/outer journal unavailable/);

      expect(callbackSawOriginal).toBe(true);
      expect(readFileSync(codexConfig, 'utf8')).toBe(original);
    });

    it('Codex-only configuration does not probe ambiguous TRAE paths', async () => {
      delete process.env.TRAE_MCP_CONFIG;
      for (const path of [
        join(tempHome, 'Library', 'Application Support', 'TRAE SOLO CN', 'User', 'mcp.json'),
        join(tempHome, '.trae', 'mcp.json'),
      ]) {
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, '{}', { mode: 0o600 });
      }

      await expect(configureCodex(controller, TOKEN_FILE_PATH, false)).resolves.toBeDefined();
    });

    it('configureZcode preserves existing mcp.servers.other and user content', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      const existing = {
        version: '1.0',
        mcp: {
          servers: {
            other: {
              command: 'node',
              args: ['other.js'],
              env: { API_KEY: 'secret' },
            },
          },
        },
      };
      writeFileSync(zcodeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await configureZcode(controller, TOKEN_FILE_PATH, false);

      const updated = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      // other server preserved
      expect(updated.mcp.servers.other).toBeDefined();
      expect(updated.mcp.servers.other.env.API_KEY).toBe('secret');
      // user content preserved
      expect(updated.version).toBe('1.0');
      // our server added
      expect(updated.mcp.servers[MCP_SERVER_KEY]).toBeDefined();
      expect(updated.mcp.servers[MCP_SERVER_KEY].env.CLASH_VERGE_ADAPTER_TOKEN_FILE).toBe(TOKEN_FILE_PATH);
      expect(updated.mcp.servers[MCP_SERVER_KEY].env.CLASH_CONTROLLER_SECRET).toBe(controller.controllerSecret);
    });

    it('configureTrae preserves existing mcpServers.other and user content', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });
      const existing = {
        version: '1.0',
        mcpServers: {
          other: {
            command: 'node',
            args: ['other.js'],
            env: { API_KEY: 'secret' },
          },
        },
      };
      writeFileSync(traeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await configureTrae(controller, TOKEN_FILE_PATH, false);

      const updated = JSON.parse(readFileSync(traeConfig, 'utf8'));
      // other server preserved
      expect(updated.mcpServers.other).toBeDefined();
      expect(updated.mcpServers.other.env.API_KEY).toBe('secret');
      // user content preserved
      expect(updated.version).toBe('1.0');
      // our server added
      expect(updated.mcpServers[MCP_SERVER_KEY]).toBeDefined();
      expect(updated.mcpServers[MCP_SERVER_KEY].env.CLASH_VERGE_ADAPTER_TOKEN_FILE).toBe(TOKEN_FILE_PATH);
    });

    it('configureZcode adopts an exact legacy entry that predates TOKEN_FILE', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      const existing = {
        mcp: {
          servers: {
            [MCP_SERVER_KEY]: {
              command: process.execPath,
              args: [join(process.cwd(), 'dist', 'index.js')],
              env: {
                CLASH_CONTROLLER_URL: controller.controllerUrl,
                CLASH_CONTROLLER_SECRET: controller.controllerSecret,
              },
            },
          },
        },
      };
      writeFileSync(zcodeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await configureZcode(controller, TOKEN_FILE_PATH, false);

      const updated = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      expect(updated.mcp.servers[MCP_SERVER_KEY].env.CLASH_VERGE_ADAPTER_TOKEN_FILE)
        .toBe(TOKEN_FILE_PATH);
    });

    it('configureTrae preserves validated startup and run timeout overrides while adopting legacy entry', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });
      const existing = {
        mcpServers: {
          [MCP_SERVER_KEY]: {
            command: process.execPath,
            args: [join(process.cwd(), 'dist', 'index.js')],
            env: {
              CLASH_CONTROLLER_URL: controller.controllerUrl,
              CLASH_CONTROLLER_SECRET: controller.controllerSecret,
              START_MCP_TIMEOUT_MS: '60000',
              RUN_MCP_TIMEOUT_MS: '60000',
            },
          },
        },
      };
      writeFileSync(traeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await configureTrae(controller, TOKEN_FILE_PATH, false);

      const env = JSON.parse(readFileSync(traeConfig, 'utf8'))
        .mcpServers[MCP_SERVER_KEY].env;
      expect(env.CLASH_VERGE_ADAPTER_TOKEN_FILE).toBe(TOKEN_FILE_PATH);
      expect(env.START_MCP_TIMEOUT_MS).toBe('60000');
      expect(env.RUN_MCP_TIMEOUT_MS).toBe('60000');
    });

    it('configureTrae rejects legacy entries with unknown environment keys', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });
      const existing = {
        mcpServers: {
          [MCP_SERVER_KEY]: {
            command: process.execPath,
            args: [join(process.cwd(), 'dist', 'index.js')],
            env: {
              CLASH_CONTROLLER_URL: controller.controllerUrl,
              CLASH_CONTROLLER_SECRET: controller.controllerSecret,
              USER_OWNED_SETTING: 'keep-me',
            },
          },
        },
      };
      writeFileSync(traeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await expect(configureTrae(controller, TOKEN_FILE_PATH, false))
        .rejects.toThrow(/unmanaged TRAE/);
    });

    it('configureTrae rejects invalid timeout overrides in legacy entries', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });
      const existing = {
        mcpServers: {
          [MCP_SERVER_KEY]: {
            command: process.execPath,
            args: [join(process.cwd(), 'dist', 'index.js')],
            env: {
              CLASH_CONTROLLER_URL: controller.controllerUrl,
              CLASH_CONTROLLER_SECRET: controller.controllerSecret,
              START_MCP_TIMEOUT_MS: '999',
            },
          },
        },
      };
      writeFileSync(traeConfig, JSON.stringify(existing, null, 2), { mode: 0o600 });

      await expect(configureTrae(controller, TOKEN_FILE_PATH, false))
        .rejects.toThrow(/unmanaged TRAE/);
    });
  });

  // ===========================================================================
  // P1-4: 卸载不破坏其他 MCP 配置
  // ===========================================================================

  describe('client config non-destruction: uninstall preserves other MCP servers', () => {
    it('uninstallCodex removes only managed block, preserves other servers', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });

      // 先安装
      await configureCodex(controller, TOKEN_FILE_PATH, false);
      // 再添加另一个 server（模拟用户手动配置）
      let content = readFileSync(codexConfig, 'utf8');
      content += '\n[mcp_servers.user-manual]\ncommand = "python"\nargs = ["manual.py"]\n';
      writeFileSync(codexConfig, content, { mode: 0o600 });

      await uninstallCodex(false);

      const after = readFileSync(codexConfig, 'utf8');
      // managed block removed
      expect(after).not.toContain('BEGIN clash-control-mcp');
      expect(after).not.toContain(`[mcp_servers.${MCP_SERVER_KEY}]`);
      // other server preserved
      expect(after).toContain('[mcp_servers.user-manual]');
      expect(after).toContain('python');
    });

    it('uninstallZcode removes only clash-control key, preserves other servers', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });

      await configureZcode(controller, TOKEN_FILE_PATH, false);
      // 添加另一个 server
      const data = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      data.mcp.servers['user-manual'] = { command: 'python', args: ['manual.py'] };
      writeFileSync(zcodeConfig, JSON.stringify(data, null, 2), { mode: 0o600 });

      await uninstallZcode(false);

      const after = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      expect(after.mcp.servers[MCP_SERVER_KEY]).toBeUndefined();
      expect(after.mcp.servers['user-manual']).toBeDefined();
      expect(after.mcp.servers['user-manual'].command).toBe('python');
    });

    it('uninstallTrae removes only clash-control key, preserves other servers', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });

      await configureTrae(controller, TOKEN_FILE_PATH, false);
      const data = JSON.parse(readFileSync(traeConfig, 'utf8'));
      data.mcpServers['user-manual'] = { command: 'python', args: ['manual.py'] };
      writeFileSync(traeConfig, JSON.stringify(data, null, 2), { mode: 0o600 });

      await uninstallTrae(false);

      const after = JSON.parse(readFileSync(traeConfig, 'utf8'));
      expect(after.mcpServers[MCP_SERVER_KEY]).toBeUndefined();
      expect(after.mcpServers['user-manual']).toBeDefined();
    });

    it('uninstalls the journal-recorded custom TRAE path after the override disappears', async () => {
      const customTraeConfig = join(tempHome, 'custom-trae', 'mcp.json');
      process.env.TRAE_MCP_CONFIG = customTraeConfig;
      await configureTrae(controller, TOKEN_FILE_PATH, false);

      delete process.env.TRAE_MCP_CONFIG;
      const defaultTraeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(defaultTraeConfig), { recursive: true });
      const defaultContent = JSON.stringify({
        mcpServers: { other: { command: 'node', args: ['other.js'] } },
      }, null, 2) + '\n';
      writeFileSync(defaultTraeConfig, defaultContent, { mode: 0o600 });

      await uninstallTrae(false, { configPath: customTraeConfig });

      const customAfter = JSON.parse(readFileSync(customTraeConfig, 'utf8'));
      expect(customAfter.mcpServers[MCP_SERVER_KEY]).toBeUndefined();
      expect(readFileSync(defaultTraeConfig, 'utf8')).toBe(defaultContent);
    });

    it('verifies the recorded custom TRAE path after the override disappears', async () => {
      const customTraeConfig = join(tempHome, 'custom-trae-verify', 'mcp.json');
      process.env.TRAE_MCP_CONFIG = customTraeConfig;
      await configureTrae(controller, TOKEN_FILE_PATH, false);

      delete process.env.TRAE_MCP_CONFIG;
      const defaultTraeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(defaultTraeConfig), { recursive: true });
      writeFileSync(defaultTraeConfig, JSON.stringify({ mcpServers: {} }, null, 2) + '\n', { mode: 0o600 });

      await expect(verifyTrae(customTraeConfig)).resolves.toBe(true);
    });

    it('updates an exact journal-recorded TRAE path without rediscovering a new path', async () => {
      const recordedTraeConfig = join(tempHome, 'recorded-trae', 'mcp.json');
      process.env.TRAE_MCP_CONFIG = recordedTraeConfig;
      await configureTrae(controller, TOKEN_FILE_PATH, false);
      const before = readFileSync(recordedTraeConfig, 'utf8');

      delete process.env.TRAE_MCP_CONFIG;
      for (const path of [
        join(tempHome, 'Library', 'Application Support', 'TRAE SOLO CN', 'User', 'mcp.json'),
        join(tempHome, '.trae', 'mcp.json'),
      ]) {
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, '{}\n', { mode: 0o600 });
      }

      await expect(configureTrae(
        { ...controller, controllerUrl: 'http://127.0.0.1:9098' },
        TOKEN_FILE_PATH,
        false,
        { configPath: recordedTraeConfig },
      )).resolves.toMatchObject({ configPath: recordedTraeConfig });
      expect(readFileSync(recordedTraeConfig, 'utf8')).not.toBe(before);
      expect(readFileSync(recordedTraeConfig, 'utf8')).toContain('127.0.0.1:9098');
    });

    it('uninstallZcode refuses to delete a user-taken-over clash-control key', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      await configureZcode(controller, TOKEN_FILE_PATH, false);
      const data = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      data.mcp.servers[MCP_SERVER_KEY] = { command: 'python', args: ['user-server.py'] };
      writeFileSync(zcodeConfig, JSON.stringify(data, null, 2), { mode: 0o600 });

      await expect(uninstallZcode(false)).rejects.toThrow(/not owned/);
      const after = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      expect(after.mcp.servers[MCP_SERVER_KEY].command).toBe('python');
    });

    it('uninstallTrae refuses to delete a user-taken-over clash-control key', async () => {
      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      mkdirSync(dirname(traeConfig), { recursive: true });
      await configureTrae(controller, TOKEN_FILE_PATH, false);
      const data = JSON.parse(readFileSync(traeConfig, 'utf8'));
      data.mcpServers[MCP_SERVER_KEY] = { command: 'python', args: ['user-server.py'] };
      writeFileSync(traeConfig, JSON.stringify(data, null, 2), { mode: 0o600 });

      await expect(uninstallTrae(false)).rejects.toThrow(/not owned/);
      const after = JSON.parse(readFileSync(traeConfig, 'utf8'));
      expect(after.mcpServers[MCP_SERVER_KEY].command).toBe('python');
    });

    it('uninstallCodex refuses an altered managed block', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      await configureCodex(controller, TOKEN_FILE_PATH, false);
      const altered = readFileSync(codexConfig, 'utf8').replace(
        /^command = .*$/m,
        'command = "python"',
      );
      writeFileSync(codexConfig, altered, { mode: 0o600 });

      await expect(uninstallCodex(false)).rejects.toThrow(/not owned/);
      expect(readFileSync(codexConfig, 'utf8')).toContain('command = "python"');
    });

    it('uninstallCodex rejects commented canonical lines that try to disguise an altered block', async () => {
      const codexConfig = join(tempHome, '.codex', 'config.toml');
      mkdirSync(dirname(codexConfig), { recursive: true });
      await configureCodex(controller, TOKEN_FILE_PATH, false);
      const original = readFileSync(codexConfig, 'utf8');
      const canonicalCommand = original.match(/^command = .*$/m)?.[0];
      expect(canonicalCommand).toBeTruthy();
      const altered = original.replace(
        canonicalCommand!,
        `# ${canonicalCommand}\ncommand = "python"`,
      );
      writeFileSync(codexConfig, altered, { mode: 0o600 });

      await expect(uninstallCodex(false)).rejects.toThrow(/not owned/);
      expect(readFileSync(codexConfig, 'utf8')).toContain('command = "python"');
    });

    it('uninstallZcode rejects extra user fields on an otherwise managed server', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      await configureZcode(controller, TOKEN_FILE_PATH, false);
      const data = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      data.mcp.servers[MCP_SERVER_KEY].userNote = 'taken over';
      writeFileSync(zcodeConfig, JSON.stringify(data, null, 2), { mode: 0o600 });

      await expect(uninstallZcode(false)).rejects.toThrow(/not owned/);
      expect(JSON.parse(readFileSync(zcodeConfig, 'utf8')).mcp.servers[MCP_SERVER_KEY].userNote)
        .toBe('taken over');
    });

    it('persists uninstall rollback intent before replacing a managed client config', async () => {
      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      mkdirSync(dirname(zcodeConfig), { recursive: true });
      await configureZcode(controller, TOKEN_FILE_PATH, false);
      const original = readFileSync(zcodeConfig, 'utf8');

      await expect(uninstallZcode(false, {
        beforeWrite: async ({ installedExists, installedHash, changed }: {
          installedExists: boolean;
          installedHash: string;
          changed: boolean;
        }) => {
          expect(installedExists).toBe(true);
          expect(installedHash).toMatch(/^[a-f0-9]{64}$/);
          expect(changed).toBe(true);
          expect(readFileSync(zcodeConfig, 'utf8')).toBe(original);
          throw new Error('outer uninstall journal unavailable');
        },
      })).rejects.toThrow(/outer uninstall journal unavailable/);

      expect(readFileSync(zcodeConfig, 'utf8')).toBe(original);
    });
  });

  // ===========================================================================
  // P1-4: 重复 install/upgrade/uninstall 幂等
  // ===========================================================================

  describe('idempotency: repeated install/uninstall', () => {
    it('serializes Adapter operations with an exclusive lock', () => {
      const lockDir = join(tempHome, 'adapter-lock');
      const release = acquireAdapterOperationLock(lockDir);
      expect(() => acquireAdapterOperationLock(lockDir)).toThrow(/another Adapter operation/);
      release();
      const releaseAgain = acquireAdapterOperationLock(lockDir);
      releaseAgain();
    });

    it('never releases a lock file whose ownership token changed', () => {
      const lockDir = join(tempHome, 'adapter-lock-owner');
      const release = acquireAdapterOperationLock(lockDir);
      const lockRoot = join(lockDir, 'operation-locks');
      const [lockName] = readdirSync(lockRoot).filter((name) => name.endsWith('.lock'));
      const lockPath = join(lockRoot, lockName);
      unlinkSync(lockPath);
      writeFileSync(lockPath, JSON.stringify({
        pid: process.pid,
        createdAt: Date.now(),
        token: 'replacement-owner-token-0000000000000000',
      }), { mode: 0o600 });

      release();
      expect(existsSync(lockPath)).toBe(true);
    });

    it('rejects an ancestor symlink before creating an operation lock below it', () => {
      const victimDir = mkdtempSync(join(tmpdir(), 'adapter-lock-victim-'));
      const linkedParent = join(tempHome, 'linked-lock-parent');
      try {
        symlinkSync(victimDir, linkedParent);
        expect(() => acquireAdapterOperationLock(join(linkedParent, 'adapter'))).toThrow(/symlink/);
        expect(existsSync(join(victimDir, 'adapter'))).toBe(false);
      } finally {
        rmSync(victimDir, { recursive: true, force: true });
      }
    });

    it('requires TRAE_MCP_CONFIG to be a canonical absolute path', () => {
      process.env.TRAE_MCP_CONFIG = 'relative/trae/mcp.json';
      expect(() => getClientConfigPaths(['trae'])).toThrow(/canonical absolute/);
    });

    it('dry-run does not create client config directories', async () => {
      await configureCodex(controller, TOKEN_FILE_PATH, true);
      await configureZcode(controller, TOKEN_FILE_PATH, true);
      await configureTrae(controller, TOKEN_FILE_PATH, true);
      expect(existsSync(join(tempHome, '.codex'))).toBe(false);
      expect(existsSync(join(tempHome, '.zcode'))).toBe(false);
      expect(existsSync(join(tempHome, '.trae'))).toBe(false);
    });

    it('configureCodex is idempotent — running twice produces one managed block', async () => {
      await configureCodex(controller, TOKEN_FILE_PATH, false);
      await configureCodex(controller, TOKEN_FILE_PATH, false);

      const codexConfig = join(tempHome, '.codex', 'config.toml');
      const content = readFileSync(codexConfig, 'utf8');
      const blockCount = (content.match(/BEGIN clash-control-mcp/g) || []).length;
      const endCount = (content.match(/END clash-control-mcp/g) || []).length;
      expect(blockCount).toBe(1);
      expect(endCount).toBe(1);
      // 只有一个 clash-control server section
      const serverCount = (content.match(/\[mcp_servers\.clash-control\]/g) || []).length;
      expect(serverCount).toBe(1);
    });

    it('configureZcode is idempotent — running twice produces one server key', async () => {
      await configureZcode(controller, TOKEN_FILE_PATH, false);
      await configureZcode(controller, TOKEN_FILE_PATH, false);

      const zcodeConfig = join(tempHome, '.zcode', 'cli', 'config.json');
      const data = JSON.parse(readFileSync(zcodeConfig, 'utf8'));
      expect(Object.keys(data.mcp.servers)).toHaveLength(1);
      expect(data.mcp.servers[MCP_SERVER_KEY]).toBeDefined();
    });

    it('configureTrae is idempotent — running twice produces one server key', async () => {
      await configureTrae(controller, TOKEN_FILE_PATH, false);
      await configureTrae(controller, TOKEN_FILE_PATH, false);

      const traeConfig = join(tempHome, '.trae', 'mcp.json');
      const data = JSON.parse(readFileSync(traeConfig, 'utf8'));
      expect(Object.keys(data.mcpServers)).toHaveLength(1);
      expect(data.mcpServers[MCP_SERVER_KEY]).toBeDefined();
    });

    it('uninstallCodex is idempotent — running twice without install does not error', async () => {
      // 第一次卸载（无配置文件）不应报错
      await expect(uninstallCodex(false)).resolves.not.toThrow();
      // 创建配置后安装，再卸载两次
      await configureCodex(controller, TOKEN_FILE_PATH, false);
      await uninstallCodex(false);
      await expect(uninstallCodex(false)).resolves.not.toThrow();
    });

    it('writeCredentialsAtomic is idempotent — writing twice produces same content', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-idempotent-'));
      try {
        const creds = makeValidCreds();
        await writeCredentialsAtomic(creds, false, tempDir);
        const firstContent = readFileSync(join(tempDir, 'credentials.json'), 'utf8');

        await writeCredentialsAtomic(creds, false, tempDir);
        const secondContent = readFileSync(join(tempDir, 'credentials.json'), 'utf8');

        expect(secondContent).toBe(firstContent);
        // 文件权限仍为 0600
        const st = statSync(join(tempDir, 'credentials.json'));
        expect(st.mode & 0o777).toBe(0o600);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });

  // ===========================================================================
  // P1-4: 安装事务故障注入 — 路径不可创建时不留残留
  // ===========================================================================

  describe('installation transaction fault injection', () => {
    it('accepts only private install manifests whose App backup stays under the backup root', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-safety-'));
      try {
        const outside = join(root, 'outside.app');
        const backups = join(root, 'backups');
        mkdirSync(outside, { recursive: true });
        mkdirSync(backups, { recursive: true });
        const manifestPath = join(backups, 'manifest-2026.json');
        writeFileSync(manifestPath, JSON.stringify({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'pending',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath: outside,
        }), { mode: 0o600 });
        expect(await findLatestOfficialBackupManifest(backups)).toBeNull();

        const inside = join(backups, 'apps', 'official.app');
        mkdirSync(inside, { recursive: true });
        writeFileSync(manifestPath, JSON.stringify({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'pending',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath: inside,
        }), { mode: 0o600 });
        expect((await findLatestOfficialBackupManifest(backups))?.manifest.appBackupPath).toBe(inside);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('rejects a backup root whose ancestor is a symlink', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-root-link-'));
      try {
        const realParent = join(root, 'real-parent');
        const realBackups = join(realParent, 'backups');
        const linkedParent = join(root, 'linked-parent');
        const backup = join(realBackups, 'apps', 'official.app');
        mkdirSync(backup, { recursive: true });
        writeFileSync(join(realBackups, 'manifest-2026.json'), JSON.stringify({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'pending',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath: join(linkedParent, 'backups', 'apps', 'official.app'),
        }), { mode: 0o600 });
        symlinkSync(realParent, linkedParent);

        await expect(findLatestOfficialBackupManifest(join(linkedParent, 'backups')))
          .rejects.toThrow(/symlink/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('rejects a symlinked apps directory instead of following its transaction journal', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-apps-link-'));
      try {
        const outsideApps = join(root, 'outside-apps');
        const operationDir = join(outsideApps, 'install-2026');
        const linkedApps = join(root, 'apps');
        const backup = join(linkedApps, 'install-2026', 'Clash Verge.app');
        mkdirSync(join(operationDir, 'Clash Verge.app'), { recursive: true });
        writeFileSync(join(operationDir, 'transaction.json'), JSON.stringify({
          schemaVersion: 1,
          kind: 'install',
          state: 'COMMITTED',
          operationId: 'install-2026',
          targetApp: '/Applications/Clash Verge.app',
          backupApp: backup,
        }), { mode: 0o600 });
        symlinkSync(outsideApps, linkedApps);

        await expect(findLatestOfficialBackupManifest(root)).rejects.toThrow(/symlink/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('ignores a manifest whose file or App backup ancestry is symlinked', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-candidate-link-'));
      try {
        const outside = join(root, 'outside');
        const outsideBackup = join(outside, 'official.app');
        mkdirSync(outsideBackup, { recursive: true });
        symlinkSync(outside, join(root, 'linked-backups'));

        const linkedBackupManifest = join(root, 'manifest-2026-02.json');
        writeFileSync(linkedBackupManifest, JSON.stringify({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'pending',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath: join(root, 'linked-backups', 'official.app'),
        }), { mode: 0o600 });

        const outsideManifest = join(outside, 'manifest.json');
        writeFileSync(outsideManifest, readFileSync(linkedBackupManifest), { mode: 0o600 });
        symlinkSync(outsideManifest, join(root, 'manifest-2026-01.json'));

        expect(await findLatestOfficialBackupManifest(root)).toBeNull();
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('rejects group/world-writable recovery roots', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-mode-'));
      try {
        chmodSync(root, 0o777);
        await expect(findLatestOfficialBackupManifest(root)).rejects.toThrow(/group\/world writable/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('recovers uninstall metadata from a committed App journal if the outer manifest was interrupted', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-fallback-'));
      try {
        const operationDir = join(root, 'apps', 'install-2026');
        const backup = join(operationDir, 'Clash Verge.app');
        mkdirSync(backup, { recursive: true });
        const journalPath = join(operationDir, 'transaction.json');
        writeFileSync(journalPath, JSON.stringify({
          schemaVersion: 1,
          kind: 'install',
          state: 'COMMITTED',
          operationId: 'install-2026',
          targetApp: '/Applications/Clash Verge.app',
          backupApp: backup,
        }), { mode: 0o600 });

        const recovery = await findLatestOfficialBackupManifest(root);
        expect(recovery?.path).toBe(journalPath);
        expect(recovery?.manifest.appBackupPath).toBe(backup);
        expect(recovery?.manifest.originalApp.appPath).toBe('/Applications/Clash Verge.app');
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('does not resurrect a committed App journal after its outer install manifest was restored', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-consumed-'));
      try {
        const operationDir = join(root, 'apps', 'install-2026');
        const backup = join(operationDir, 'Clash Verge.app');
        mkdirSync(backup, { recursive: true });
        writeFileSync(join(operationDir, 'transaction.json'), JSON.stringify({
          schemaVersion: 1,
          kind: 'install',
          state: 'COMMITTED',
          operationId: 'install-2026',
          targetApp: '/Applications/Clash Verge.app',
          backupApp: backup,
        }), { mode: 0o600 });
        writeFileSync(join(root, 'manifest-2026.json'), JSON.stringify({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'completed',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath: backup,
        }), { mode: 0o600 });

        expect(await findLatestOfficialBackupManifest(root)).toBeNull();
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('includeRestored selects the newest eligible manifest across pending and completed lineages', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-newest-'));
      try {
        const oldBackup = join(root, 'apps', 'old.app');
        const newBackup = join(root, 'apps', 'new.app');
        mkdirSync(oldBackup, { recursive: true });
        mkdirSync(newBackup, { recursive: true });
        const base = (appBackupPath: string, restoration: string) => ({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration,
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath,
        });
        writeFileSync(
          join(root, 'manifest-2026-01-01.json'),
          JSON.stringify(base(oldBackup, 'pending')),
          { mode: 0o600 },
        );
        writeFileSync(
          join(root, 'manifest-2026-02-01.json'),
          JSON.stringify(base(newBackup, 'completed')),
          { mode: 0o600 },
        );

        const found = await findLatestOfficialBackupManifest(root, { includeRestored: true });
        expect(found?.manifest.appBackupPath).toBe(newBackup);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('finds the exact acceptance-linked lineage instead of substituting a newer manifest', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-manifest-linked-'));
      try {
        const linkedBackup = join(root, 'apps', 'linked.app');
        const unrelatedBackup = join(root, 'apps', 'unrelated.app');
        mkdirSync(linkedBackup, { recursive: true });
        mkdirSync(unrelatedBackup, { recursive: true });
        const base = (appBackupPath: string) => ({
          schemaVersion: 1,
          kind: 'adapter-install-manifest',
          operation: 'install',
          restoration: 'pending',
          originalApp: { appPath: '/Applications/Clash Verge.app' },
          appBackupPath,
        });
        writeFileSync(
          join(root, 'manifest-2026-01-01.json'),
          JSON.stringify({
            ...base(linkedBackup),
            acceptanceJournalPath: '/private/tmp/acceptance/active.acceptance.json',
            acceptanceOperationId: 'accept-linked-operation-0001',
          }),
          { mode: 0o600 },
        );
        writeFileSync(
          join(root, 'manifest-2026-02-01.json'),
          JSON.stringify(base(unrelatedBackup)),
          { mode: 0o600 },
        );

        const found = await findLatestOfficialBackupManifest(root, {
          linkedAcceptance: {
            journalField: 'acceptanceJournalPath',
            operationField: 'acceptanceOperationId',
            journalPath: '/private/tmp/acceptance/active.acceptance.json',
            operationId: 'accept-linked-operation-0001',
          },
        });
        expect(found?.manifest.appBackupPath).toBe(linkedBackup);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it('writeCredentialsAtomic to a path under a file fails (parent is not a directory)', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-fault-'));
      try {
        // 创建一个文件作为"阻挡"——不能在其下创建子目录
        const blocker = join(tempDir, 'blocker-file');
        writeFileSync(blocker, 'I am a file, not a directory');
        const invalidDir = join(blocker, 'subdir'); // mkdir 递归将失败

        await expect(
          writeCredentialsAtomic(makeValidCreds(), false, invalidDir),
        ).rejects.toThrow();

        // 不应创建任何文件在 blocker 下
        expect(existsSync(join(invalidDir, 'credentials.json'))).toBe(false);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('readCredentialsStrict on missing file throws clear error', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-read-missing-'));
      try {
        const missingPath = join(tempDir, 'nonexistent.json');
        await expect(readCredentialsStrict(missingPath)).rejects.toThrow(/not found/);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('readCredentialsStrict rejects a credentials path below an ancestor symlink', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-creds-parent-link-'));
      const realRoot = mkdtempSync(join(tmpdir(), 'adapter-creds-real-'));
      try {
        await writeCredentialsAtomic(makeValidCreds(), false, realRoot);
        const linkedParent = join(root, 'linked-parent');
        symlinkSync(realRoot, linkedParent);

        await expect(readCredentialsStrict(join(linkedParent, 'credentials.json')))
          .rejects.toThrow(/symlink/);
        await expect(readCredentialsStrict(join(realRoot, 'credentials.json')))
          .resolves.toMatchObject({ installationId: VALID_UUID });
      } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(realRoot, { recursive: true, force: true });
      }
    });

    it('removeCredentialsAndLeases on empty directory does not error', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-cleanup-'));
      try {
        await expect(removeCredentialsAndLeases(false, tempDir)).resolves.not.toThrow();
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('writeCredentialsAtomic then removeCredentialsAndLeases cleans up properly', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-write-cleanup-'));
      try {
        await writeCredentialsAtomic(makeValidCreds(), false, tempDir);
        expect(existsSync(join(tempDir, 'credentials.json'))).toBe(true);

        await removeCredentialsAndLeases(false, tempDir);
        expect(existsSync(join(tempDir, 'credentials.json'))).toBe(false);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('removeCredentialsAndLeases never follows a leases directory symlink', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-cleanup-link-'));
      const victimDir = mkdtempSync(join(tmpdir(), 'adapter-creds-victim-'));
      try {
        writeFileSync(join(victimDir, 'KEEP.txt'), 'must survive');
        symlinkSync(victimDir, join(tempDir, 'leases'));

        const result = await removeCredentialsAndLeases(false, tempDir);
        expect(result.ok).toBe(true);
        expect(readFileSync(join(victimDir, 'KEEP.txt'), 'utf8')).toBe('must survive');
        expect(existsSync(join(tempDir, 'leases'))).toBe(false);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
        rmSync(victimDir, { recursive: true, force: true });
      }
    });

    it('removeCredentialsAndLeases rejects an ancestor symlink without deleting victim files', async () => {
      const root = mkdtempSync(join(tmpdir(), 'adapter-cleanup-parent-link-'));
      const victimRoot = mkdtempSync(join(tmpdir(), 'adapter-cleanup-victim-'));
      try {
        const victimAdapter = join(victimRoot, 'adapter');
        mkdirSync(join(victimAdapter, 'leases'), { recursive: true, mode: 0o700 });
        chmodSync(victimAdapter, 0o700);
        writeFileSync(join(victimAdapter, 'credentials.json'), 'must survive', { mode: 0o600 });
        writeFileSync(join(victimAdapter, 'leases', 'KEEP.txt'), 'must survive', { mode: 0o600 });
        const linkedParent = join(root, 'linked-parent');
        symlinkSync(victimRoot, linkedParent);

        await expect(removeCredentialsAndLeases(false, join(linkedParent, 'adapter')))
          .rejects.toThrow(/symlink/);
        expect(readFileSync(join(victimAdapter, 'credentials.json'), 'utf8')).toBe('must survive');
        expect(readFileSync(join(victimAdapter, 'leases', 'KEEP.txt'), 'utf8')).toBe('must survive');
      } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(victimRoot, { recursive: true, force: true });
      }
    });

    it('writeCredentialsAtomic does not leave .tmp files on success', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-no-tmp-'));
      try {
        await writeCredentialsAtomic(makeValidCreds(), false, tempDir);

        const entries = readdirSync(tempDir);
        const tmpFiles = entries.filter((f) => f.includes('.tmp'));
        expect(tmpFiles).toHaveLength(0);
        expect(entries).toContain('credentials.json');
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });

  // ===========================================================================
  // P1-4: 安装后启动 MCP initialize/tools-list 握手
  // ===========================================================================

  describe('MCP subprocess handshake (spawnMcpAndHandshake)', () => {
    // 这些测试需要 dist/index.js 已构建
    const serverEntry = join(process.cwd(), 'dist', 'index.js');

    it('succeeds with valid env (CLASH_CONTROLLER_SECRET set) and returns tools', async () => {
      // 确保构建产物存在
      if (!existsSync(serverEntry)) {
        console.warn('Skipping MCP handshake test: dist/index.js not found. Run npm run build first.');
        return;
      }

      const env = {
        CLASH_CONTROLLER_URL: 'http://127.0.0.1:9097',
        CLASH_CONTROLLER_SECRET: 'test-secret-for-handshake-32!',
        // 不设置 ADAPTER_TOKEN_FILE — resolveAdapterConfig 返回 null，不影响启动
      };

      const result = await spawnMcpAndHandshake(env, 15000, { callCapabilities: true });
      expect(result.ok).toBe(true);
      expect(result.error).toBeNull();
      expect(result.capabilitiesResult).toBeTruthy();
      expect(result.tools.length).toBeGreaterThan(0);
      // 验证返回的 tools 中有 clash.* 前缀的工具
      const toolNames = result.tools.map((t: { name: string }) => t.name);
      expect(toolNames.some((n: string) => n.startsWith('clash.'))).toBe(true);
    }, 20000);

    it('fails when CLASH_CONTROLLER_SECRET is missing (MCP exits with error)', async () => {
      if (!existsSync(serverEntry)) {
        console.warn('Skipping MCP handshake failure test: dist/index.js not found.');
        return;
      }

      // 不设置 CLASH_CONTROLLER_SECRET
      const env = {
        CLASH_CONTROLLER_URL: 'http://127.0.0.1:9097',
      };

      const result = await spawnMcpAndHandshake(env, 10000);
      expect(result.ok).toBe(false);
      expect(result.error).toBeTruthy();
      // MCP 应该因为缺少 SECRET 而退出
      expect(result.error).toMatch(/exit|SECRET|error|timed out/i);
    }, 15000);
  });

  // ===========================================================================
  // P1-4: 凭据文件安全属性验证
  // ===========================================================================

  describe('credentials file security properties', () => {
    it('writeCredentialsAtomic produces file with mode 0600 and directory 0700', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-security-'));
      try {
        await writeCredentialsAtomic(makeValidCreds(), false, tempDir);

        const credPath = join(tempDir, 'credentials.json');
        const credStat = statSync(credPath);
        expect(credStat.mode & 0o777).toBe(0o600);
        expect(credStat.nlink).toBe(1);

        const dirStat = statSync(tempDir);
        expect(dirStat.mode & 0o777).toBe(0o700);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('readCredentialsStrict rejects file with mode 0644', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-mode-'));
      try {
        const credPath = join(tempDir, 'credentials.json');
        writeFileSync(credPath, JSON.stringify(makeValidCreds()), { mode: 0o644 });
        chmodSync(credPath, 0o644);

        await expect(readCredentialsStrict(credPath)).rejects.toThrow(/mode/);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('readCredentialsStrict accepts valid credentials written by writeCredentialsAtomic', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-roundtrip-'));
      try {
        const creds = makeValidCreds();
        await writeCredentialsAtomic(creds, false, tempDir);

        const read = await readCredentialsStrict(join(tempDir, 'credentials.json'));
        expect(read.token).toBe(VALID_TOKEN);
        expect(read.protocolVersion).toBe('v1');
        expect(read.endpoint).toBe(VALID_ENDPOINT);
        expect(read.installationId).toBe(VALID_UUID);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it.each([
      ['unsupported protocol', { protocolVersion: 'v2' }, /protocolVersion/],
      ['non-canonical endpoint', { endpoint: 'http://127.0.0.1:33331/adapter' }, /endpoint/],
      ['timestamp before 2024-01-01', { createdAt: 1 }, /createdAt/],
      ['timestamp more than 60 seconds in the future', { createdAt: Date.now() + 90_000 }, /createdAt/],
      ['unknown field', { unexpected: true }, /unknown fields/],
    ])('readCredentialsStrict rejects %s', async (_label, override, expected) => {
      const tempDir = mkdtempSync(join(tmpdir(), 'adapter-creds-invalid-'));
      try {
        await writeCredentialsAtomic({ ...makeValidCreds(), ...override }, false, tempDir);
        await expect(readCredentialsStrict(join(tempDir, 'credentials.json'))).rejects.toThrow(expected as RegExp);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('published credentials schema matches the runtime credential contract', () => {
      const schema = JSON.parse(
        readFileSync(join(process.cwd(), 'adapter-credentials.schema.json'), 'utf8'),
      ) as Record<string, any>;
      const properties = schema.properties as Record<string, any>;

      expect(schema.additionalProperties).toBe(false);
      expect(properties.protocolVersion.const).toBe('v1');
      expect(properties.endpoint.const).toBe(VALID_ENDPOINT);
      expect(properties.token.minLength).toBe(32);
      expect(properties.createdAt.minimum).toBe(1_704_067_200_000);
      expect(new RegExp(properties.installationId.pattern).test(VALID_UUID)).toBe(true);
    });
  });
});
