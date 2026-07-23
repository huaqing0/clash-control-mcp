import { describe, expect, it } from 'vitest';
import { join, resolve } from 'node:path';
import {
  getCodexManagedBlock,
  hasUnmanagedCodexServer,
  isOwnedCodexBlock,
  isOwnedJsonServer,
  normalizeControllerUrl,
} from '../scripts/configure-clients.mjs';

const serverEntry = join(resolve(import.meta.dirname, '..'), 'dist', 'index.js');

describe('legacy core client installer ownership checks', () => {
  it('accepts only the exact managed Codex block shape', () => {
    const block = `# BEGIN clash-control-mcp (managed by npm run setup)
[mcp_servers.clash-control]
command = ${JSON.stringify(process.execPath)}
args = [${JSON.stringify(serverEntry)}]
startup_timeout_sec = 30

[mcp_servers.clash-control.env]
CLASH_CONTROLLER_URL = "http://127.0.0.1:9097"
CLASH_CONTROLLER_SECRET = "placeholder-secret"
# END clash-control-mcp`;
    expect(isOwnedCodexBlock(block)).toBe(true);
    expect(isOwnedCodexBlock(block.replace(process.execPath, '/tmp/unmanaged-node'))).toBe(false);
    expect(getCodexManagedBlock(`before\n${block}\nafter`)?.text).toBe(block);
  });

  it('rejects unmanaged or broadened JSON server entries', () => {
    const server = {
      command: process.execPath,
      args: [serverEntry],
      env: {
        CLASH_CONTROLLER_URL: 'http://127.0.0.1:9097',
        CLASH_CONTROLLER_SECRET: 'placeholder-secret',
      },
    };
    expect(isOwnedJsonServer(server)).toBe(true);
    expect(isOwnedJsonServer({
      ...server,
      env: { ...server.env, EXTRA_UNMANAGED_VALUE: 'unexpected' },
    })).toBe(false);
    expect(isOwnedJsonServer({ ...server, command: '/tmp/unmanaged-node' })).toBe(false);
  });

  it('detects marker-free Codex conflicts and validates Controller origins', () => {
    expect(hasUnmanagedCodexServer('[mcp_servers.clash-control]\ncommand = "node"\n')).toBe(true);
    expect(hasUnmanagedCodexServer('[mcp_servers.other]\ncommand = "node"\n')).toBe(false);
    expect(normalizeControllerUrl('https://controller.example.invalid/'))
      .toBe('https://controller.example.invalid');
    expect(() => normalizeControllerUrl('https://user:pass@controller.example.invalid'))
      .toThrow(/must not contain credentials/);
    expect(() => normalizeControllerUrl('https://controller.example.invalid/path?token=value'))
      .toThrow(/must not contain credentials/);
  });
});
