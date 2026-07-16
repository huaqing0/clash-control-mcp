import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const cli = resolve('scripts/adapter-cli.mjs');

function run(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: process.cwd(),
    encoding: 'utf8',
    shell: false,
  });
}

describe('clash-control-adapter CLI', () => {
  it('lists the lifecycle and patch commands', () => {
    const result = run('--help');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('install');
    expect(result.stdout).toContain('upgrade');
    expect(result.stdout).toContain('verify');
    expect(result.stdout).toContain('uninstall');
    expect(result.stdout).toContain('patch-install');
    expect(result.stdout).toContain('patch-verify');
    expect(result.stdout).toContain('patch-uninstall');
  });

  it('adds the unsigned acceptance policy through the patch verification wrapper', () => {
    const result = run('patch-verify', '--help');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--recover-on-failure');
    expect(result.stdout).toContain('--allow-unsigned-qa');
  });

  it('adds the unsigned policy through the patch uninstall wrapper', () => {
    const result = run('patch-uninstall', '--help');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--allow-unsigned-qa');
  });

  it('forwards patch installation help without inspecting Clash Verge', () => {
    const result = run('patch-install', '--help');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--patch-package');
    expect(result.stdout).toContain('--dry-run');
  });

  it('forwards command-specific help without touching the machine', () => {
    const result = run('install', '--help');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--adapter-build');
    expect(result.stdout).toContain('--dry-run');
  });

  it('rejects unknown lifecycle commands', () => {
    const result = run('remove-everything');
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Unknown command');
  });
});
