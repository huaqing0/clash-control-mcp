#!/usr/bin/env node
// Reconstruct a version-pinned unsigned Adapter App from a small patch package,
// then hand the verified build to the existing transactional installer.

import { spawn } from 'node:child_process';
import { rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { STAGING_DIR } from './adapter-install-lib.mjs';
import { preparePatchedAdapterApp } from './adapter-patch-lib.mjs';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const targetApp = '/Applications/Clash Verge.app';

function parseArgs(argv) {
  const args = {
    patchPackage: null,
    clients: ['codex', 'zcode', 'trae'],
    dryRun: false,
    noSpawnMcp: false,
    help: false,
  };
  const list = argv.slice(2);
  for (let i = 0; i < list.length; i++) {
    const value = list[i];
    if (value === '--help' || value === '-h') args.help = true;
    else if (value === '--dry-run') args.dryRun = true;
    else if (value === '--no-spawn-mcp') args.noSpawnMcp = true;
    else if (value === '--patch-package') {
      const path = list[++i];
      if (!path || path.startsWith('--')) throw new Error('--patch-package requires a path');
      args.patchPackage = path;
    } else if (value.startsWith('--patch-package=')) {
      args.patchPackage = value.slice('--patch-package='.length);
      if (!args.patchPackage) throw new Error('--patch-package requires a path');
    } else if (value === '--clients') {
      const clients = list[++i];
      if (!clients || clients.startsWith('--')) throw new Error('--clients requires a comma-separated list');
      args.clients = clients.split(',').map((client) => client.trim().toLowerCase()).filter(Boolean);
    } else if (value.startsWith('--clients=')) {
      args.clients = value.slice('--clients='.length).split(',').map((client) => client.trim().toLowerCase()).filter(Boolean);
    } else {
      throw new Error(`unknown option: ${value}`);
    }
  }
  if (!args.patchPackage && !args.help) throw new Error('--patch-package is required');
  if (args.clients.length === 0) throw new Error('--clients requires a comma-separated list');
  const invalid = args.clients.filter((client) => !['codex', 'zcode', 'trae'].includes(client));
  if (invalid.length > 0) throw new Error(`unknown clients: ${invalid.join(', ')}`);
  return args;
}

function runInstaller(args) {
  return new Promise((resolvePromise, reject) => {
    const childArgs = [
      join(scriptDir, 'install-adapter.mjs'),
      '--adapter-build', args.stagedApp,
      '--allow-unsigned-qa',
      '--clients', args.clients.join(','),
    ];
    if (args.noSpawnMcp) childArgs.push('--no-spawn-mcp');
    const child = spawn(process.execPath, childArgs, {
      stdio: 'inherit',
      shell: false,
    });
    child.once('error', reject);
    child.once('exit', (code, signal) => {
      if (signal) reject(new Error(`Adapter installer terminated by signal ${signal}`));
      else resolvePromise(code ?? 1);
    });
  });
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: clash-control-adapter patch-install --patch-package <directory> [options]

Options:
  --patch-package <path>   无签名 Adapter 补丁包目录
  --clients <list>         配置的 MCP 客户端，默认 codex,zcode,trae
  --dry-run                只验证补丁和已安装的官方 Clash Verge，零写盘
  --no-spawn-mcp           跳过安装后的 MCP 子进程握手
  --help, -h               显示帮助`);
    return;
  }

  const prepared = await preparePatchedAdapterApp({
    packageRoot: args.patchPackage,
    targetApp,
    stagingRoot: join(STAGING_DIR, 'patches'),
    dryRun: args.dryRun,
  });
  console.log(`补丁：${prepared.patch.manifest.patchVersion}`);
  console.log(`目标：Clash Verge ${prepared.target.version} (${prepared.target.architecture})`);
  console.log(`Adapter：${prepared.patch.manifest.adapter.version} / ${prepared.patch.manifest.adapter.buildId}`);
  if (args.dryRun) {
    console.log('预检通过；未写入文件，也未修改 Clash Verge。');
    return;
  }

  try {
    const status = await runInstaller({
      stagedApp: prepared.stagedApp,
      clients: args.clients,
      noSpawnMcp: args.noSpawnMcp,
    });
    if (status !== 0) throw new Error(`Adapter installer exited with status ${status}`);
  } finally {
    await rm(prepared.stageDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((error) => {
  console.error(`安装失败：${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
