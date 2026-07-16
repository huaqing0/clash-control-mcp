#!/usr/bin/env node

import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const commands = Object.freeze({
  'patch-install': 'install-adapter-patch.mjs',
  'patch-verify': 'verify-adapter-patch.mjs',
  'patch-uninstall': 'uninstall-adapter-patch.mjs',
  install: 'install-adapter.mjs',
  upgrade: 'upgrade-adapter.mjs',
  verify: 'verify-adapter-install.mjs',
  uninstall: 'uninstall-adapter.mjs',
});

function usage() {
  console.log(`Usage: clash-control-adapter <command> [options]

Commands:
  patch-install    Install the version-pinned unsigned Adapter patch package
  patch-verify     Complete post-restart acceptance for an unsigned patch
  patch-uninstall  Restore the verified official App installed before the patch
  install          Install an Adapter Build and configure selected MCP clients
  upgrade          Upgrade an existing Adapter installation
  verify           Verify or recover a pending Adapter installation
  uninstall        Restore the verified official App and remove managed entries

Run "clash-control-adapter <command> --help" for command-specific options.`);
}

const [command, ...args] = process.argv.slice(2);
if (!command || command === '--help' || command === '-h') {
  usage();
  process.exit(0);
}

const script = commands[command];
if (!script) {
  console.error(`Unknown command: ${command}`);
  usage();
  process.exit(2);
}

const result = spawnSync(process.execPath, [join(scriptDir, script), ...args], {
  stdio: 'inherit',
  shell: false,
});

if (result.error) {
  console.error(`Failed to start ${command}: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  console.error(`${command} terminated by signal ${result.signal}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
