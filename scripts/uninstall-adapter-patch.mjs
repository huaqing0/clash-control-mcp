#!/usr/bin/env node
// Restore the verified official App recorded by an unsigned patch install.

import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const result = spawnSync(process.execPath, [
  join(scriptDir, 'uninstall-adapter.mjs'),
  '--allow-unsigned-qa',
  ...process.argv.slice(2),
], {
  stdio: 'inherit',
  shell: false,
});

if (result.error) {
  console.error(`Failed to start patch uninstall: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  console.error(`Patch uninstall terminated by signal ${result.signal}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
