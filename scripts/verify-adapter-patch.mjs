#!/usr/bin/env node
// Unsigned patch acceptance wrapper. Full verification is required after the
// user restarts Clash Verge and the selected MCP clients.

import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const result = spawnSync(process.execPath, [
  join(scriptDir, 'verify-adapter-install.mjs'),
  '--allow-unsigned-qa',
  '--recover-on-failure',
  ...process.argv.slice(2),
], {
  stdio: 'inherit',
  shell: false,
});

if (result.error) {
  console.error(`Failed to start patch verification: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  console.error(`Patch verification terminated by signal ${result.signal}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
