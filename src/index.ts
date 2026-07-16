#!/usr/bin/env node

/**
 * Clash Control MCP - Entry point
 *
 * MCP Server for AI-safe Clash Verge Rev / Mihomo configuration management.
 * v0.2-A: read-only tools plus guarded runtime delay testing and proxy selection.
 */

import { loadConfig } from './config.js';
import { ClashControlServer } from './server.js';
import { normalizeError } from './errors.js';

async function main(): Promise<void> {
  try {
    const config = loadConfig();
    const server = new ClashControlServer(config);
    await server.run();
  } catch (err) {
    process.stderr.write(
      `Failed to start clash-control-mcp: ${normalizeError(err)}\n`
    );
    process.exit(1);
  }
}

main();
