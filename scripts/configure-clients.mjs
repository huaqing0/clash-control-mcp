#!/usr/bin/env node

import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import {
  assertClientConfigUnchanged,
  readClientConfigStrict,
  writeTextAtomic,
} from './adapter-install-lib.mjs';

const home = homedir();
const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const serverEntry = join(projectRoot, 'dist', 'index.js');
const codexConfig = join(home, '.codex', 'config.toml');
const zcodeConfig = join(home, '.zcode', 'cli', 'config.json');
const traeConfig = join(projectRoot, '.trae', 'mcp.json');
const markerStart = '# BEGIN clash-control-mcp (managed by npm run setup)';
const markerEnd = '# END clash-control-mcp';

function usage() {
  console.log(`Usage:
  npm run setup -- --all
  npm run setup -- --codex
  npm run setup -- --zcode
  npm run setup -- --trae-project --uninstall  # cleanup of legacy project entry only
  npm run setup -- --all --uninstall

This is the legacy core-MCP installer for Codex/ZCode. For global TRAE and the
Adapter lifecycle, use "npm exec -- clash-control-adapter install".
The installer auto-detects the controller URL and secret from Clash Verge Rev.
It never prints the secret.`);
}

function tomlString(value) {
  return JSON.stringify(value);
}

function timestamp() {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

async function backup(path, snapshot) {
  if (!snapshot.exists) return null;
  const backupPath = `${path}.clash-control-mcp.${timestamp()}.${randomUUID()}.bak`;
  await writeTextAtomic(backupPath, snapshot.content, 0o600);
  return backupPath;
}

function normalizeControllerUrl(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new Error('Controller URL must be a valid HTTP or HTTPS origin');
  }
  if (!['http:', 'https:'].includes(url.protocol)
    || url.username !== ''
    || url.password !== ''
    || url.search !== ''
    || url.hash !== ''
    || (url.pathname !== '' && url.pathname !== '/')) {
    throw new Error(
      'Controller URL must not contain credentials, a path, query parameters, or a fragment',
    );
  }
  return url.toString().replace(/\/$/, '');
}

function displaySource(source) {
  if (source === 'environment variables') return source;
  return source.startsWith(`${home}/`) ? `~${source.slice(home.length)}` : 'Clash Verge configuration file';
}

async function discoverController() {
  const candidates = [
    process.env.CLASH_VERGE_CONFIG,
    join(home, 'Library', 'Application Support', 'io.github.clash-verge-rev.clash-verge-rev', 'clash-verge.yaml'),
    join(home, '.config', 'clash-verge', 'clash-verge.yaml'),
    join(home, '.config', 'clash-verge-rev', 'clash-verge.yaml'),
  ].filter(Boolean);

  for (const path of candidates) {
    if (!existsSync(path)) continue;
    const parsed = YAML.parse(await readFile(path, 'utf8')) ?? {};
    const controller = process.env.CLASH_CONTROLLER_URL || parsed['external-controller'];
    const secret = process.env.CLASH_CONTROLLER_SECRET || parsed.secret;
    if (controller && secret) {
      const controllerUrl = normalizeControllerUrl(
        /^https?:\/\//.test(String(controller))
          ? String(controller)
          : `http://${String(controller)}`,
      );
      return { controllerUrl, secret: String(secret), source: path };
    }
  }

  if (process.env.CLASH_CONTROLLER_URL && process.env.CLASH_CONTROLLER_SECRET) {
    return {
      controllerUrl: normalizeControllerUrl(process.env.CLASH_CONTROLLER_URL),
      secret: process.env.CLASH_CONTROLLER_SECRET,
      source: 'environment variables',
    };
  }

  throw new Error(
    'Could not detect a non-empty external-controller and secret. Start Clash Verge Rev, or set CLASH_CONTROLLER_URL and CLASH_CONTROLLER_SECRET.'
  );
}

function getCodexManagedBlock(text) {
  const starts = text.split(markerStart).length - 1;
  const ends = text.split(markerEnd).length - 1;
  if (starts === 0 && ends === 0) return null;
  if (starts !== 1 || ends !== 1) {
    throw new Error('Codex managed block markers are malformed or duplicated');
  }
  const start = text.indexOf(markerStart);
  const end = text.indexOf(markerEnd, start);
  if (end < start) throw new Error('Codex managed block markers are out of order');
  return {
    start,
    end: end + markerEnd.length,
    text: text.slice(start, end + markerEnd.length),
  };
}

function parseTomlString(line, key) {
  const prefix = `${key} = `;
  if (!line.startsWith(prefix)) return null;
  try {
    const value = JSON.parse(line.slice(prefix.length));
    return typeof value === 'string' ? value : null;
  } catch {
    return null;
  }
}

function isOwnedCodexBlock(block) {
  const lines = block.split('\n');
  const fixed = [
    markerStart,
    '[mcp_servers.clash-control]',
    `command = ${tomlString(process.execPath)}`,
    `args = [${tomlString(serverEntry)}]`,
    'startup_timeout_sec = 30',
    '',
    '[mcp_servers.clash-control.env]',
  ];
  if (fixed.some((line, index) => lines[index] !== line)) return false;
  let cursor = fixed.length;
  if (parseTomlString(lines[cursor++] ?? '', 'CLASH_CONTROLLER_URL') === null) return false;
  if (parseTomlString(lines[cursor++] ?? '', 'CLASH_CONTROLLER_SECRET') === null) return false;
  if (lines[cursor]?.startsWith('CLASH_CONTROLLER_SOCKET = ')) {
    if (parseTomlString(lines[cursor++] ?? '', 'CLASH_CONTROLLER_SOCKET') === null) return false;
  }
  return lines[cursor++] === markerEnd && cursor === lines.length;
}

function removeCodexBlock(text, managedBlock) {
  return `${text.slice(0, managedBlock.start)}${text.slice(managedBlock.end)}`
    .replace(/\n{3,}/g, '\n\n')
    .trimEnd();
}

function hasUnmanagedCodexServer(text) {
  return /^\s*\[\s*mcp_servers\s*\.\s*(?:"clash-control"|'clash-control'|clash-control)(?:\s*\.[^\]]+)?\s*\]\s*(?:#.*)?$/m.test(text)
    || /^\s*mcp_servers\s*\.\s*(?:"clash-control"|'clash-control'|clash-control)\s*(?:\.|=)/m.test(text);
}

function parseJsonObject(text, label) {
  const parsed = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} must contain a JSON object`);
  }
  return parsed;
}

function isOwnedJsonServer(server) {
  if (!server || typeof server !== 'object' || Array.isArray(server)) return false;
  if (Object.keys(server).sort().join('\0') !== ['args', 'command', 'env'].join('\0')) return false;
  if (server.command !== process.execPath
    || !Array.isArray(server.args)
    || server.args.length !== 1
    || server.args[0] !== serverEntry) return false;
  const env = server.env;
  if (!env || typeof env !== 'object' || Array.isArray(env)) return false;
  const allowedKeys = new Set([
    'CLASH_CONTROLLER_URL',
    'CLASH_CONTROLLER_SECRET',
    'CLASH_CONTROLLER_SOCKET',
  ]);
  if (Object.keys(env).some((key) => !allowedKeys.has(key))) return false;
  return typeof env.CLASH_CONTROLLER_URL === 'string'
    && typeof env.CLASH_CONTROLLER_SECRET === 'string'
    && (!Object.prototype.hasOwnProperty.call(env, 'CLASH_CONTROLLER_SOCKET')
      || typeof env.CLASH_CONTROLLER_SOCKET === 'string');
}

async function configureCodex(controller, uninstall) {
  const snapshot = await readClientConfigStrict(codexConfig, { allowMissing: true });
  const existing = snapshot.content;
  const managedBlock = getCodexManagedBlock(existing);
  if (managedBlock && !isOwnedCodexBlock(managedBlock.text)) {
    throw new Error('existing Codex managed block is no longer owned by this installer');
  }
  const cleaned = managedBlock ? removeCodexBlock(existing, managedBlock) : existing.trimEnd();
  if (hasUnmanagedCodexServer(cleaned)) {
    throw new Error('unmanaged Codex MCP table already uses server key "clash-control"');
  }
  if (uninstall && !managedBlock) {
    console.log(`Codex managed block not found: ${codexConfig}`);
    return;
  }

  let next = cleaned;
  if (!uninstall) {
    const block = `${markerStart}
[mcp_servers.clash-control]
command = ${tomlString(process.execPath)}
args = [${tomlString(serverEntry)}]
startup_timeout_sec = 30

[mcp_servers.clash-control.env]
CLASH_CONTROLLER_URL = ${tomlString(controller.controllerUrl)}
CLASH_CONTROLLER_SECRET = ${tomlString(controller.secret)}
${markerEnd}`;
    next = `${cleaned}${cleaned ? '\n\n' : ''}${block}\n`;
  } else if (next) {
    next += '\n';
  }

  await backup(codexConfig, snapshot);
  await assertClientConfigUnchanged(codexConfig, snapshot);
  await writeTextAtomic(codexConfig, next, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} Codex: ${codexConfig}`);
}

async function configureZcode(controller, uninstall) {
  const snapshot = await readClientConfigStrict(zcodeConfig, { allowMissing: true });
  const data = snapshot.exists ? parseJsonObject(snapshot.content, 'ZCode config') : {};
  data.mcp ??= {};
  if (!data.mcp || typeof data.mcp !== 'object' || Array.isArray(data.mcp)) {
    throw new Error('ZCode config field "mcp" must be an object');
  }
  data.mcp.servers ??= {};
  if (!data.mcp.servers || typeof data.mcp.servers !== 'object' || Array.isArray(data.mcp.servers)) {
    throw new Error('ZCode config field "mcp.servers" must be an object');
  }
  const previous = data.mcp.servers['clash-control'];
  if (previous && !isOwnedJsonServer(previous)) {
    throw new Error('unmanaged ZCode MCP server already uses key "clash-control"');
  }
  if (uninstall && !previous) {
    console.log(`ZCode server "clash-control" not found: ${zcodeConfig}`);
    return;
  }

  if (uninstall) {
    delete data.mcp.servers['clash-control'];
  } else {
    data.mcp.servers['clash-control'] = {
      command: process.execPath,
      args: [serverEntry],
      env: {
        CLASH_CONTROLLER_URL: controller.controllerUrl,
        CLASH_CONTROLLER_SECRET: controller.secret,
      },
    };
  }

  await backup(zcodeConfig, snapshot);
  await assertClientConfigUnchanged(zcodeConfig, snapshot);
  await writeTextAtomic(zcodeConfig, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} ZCode: ${zcodeConfig}`);
}

async function configureTraeProject(controller, uninstall) {
  const snapshot = await readClientConfigStrict(traeConfig, { allowMissing: true });
  const data = snapshot.exists ? parseJsonObject(snapshot.content, 'TRAE project config') : {};
  data.mcpServers ??= {};
  if (!data.mcpServers || typeof data.mcpServers !== 'object' || Array.isArray(data.mcpServers)) {
    throw new Error('TRAE project config field "mcpServers" must be an object');
  }
  const previous = data.mcpServers['clash-control'];
  if (previous && !isOwnedJsonServer(previous)) {
    throw new Error('unmanaged TRAE project MCP server already uses key "clash-control"');
  }
  if (uninstall && !previous) {
    console.log(`TRAE project server "clash-control" not found: ${traeConfig}`);
    return;
  }

  if (uninstall) {
    delete data.mcpServers['clash-control'];
  } else {
    data.mcpServers['clash-control'] = {
      command: process.execPath,
      args: [serverEntry],
      env: {
        CLASH_CONTROLLER_URL: controller.controllerUrl,
        CLASH_CONTROLLER_SECRET: controller.secret,
      },
    };
  }

  await backup(traeConfig, snapshot);
  await assertClientConfigUnchanged(traeConfig, snapshot);
  await writeTextAtomic(traeConfig, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} TRAE project MCP: ${traeConfig}`);
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const allowedArgs = new Set([
    '--all',
    '--codex',
    '--zcode',
    '--trae-project',
    '--uninstall',
    '--help',
    '-h',
  ]);
  const unknownArgs = rawArgs.filter((arg) => !allowedArgs.has(arg));
  if (unknownArgs.length > 0) {
    throw new Error(`Unknown option(s): ${unknownArgs.join(', ')}`);
  }
  const args = new Set(rawArgs);
  if (args.has('--help') || args.has('-h')) {
    usage();
    return;
  }

  const all = args.has('--all');
  const targets = {
    codex: all || args.has('--codex'),
    zcode: all || args.has('--zcode'),
    traeProject: args.has('--trae-project'),
  };
  if (!targets.codex && !targets.zcode && !targets.traeProject) {
    usage();
    process.exitCode = 2;
    return;
  }

  if (!existsSync(serverEntry) && !args.has('--uninstall')) {
    throw new Error(`Build output not found: ${serverEntry}. Run npm run build first.`);
  }

  const uninstall = args.has('--uninstall');
  if (targets.traeProject && !uninstall) {
    throw new Error(
      'project-level TRAE installation is no longer supported; use the global Adapter installer: '
      + 'npm exec -- clash-control-adapter install --clients trae',
    );
  }
  const controller = uninstall ? null : await discoverController();
  if (controller) console.log(`Detected Clash Verge configuration: ${displaySource(controller.source)}`);
  if (targets.codex) await configureCodex(controller, uninstall);
  if (targets.zcode) await configureZcode(controller, uninstall);
  if (targets.traeProject) await configureTraeProject(controller, uninstall);
  console.log(uninstall ? 'Uninstall complete.' : 'Setup complete. Restart the client before testing.');
}

export {
  getCodexManagedBlock,
  hasUnmanagedCodexServer,
  isOwnedCodexBlock,
  isOwnedJsonServer,
  normalizeControllerUrl,
};

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`Setup failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
}
