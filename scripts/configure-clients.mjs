#!/usr/bin/env node

import { readFile, writeFile, copyFile, chmod, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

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

async function backup(path) {
  if (!existsSync(path)) return null;
  const backupPath = `${path}.clash-control-mcp.${timestamp()}.bak`;
  await copyFile(path, backupPath);
  await chmod(backupPath, 0o600);
  return backupPath;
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
      const controllerUrl = /^https?:\/\//.test(String(controller))
        ? String(controller)
        : `http://${String(controller)}`;
      return { controllerUrl, secret: String(secret), source: path };
    }
  }

  if (process.env.CLASH_CONTROLLER_URL && process.env.CLASH_CONTROLLER_SECRET) {
    return {
      controllerUrl: process.env.CLASH_CONTROLLER_URL,
      secret: process.env.CLASH_CONTROLLER_SECRET,
      source: 'environment variables',
    };
  }

  throw new Error(
    'Could not detect a non-empty external-controller and secret. Start Clash Verge Rev, or set CLASH_CONTROLLER_URL and CLASH_CONTROLLER_SECRET.'
  );
}

function removeCodexBlock(text) {
  const escapedStart = markerStart.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedEnd = markerEnd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text.replace(new RegExp(`\\n?${escapedStart}[\\s\\S]*?${escapedEnd}\\n?`, 'g'), '\n').trimEnd();
}

async function configureCodex(controller, uninstall) {
  await mkdir(dirname(codexConfig), { recursive: true });
  const existing = existsSync(codexConfig) ? await readFile(codexConfig, 'utf8') : '';
  const cleaned = removeCodexBlock(existing);
  await backup(codexConfig);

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

  await writeFile(codexConfig, next, { mode: 0o600 });
  await chmod(codexConfig, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} Codex: ${codexConfig}`);
}

async function configureZcode(controller, uninstall) {
  await mkdir(dirname(zcodeConfig), { recursive: true });
  const data = existsSync(zcodeConfig)
    ? JSON.parse(await readFile(zcodeConfig, 'utf8'))
    : {};
  data.mcp ??= {};
  data.mcp.servers ??= {};
  await backup(zcodeConfig);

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

  await writeFile(zcodeConfig, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  await chmod(zcodeConfig, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} ZCode: ${zcodeConfig}`);
}

async function configureTraeProject(controller, uninstall) {
  await mkdir(dirname(traeConfig), { recursive: true });
  const data = existsSync(traeConfig)
    ? JSON.parse(await readFile(traeConfig, 'utf8'))
    : {};
  data.mcpServers ??= {};
  await backup(traeConfig);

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

  await writeFile(traeConfig, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  await chmod(traeConfig, 0o600);
  console.log(`${uninstall ? 'Removed from' : 'Configured'} TRAE project MCP: ${traeConfig}`);
}

async function main() {
  const args = new Set(process.argv.slice(2));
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
  if (controller) console.log(`Detected Clash Verge configuration: ${controller.source}`);
  if (targets.codex) await configureCodex(controller, uninstall);
  if (targets.zcode) await configureZcode(controller, uninstall);
  if (targets.traeProject) await configureTraeProject(controller, uninstall);
  console.log(uninstall ? 'Uninstall complete.' : 'Setup complete. Restart the client before testing.');
}

main().catch((error) => {
  console.error(`Setup failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
