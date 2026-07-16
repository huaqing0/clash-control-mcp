#!/usr/bin/env node
// Maintainer command for producing a version-pinned unsigned patch package.

import { createPatchPackage } from './adapter-patch-lib.mjs';

function parseArgs(argv) {
  const args = {
    officialApp: null,
    adapterApp: null,
    entitlements: null,
    output: null,
    patchVersion: '1.0.0-unsigned.1',
    allowUnsignedOfficialQa: false,
    help: false,
  };
  const values = argv.slice(2);
  for (let index = 0; index < values.length; index++) {
    const option = values[index];
    if (option === '--help' || option === '-h') args.help = true;
    else if (option === '--allow-unsigned-official-qa') args.allowUnsignedOfficialQa = true;
    else if (['--official-app', '--adapter-app', '--entitlements', '--output', '--patch-version'].includes(option)) {
      const value = values[++index];
      if (!value || value.startsWith('--')) throw new Error(`${option} requires a value`);
      const key = {
        '--official-app': 'officialApp',
        '--adapter-app': 'adapterApp',
        '--entitlements': 'entitlements',
        '--output': 'output',
        '--patch-version': 'patchVersion',
      }[option];
      args[key] = value;
    } else {
      throw new Error(`unknown option: ${option}`);
    }
  }
  if (!args.help) {
    for (const [key, label] of [
      ['officialApp', '--official-app'],
      ['adapterApp', '--adapter-app'],
      ['entitlements', '--entitlements'],
      ['output', '--output'],
    ]) {
      if (!args[key]) throw new Error(`${label} is required`);
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv);
  if (args.help) {
    console.log(`Usage: node scripts/generate-adapter-patch.mjs [options]

Required:
  --official-app <path>    未修改的官方 Clash Verge 2.5.1 App
  --adapter-app <path>     已编译的 Adapter App
  --entitlements <path>    Adapter 构建使用的 entitlements.plist
  --output <directory>     新补丁包目录（必须不存在）

Optional:
  --patch-version <value>  补丁版本，默认 1.0.0-unsigned.1
  --help, -h               显示帮助`);
    return;
  }
  const result = await createPatchPackage({
    officialApp: args.officialApp,
    adapterApp: args.adapterApp,
    entitlementsPath: args.entitlements,
    outputDir: args.output,
    patchVersion: args.patchVersion,
    allowUnsignedOfficialQa: args.allowUnsignedOfficialQa,
  });
  console.log(`补丁包已生成：${result.outputDir}`);
  console.log(`版本：${result.manifest.patchVersion}`);
  console.log(`目标：Clash Verge ${result.manifest.upstream.version} (${result.manifest.architecture})`);
}

main().catch((error) => {
  console.error(`生成失败：${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
