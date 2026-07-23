#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const CHECKED_EXTENSIONS = new Set([
  '.ts',
  '.mjs',
  '.json',
  '.md',
  '.yml',
  '.yaml',
  '.toml',
]);
const CHECKED_NAMES = new Set(['.env.example', '.gitignore']);

const tracked = execFileSync(
  'git',
  ['ls-files', '--cached', '--others', '--exclude-standard', '-z'],
  { encoding: 'utf8' },
)
  .split('\0')
  .filter(Boolean);
const failures = [];

for (const path of tracked) {
  const basename = path.split('/').at(-1) ?? path;
  const dot = basename.lastIndexOf('.');
  const extension = dot >= 0 ? basename.slice(dot) : '';
  if (!CHECKED_EXTENSIONS.has(extension) && !CHECKED_NAMES.has(basename)) continue;

  const content = readFileSync(path, 'utf8');
  if (content.length > 0 && !content.endsWith('\n')) {
    failures.push(`${path}: missing final newline`);
  }
  const lines = content.split('\n');
  for (let index = 0; index < lines.length; index++) {
    if (/[ \t]+$/.test(lines[index])) {
      failures.push(`${path}:${index + 1}: trailing whitespace`);
    }
  }
}

if (failures.length > 0) {
  console.error(failures.join('\n'));
  process.exit(1);
}

console.log(`Format check passed for ${tracked.length} tracked files.`);
