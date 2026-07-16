import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

const fixtureRoot = resolve('fixtures');
const requiredScenarios = [
  'verge-macos-current',
  'verge-portable',
  'verge-multiple-installations',
  'verge-multiple-config-roots',
  'verge-profile-with-merge',
  'verge-profile-with-override',
  'verge-profile-with-chain',
  'verge-unknown-version',
];

function filesUnder(directory: string): string[] {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
}

describe('sanitized fixture structure', () => {
  it('contains every required v0.1 scenario', () => {
    for (const scenario of requiredScenarios) {
      expect(statSync(join(fixtureRoot, scenario)).isDirectory()).toBe(true);
    }
  });

  it('contains no local user path or common credential marker', () => {
    const contents = filesUnder(fixtureRoot).map((path) => readFileSync(path, 'utf8')).join('\n');
    expect(contents).not.toContain(homedir());
    expect(contents).not.toContain('Bearer ');
    expect(contents).not.toMatch(/(?:token|secret|password)\s*[:=]\s*[^*\s]/i);
  });

  it('uses only example.invalid for fixture URLs', () => {
    const contents = filesUnder(fixtureRoot).map((path) => readFileSync(path, 'utf8')).join('\n');
    const urls = contents.match(/https?:\/\/[^\s"']+/g) ?? [];
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.every((url) => url.includes('example.invalid'))).toBe(true);
  });
});
