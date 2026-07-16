import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { VERSION } from '../src/capabilities.js';

describe('release version consistency', () => {
  it('keeps the package and advertised MCP capability versions aligned', () => {
    const packageJson = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8')
    ) as { version: string };
    const packageLock = JSON.parse(
      readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8')
    ) as { version: string; packages: { '': { version: string } } };

    expect(packageJson.version).toBe(VERSION);
    expect(packageLock.version).toBe(VERSION);
    expect(packageLock.packages[''].version).toBe(VERSION);
  });
});
