import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getActiveProfile, getVergeSettings } from '../src/tools/settings.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

const tempDirs: string[] = [];

function createDetection(vergeYamlPath: string | null, cachedValue: boolean): VergeDetectionResult {
  return {
    detected: true,
    appVersion: '2.5.1',
    compatibility: 'tested',
    vergeYamlPath,
    vergeYaml: { auto_close_connection: cachedValue },
  } as VergeDetectionResult;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('getVergeSettings freshness', () => {
  it('re-reads verge.yaml instead of returning the startup snapshot', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clash-settings-'));
    tempDirs.push(dir);
    const path = join(dir, 'verge.yaml');
    writeFileSync(path, 'auto_close_connection: true\n', 'utf8');

    const result = getVergeSettings(createDetection(path, false));

    expect(result.settings?.auto_close_connection).toBe(true);
  });

  it('fails closed when the current file cannot be parsed', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clash-settings-'));
    tempDirs.push(dir);
    const path = join(dir, 'verge.yaml');
    writeFileSync(path, '[unterminated\n', 'utf8');

    expect(() => getVergeSettings(createDetection(path, false))).toThrow(
      'Unable to read the current Clash Verge settings file.',
    );
  });

  it('uses the detected snapshot when no settings path is available', () => {
    const result = getVergeSettings(createDetection(null, true));

    expect(result.settings?.auto_close_connection).toBe(true);
  });
});

describe('getActiveProfile freshness', () => {
  it('re-reads profiles.yaml after a persistent node selection changes', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clash-active-profile-'));
    tempDirs.push(dir);
    mkdirSync(join(dir, 'profiles'));
    writeFileSync(join(dir, 'profiles', 'profile.yaml'), 'proxies: []\n', 'utf8');
    const profilesPath = join(dir, 'profiles.yaml');
    writeFileSync(profilesPath, [
      'current: profile',
      'items:',
      '  - uid: profile',
      '    type: local',
      '    name: Example',
      '    file: profile.yaml',
      '    selected:',
      '      - name: GLOBAL',
      '        now: NewNode',
      '',
    ].join('\n'), 'utf8');
    const detection = {
      ...createDetection(null, true),
      configRoot: dir,
      activeProfile: {
        uid: 'profile',
        type: 'local',
        name: 'Example',
        file: 'profile.yaml',
        selected: [{ name: 'GLOBAL', now: 'OldNode' }],
      },
      activeProfilePath: join(dir, 'profiles', 'profile.yaml'),
    } as VergeDetectionResult;

    const result = getActiveProfile(detection);

    expect(result.activeProfile?.selected).toEqual([{ name: 'GLOBAL', now: 'NewNode' }]);
  });

  it('fails closed instead of returning the cached profile when profiles.yaml is invalid', () => {
    const dir = mkdtempSync(join(tmpdir(), 'clash-active-profile-'));
    tempDirs.push(dir);
    writeFileSync(join(dir, 'profiles.yaml'), '[unterminated\n', 'utf8');
    const detection = {
      ...createDetection(null, true),
      configRoot: dir,
      activeProfile: {
        uid: 'profile', type: 'local', name: 'Cached', file: 'profile.yaml',
      },
    } as VergeDetectionResult;

    expect(() => getActiveProfile(detection)).toThrow(
      'Unable to read the current Clash Verge active profile',
    );
  });
});
