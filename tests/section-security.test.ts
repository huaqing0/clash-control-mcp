/**
 * P0-1 Regression: Section allowlist security tests.
 * Ensures secret, authentication, proxy-providers, etc. can NEVER be returned.
 */

import { afterEach, describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getGeneratedConfig, getSafeSections, getBlockedSections } from '../src/tools/audit.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

const temporaryDirectories: string[] = [];

function generatedConfig(contents: string): VergeDetectionResult {
  const directory = mkdtempSync(join(tmpdir(), 'clash-mcp-section-'));
  temporaryDirectories.push(directory);
  const generatedConfigPath = join(directory, 'clash-verge.yaml');
  writeFileSync(generatedConfigPath, contents);
  return { generatedConfigPath } as VergeDetectionResult;
}

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

describe('section security (P0-1)', () => {
  describe('getBlockedSections', () => {
    it('includes secret', () => {
      expect(getBlockedSections()).toContain('secret');
    });

    it('includes authentication', () => {
      expect(getBlockedSections()).toContain('authentication');
    });

    it('includes proxy-providers', () => {
      expect(getBlockedSections()).toContain('proxy-providers');
    });

    it('includes rule-providers', () => {
      expect(getBlockedSections()).toContain('rule-providers');
    });

    it('includes proxies', () => {
      expect(getBlockedSections()).toContain('proxies');
    });

    it('includes external-controller', () => {
      expect(getBlockedSections()).toContain('external-controller');
    });
  });

  describe('getSafeSections', () => {
    it('includes dns', () => {
      expect(getSafeSections()).toContain('dns');
    });

    it('includes tun', () => {
      expect(getSafeSections()).toContain('tun');
    });

    it('includes mode', () => {
      expect(getSafeSections()).toContain('mode');
    });

    it('does NOT include secret', () => {
      expect(getSafeSections()).not.toContain('secret');
    });

    it('does NOT include authentication', () => {
      expect(getSafeSections()).not.toContain('authentication');
    });
  });

  describe('section allowlist enforcement', () => {
    it('safe and blocked sections are mutually exclusive', () => {
      const safe = new Set(getSafeSections());
      const blocked = new Set(getBlockedSections());
      for (const b of blocked) {
        expect(safe.has(b)).toBe(false);
      }
    });

    it('does not return the generated controller secret', () => {
      const secret = 'uuid+/=controller-secret-value';
      const result = getGeneratedConfig(generatedConfig(`secret: "${secret}"\nmode: rule\n`), 'secret');
      expect(JSON.stringify(result)).not.toContain(secret);
    });

    it('does not reflect a rejected section value in an error', () => {
      const secretAsSection = 'standalone-sensitive-value+/=';
      const result = getGeneratedConfig(generatedConfig('mode: rule\n'), secretAsSection);
      expect(JSON.stringify(result)).not.toContain(secretAsSection);
    });

    it('does not return provider URLs whose credentials are in the path', () => {
      const providerUrl = 'https://example.invalid/subscription/path-credential-value';
      const result = getGeneratedConfig(
        generatedConfig(`proxy-providers:\n  private:\n    type: http\n    url: "${providerUrl}"\n`),
        'proxy-providers'
      );
      expect(JSON.stringify(result)).not.toContain(providerUrl);
    });
  });
});
