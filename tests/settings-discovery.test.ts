import { describe, expect, it } from 'vitest';
import { discoverSettings } from '../src/settings-discovery.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

describe('discoverSettings', () => {
  it('discovers present settings while keeping mappings read-only', async () => {
    const detection = {
      detected: true,
      configRoot: '/Users/example/Library/Application Support/example.invalid',
      vergeYamlPath: '/Users/example/Library/Application Support/example.invalid/verge.yaml',
      vergeYaml: {
        enable_system_proxy: false,
        enable_tun_mode: true,
        default_latency_timeout: 5000,
      },
      activeProfile: null,
      activeProfilePath: null,
    } as VergeDetectionResult;

    const result = await discoverSettings(detection);
    expect(result.detected).toBe(true);
    expect(result.totalPresent).toBe(3);
    expect(result.mappingComplete).toBe(false);
    expect(result.settings.every((setting) => setting.readOnly && setting.mappingStatus === 'discovered')).toBe(true);
  });

  it('returns an empty discovery result when Verge is unavailable', async () => {
    const result = await discoverSettings({
      detected: false,
      configRoot: null,
      vergeYamlPath: null,
      vergeYaml: null,
    } as VergeDetectionResult);
    expect(result.detected).toBe(false);
    expect(result.settings).toEqual([]);
    expect(result.mappingComplete).toBe(false);
  });
});
