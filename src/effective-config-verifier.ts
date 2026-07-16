import { existsSync, readFileSync } from 'node:fs';
import * as yaml from 'yaml';
import { configFingerprint } from './rule-fingerprint.js';

export interface EffectiveConfigVerification {
  verified: boolean;
  mismatches: string[];
  message: string;
}

function collectMismatches(
  actual: unknown,
  expected: unknown,
  path: string,
  mismatches: string[],
): void {
  if (expected !== null && typeof expected === 'object' && !Array.isArray(expected)) {
    if (actual === null || typeof actual !== 'object' || Array.isArray(actual)) {
      mismatches.push(path);
      return;
    }
    const actualObject = actual as Record<string, unknown>;
    for (const [key, child] of Object.entries(expected as Record<string, unknown>)) {
      if (!(key in actualObject)) {
        mismatches.push(`${path}.${key}`);
        continue;
      }
      collectMismatches(actualObject[key], child, `${path}.${key}`, mismatches);
    }
    return;
  }

  if (configFingerprint(actual) !== configFingerprint(expected)) {
    mismatches.push(path);
  }
}

/** Verify that the final generated Mihomo config contains every requested patch value. */
export function verifyEffectiveConfigPatch(
  generatedConfigPath: string | null,
  expectedPatch: Record<string, unknown>,
): EffectiveConfigVerification {
  if (!generatedConfigPath || !existsSync(generatedConfigPath)) {
    return {
      verified: false,
      mismatches: ['$'],
      message: 'Generated Clash config is unavailable, so the effective result cannot be verified.',
    };
  }

  try {
    const parsed = yaml.parse(readFileSync(generatedConfigPath, 'utf8')) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        verified: false,
        mismatches: ['$'],
        message: 'Generated Clash config is not a YAML mapping.',
      };
    }
    const mismatches: string[] = [];
    collectMismatches(parsed, expectedPatch, '$', mismatches);
    return {
      verified: mismatches.length === 0,
      mismatches,
      message: mismatches.length === 0
        ? 'Final generated Clash config contains the requested values.'
        : `Final generated Clash config does not contain the requested values at: ${mismatches.join(', ')}`,
    };
  } catch (error) {
    return {
      verified: false,
      mismatches: ['$'],
      message: `Generated Clash config could not be verified: ${error instanceof Error ? error.message : 'unknown error'}`,
    };
  }
}

/** Read a stable fingerprint for rollback verification. */
export function readEffectiveConfigFingerprint(generatedConfigPath: string | null): string | null {
  if (!generatedConfigPath || !existsSync(generatedConfigPath)) return null;
  try {
    return configFingerprint(yaml.parse(readFileSync(generatedConfigPath, 'utf8')));
  } catch {
    return null;
  }
}
