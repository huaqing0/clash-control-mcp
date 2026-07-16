/**
 * Rule fingerprinting utilities.
 *
 * Per v2.3.1 §9.3:
 *   Rules use fingerprint-based positioning, NOT Strategic Merge.
 *   ruleId = hash(normalizedRule + occurrenceIndex)
 *   rulesetFingerprint compared before APPLYING.
 *
 * Per v2.3.1 §10.4:
 *   Profile/generator fingerprints recorded at workspace creation
 *   and re-verified at validation time.
 */

import { createHash } from 'node:crypto';

const FINGERPRINT_LENGTH = 16;

/**
 * Normalize a rule string for fingerprinting.
 * Trims, collapses whitespace, lowercases the type prefix.
 * "DOMAIN-SUFFIX,  example.com  ,Proxy" -> "DOMAIN-SUFFIX,example.com,Proxy"
 */
export function normalizeRule(rule: string): string {
  return rule
    .trim()
    .replace(/\s+/g, '');
}

/**
 * Compute a stable fingerprint for a single rule.
 * Includes occurrenceIndex to distinguish duplicate rules.
 *
 * Per §9.3: ruleId = hash(normalizedRule + occurrenceIndex)
 */
export function ruleFingerprint(rule: string, occurrenceIndex: number): string {
  const normalized = normalizeRule(rule);
  return createHash('sha256')
    .update(`${normalized}:${occurrenceIndex}`)
    .digest('hex')
    .slice(0, FINGERPRINT_LENGTH);
}

/**
 * Compute a fingerprint for an array of rules (the ruleset).
 * This is used to detect changes between workspace creation and validation.
 *
 * Per §9.3: rulesetFingerprint compared before APPLYING.
 */
export function rulesetFingerprint(rules: string[]): string {
  const fingerprints = buildRuleIndex(rules).map((entry) => entry.fingerprint);
  return createHash('sha256')
    .update(fingerprints.join('|'))
    .digest('hex')
    .slice(0, FINGERPRINT_LENGTH);
}

/**
 * Fingerprint for an arbitrary config object (profile or generated config).
 * Used for profile change detection per §10.4.
 *
 * Serializes to canonical JSON (sorted keys) before hashing.
 */
export function configFingerprint(config: unknown): string {
  const canonical = canonicalJson(config);
  return createHash('sha256')
    .update(canonical)
    .digest('hex')
    .slice(0, FINGERPRINT_LENGTH);
}

/**
 * Produce canonical JSON string with sorted keys for stable hashing.
 */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    const serialized = JSON.stringify(value);
    // JSON.stringify(undefined) returns undefined rather than a string. Adapter
    // state fields are allowed to be unavailable, so fingerprint them as an
    // explicit non-JSON token instead of crashing createHash().update().
    return serialized ?? `unsupported:${typeof value}:${String(value)}`;
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

/**
 * Build a map of rule fingerprints for a rules array.
 * Returns array of { rule, index, fingerprint } entries.
 */
export interface RuleEntry {
  rule: string;
  index: number;
  fingerprint: string;
}

export function buildRuleIndex(rules: string[]): RuleEntry[] {
  const occurrences = new Map<string, number>();
  return rules.map((rule, index) => {
    const normalized = normalizeRule(rule);
    const occurrenceIndex = occurrences.get(normalized) ?? 0;
    occurrences.set(normalized, occurrenceIndex + 1);
    return { rule, index, fingerprint: ruleFingerprint(rule, occurrenceIndex) };
  });
}

/**
 * Find a rule by its fingerprint.
 * Returns the rule string and its index, or null if not found.
 */
export function findRuleByFingerprint(
  rules: string[],
  fingerprint: string
): RuleEntry | null {
  return buildRuleIndex(rules).find((e) => e.fingerprint === fingerprint) ?? null;
}
