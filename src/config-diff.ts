/**
 * Config Diff Engine - Generate diffs between original and modified config.
 *
 * Per v2.3.1 §9.2: Strategic Merge Patch for DNS, TUN, Provider, health-check.
 * Per v2.3.1 §9.3: Rules use fingerprint-based positioning, not Strategic Merge.
 * Per v2.3.1 §13: Diff output should be summarized, not full config dump.
 */

import { ruleFingerprint, buildRuleIndex, type RuleEntry } from './rule-fingerprint.js';
import { isSensitiveConfigPath, redactValue } from './redaction.js';

// --- Diff types ---

export type DiffType = 'added' | 'removed' | 'modified';

export interface KeyDiff {
  type: DiffType;
  path: string;
  oldValue: unknown;
  newValue: unknown;
}

export interface RuleDiff {
  added: string[];
  removed: Array<{ rule: string; fingerprint: string; index: number }>;
  reordered: boolean;
}

export interface ConfigDiff {
  keyChanges: KeyDiff[];
  ruleChanges: RuleDiff;
  summary: string;
}

// --- Deep equality check ---

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (typeof a !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if ((a as unknown[]).length !== (b as unknown[]).length) return false;
    return a.every((item, i) => deepEqual(item, (b as unknown[])[i]));
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  return keysA.every((k) => k in objB && deepEqual(objA[k], objB[k]));
}

// --- Key diff ---

/**
 * Compare two config objects and generate key-level diffs.
 * Recursively walks objects but treats arrays as atomic values
 * (except for rules, which have their own diff path).
 */
export function diffKeys(
  original: Record<string, unknown>,
  modified: Record<string, unknown>,
  prefix = ''
): KeyDiff[] {
  const diffs: KeyDiff[] = [];
  const allKeys = new Set([...Object.keys(original), ...Object.keys(modified)]);

  for (const key of allKeys) {
    const path = prefix ? `${prefix}.${key}` : key;
    const oldVal = original[key];
    const newVal = modified[key];

    // Key added
    if (!(key in original)) {
      diffs.push({ type: 'added', path, oldValue: undefined, newValue: newVal });
      continue;
    }

    // Key removed
    if (!(key in modified)) {
      diffs.push({ type: 'removed', path, oldValue: oldVal, newValue: undefined });
      continue;
    }

    // Both exist - check for changes
    if (deepEqual(oldVal, newVal)) continue;

    // For nested objects (not arrays), recurse
    if (
      typeof oldVal === 'object' && oldVal !== null && !Array.isArray(oldVal) &&
      typeof newVal === 'object' && newVal !== null && !Array.isArray(newVal)
    ) {
      diffs.push(...diffKeys(oldVal as Record<string, unknown>, newVal as Record<string, unknown>, path));
    } else {
      diffs.push({ type: 'modified', path, oldValue: oldVal, newValue: newVal });
    }
  }

  return diffs;
}

// --- Rule diff ---

/**
 * Compare two rule arrays and generate rule-level diffs using fingerprints.
 *
 * Per §9.3: rules are matched by fingerprint (normalized rule + occurrence index),
 * not by bare index. This prevents misidentification when rules are added/removed.
 *
 * Strategy:
 * - Build fingerprint index for original rules
 * - Build fingerprint index for modified rules
 * - Rules in modified but not in original -> added
 * - Rules in original but not in modified -> removed
 * - If the same fingerprints exist but in different positions -> reordered
 */
export function diffRules(originalRules: string[], modifiedRules: string[]): RuleDiff {
  const originalIndex = buildRuleIndex(originalRules);
  const modifiedIndex = buildRuleIndex(modifiedRules);

  // Note: fingerprints include occurrenceIndex, so if a rule is removed from
  // the middle, all subsequent rules get different fingerprints. This is by design
  // per §9.3 - it forces re-validation of the entire ruleset.
  // However, for diff display, we want to show what was actually added/removed
  // as rule strings, not just fingerprint shifts.

  // Use rule content matching (normalized) for display, but fingerprints for identity
  const normalize = (rule: string) => rule.trim().replace(/\s+/g, '');
  const originalCounts = countRules(originalRules, normalize);
  const modifiedCounts = countRules(modifiedRules, normalize);
  const seenAdded = new Map<string, number>();
  const added = modifiedRules.filter((rule) => {
    const key = normalize(rule);
    const occurrence = (seenAdded.get(key) ?? 0) + 1;
    seenAdded.set(key, occurrence);
    return occurrence > (originalCounts.get(key) ?? 0);
  });

  const removed: Array<{ rule: string; fingerprint: string; index: number }> = [];
  const seenRemoved = new Map<string, number>();
  for (const entry of originalIndex) {
    const normalized = normalize(entry.rule);
    const occurrence = (seenRemoved.get(normalized) ?? 0) + 1;
    seenRemoved.set(normalized, occurrence);
    if (occurrence > (modifiedCounts.get(normalized) ?? 0)) {
      removed.push({ rule: entry.rule, fingerprint: entry.fingerprint, index: entry.index });
    }
  }

  // Check for reordering (same content set, different order)
  const reordered =
    originalRules.length === modifiedRules.length &&
    originalRules.some((r, i) => normalize(r) !== normalize(modifiedRules[i])) &&
    sameCounts(originalCounts, modifiedCounts);

  return { added, removed, reordered };
}

function countRules(rules: string[], normalize: (rule: string) => string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const rule of rules) {
    const key = normalize(rule);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

function sameCounts(a: Map<string, number>, b: Map<string, number>): boolean {
  return a.size === b.size && [...a].every(([key, count]) => b.get(key) === count);
}

// --- Full config diff ---

/**
 * Generate a complete diff between original and modified config.
 * Separates key changes from rule changes.
 */
export function generateConfigDiff(
  original: Record<string, unknown>,
  modified: Record<string, unknown>
): ConfigDiff {
  // Extract rules for separate diffing
  const originalRules = extractRules(original);
  const modifiedRules = extractRules(modified);

  // Deep copy and remove rules from both for key diffing
  const originalNoRules = { ...original };
  delete originalNoRules['rules'];
  const modifiedNoRules = { ...modified };
  delete modifiedNoRules['rules'];

  const keyChanges = diffKeys(originalNoRules, modifiedNoRules).map((change) => ({
    ...change,
    oldValue: isSensitiveConfigPath(change.path) ? '***' : redactValue(change.oldValue),
    newValue: isSensitiveConfigPath(change.path) ? '***' : redactValue(change.newValue),
  }));
  const ruleChanges = diffRules(originalRules, modifiedRules);

  const parts: string[] = [];
  if (keyChanges.length > 0) {
    const added = keyChanges.filter((d) => d.type === 'added').length;
    const removed = keyChanges.filter((d) => d.type === 'removed').length;
    const modified = keyChanges.filter((d) => d.type === 'modified').length;
    parts.push(`${keyChanges.length} key change(s) (${added} added, ${removed} removed, ${modified} modified)`);
  }
  if (ruleChanges.added.length > 0 || ruleChanges.removed.length > 0) {
    parts.push(`${ruleChanges.added.length} rule(s) added, ${ruleChanges.removed.length} rule(s) removed`);
  }
  if (ruleChanges.reordered) {
    parts.push('rules reordered');
  }
  const summary = parts.length > 0 ? parts.join('; ') : 'no changes';

  return { keyChanges, ruleChanges, summary };
}

/**
 * Extract rules array from config, handling both string[] and mixed formats.
 */
function extractRules(config: Record<string, unknown>): string[] {
  const rules = config['rules'];
  if (!Array.isArray(rules)) return [];
  return rules.filter((r): r is string => typeof r === 'string');
}
