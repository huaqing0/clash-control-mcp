/**
 * Tests for rule fingerprinting utilities.
 *
 * Per v2.3.1 §9.3:
 *   ruleId = hash(normalizedRule + occurrenceIndex)
 *   rulesetFingerprint compared before APPLYING
 */

import { describe, it, expect } from 'vitest';
import {
  normalizeRule,
  ruleFingerprint,
  rulesetFingerprint,
  configFingerprint,
  buildRuleIndex,
  findRuleByFingerprint,
} from '../src/rule-fingerprint.js';

describe('normalizeRule', () => {
  it('trims whitespace', () => {
    expect(normalizeRule('  DOMAIN-SUFFIX,example.com,Proxy  ')).toBe('DOMAIN-SUFFIX,example.com,Proxy');
  });

  it('collapses internal whitespace', () => {
    expect(normalizeRule('DOMAIN-SUFFIX,  example.com  , Proxy')).toBe('DOMAIN-SUFFIX,example.com,Proxy');
  });

  it('handles rules with no spaces', () => {
    expect(normalizeRule('MATCH,DIRECT')).toBe('MATCH,DIRECT');
  });
});

describe('ruleFingerprint', () => {
  it('produces a 16-char hex string', () => {
    const fp = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
  });

  it('is stable for the same input and index', () => {
    const fp1 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    const fp2 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    expect(fp1).toBe(fp2);
  });

  it('differs for different occurrenceIndex', () => {
    const fp1 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    const fp2 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 1);
    expect(fp1).not.toBe(fp2);
  });

  it('differs for different rules', () => {
    const fp1 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    const fp2 = ruleFingerprint('DOMAIN-SUFFIX,example.org,Proxy', 0);
    expect(fp1).not.toBe(fp2);
  });

  it('is the same for whitespace-variant rules', () => {
    const fp1 = ruleFingerprint('DOMAIN-SUFFIX,  example.com  , Proxy', 0);
    const fp2 = ruleFingerprint('DOMAIN-SUFFIX,example.com,Proxy', 0);
    expect(fp1).toBe(fp2);
  });
});

describe('rulesetFingerprint', () => {
  it('produces a 16-char hex string', () => {
    const fp = rulesetFingerprint(['MATCH,DIRECT']);
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
  });

  it('is stable for the same rules array', () => {
    const rules = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    expect(rulesetFingerprint(rules)).toBe(rulesetFingerprint(rules));
  });

  it('changes when a rule is added', () => {
    const rules1 = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const rules2 = ['DOMAIN-SUFFIX,example.com,Proxy', 'DOMAIN-SUFFIX,example.org,Proxy', 'MATCH,DIRECT'];
    expect(rulesetFingerprint(rules1)).not.toBe(rulesetFingerprint(rules2));
  });

  it('changes when a rule is removed', () => {
    const rules1 = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const rules2 = ['MATCH,DIRECT'];
    expect(rulesetFingerprint(rules1)).not.toBe(rulesetFingerprint(rules2));
  });

  it('changes when rule order changes', () => {
    const rules1 = ['DOMAIN-SUFFIX,a.com,Proxy', 'DOMAIN-SUFFIX,b.com,Proxy'];
    const rules2 = ['DOMAIN-SUFFIX,b.com,Proxy', 'DOMAIN-SUFFIX,a.com,Proxy'];
    expect(rulesetFingerprint(rules1)).not.toBe(rulesetFingerprint(rules2));
  });

  it('handles empty rules array', () => {
    const fp = rulesetFingerprint([]);
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
  });
});

describe('configFingerprint', () => {
  it('produces a 16-char hex string', () => {
    const fp = configFingerprint({ mode: 'rule' });
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
  });

  it('is stable for the same object', () => {
    const config = { mode: 'rule', 'unified-delay': true };
    expect(configFingerprint(config)).toBe(configFingerprint(config));
  });

  it('is order-independent', () => {
    const config1 = { a: 1, b: 2 };
    const config2 = { b: 2, a: 1 };
    expect(configFingerprint(config1)).toBe(configFingerprint(config2));
  });

  it('differs for different values', () => {
    expect(configFingerprint({ mode: 'rule' })).not.toBe(configFingerprint({ mode: 'global' }));
  });

  it('handles nested objects', () => {
    const config1 = { dns: { enable: true, 'enhanced-mode': 'fake-ip' } };
    const config2 = { dns: { enable: true, 'enhanced-mode': 'redir-host' } };
    expect(configFingerprint(config1)).not.toBe(configFingerprint(config2));
  });

  it('fingerprints unavailable Adapter state without throwing', () => {
    expect(configFingerprint(undefined)).toMatch(/^[0-9a-f]{16}$/);
    expect(configFingerprint(undefined)).toBe(configFingerprint(undefined));
    expect(configFingerprint(undefined)).not.toBe(configFingerprint(null));
    expect(configFingerprint(undefined)).not.toBe(configFingerprint('undefined'));
  });
});

describe('buildRuleIndex', () => {
  it('builds index with correct entries', () => {
    const rules = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const index = buildRuleIndex(rules);
    expect(index).toHaveLength(2);
    expect(index[0].rule).toBe('DOMAIN-SUFFIX,example.com,Proxy');
    expect(index[0].index).toBe(0);
    expect(index[0].fingerprint).toMatch(/^[0-9a-f]{16}$/);
    expect(index[1].rule).toBe('MATCH,DIRECT');
    expect(index[1].index).toBe(1);
  });

  it('handles empty array', () => {
    expect(buildRuleIndex([])).toHaveLength(0);
  });
});

describe('findRuleByFingerprint', () => {
  it('finds a rule by its fingerprint', () => {
    const rules = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const index = buildRuleIndex(rules);
    const target = index[1].fingerprint;
    const found = findRuleByFingerprint(rules, target);
    expect(found).not.toBeNull();
    expect(found!.rule).toBe('MATCH,DIRECT');
    expect(found!.index).toBe(1);
  });

  it('returns null for non-existent fingerprint', () => {
    const rules = ['MATCH,DIRECT'];
    expect(findRuleByFingerprint(rules, 'nonexistent0000')).toBeNull();
  });
});
