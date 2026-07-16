/**
 * Tests for config diff engine.
 *
 * Per v2.3.1 §9.2: Strategic Merge Patch for key-value sections.
 * Per v2.3.1 §9.3: Rules use fingerprint-based positioning.
 */

import { describe, it, expect } from 'vitest';
import { diffKeys, diffRules, generateConfigDiff } from '../src/config-diff.js';

describe('diffKeys', () => {
  it('detects added keys', () => {
    const original = { 'unified-delay': false };
    const modified = { 'unified-delay': false, 'log-level': 'info' };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('added');
    expect(diffs[0].path).toBe('log-level');
    expect(diffs[0].newValue).toBe('info');
  });

  it('detects removed keys', () => {
    const original = { 'unified-delay': false, 'log-level': 'info' };
    const modified = { 'unified-delay': false };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('removed');
    expect(diffs[0].path).toBe('log-level');
    expect(diffs[0].oldValue).toBe('info');
  });

  it('detects modified keys', () => {
    const original = { 'log-level': 'info' };
    const modified = { 'log-level': 'debug' };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('modified');
    expect(diffs[0].oldValue).toBe('info');
    expect(diffs[0].newValue).toBe('debug');
  });

  it('detects nested object changes', () => {
    const original = { dns: { enable: true, 'enhanced-mode': 'fake-ip' } };
    const modified = { dns: { enable: true, 'enhanced-mode': 'redir-host' } };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('modified');
    expect(diffs[0].path).toBe('dns.enhanced-mode');
  });

  it('detects nested added keys', () => {
    const original = { dns: { enable: true } };
    const modified = { dns: { enable: true, 'enhanced-mode': 'fake-ip' } };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('added');
    expect(diffs[0].path).toBe('dns.enhanced-mode');
  });

  it('returns empty for identical configs', () => {
    const original = { 'unified-delay': true, mode: 'rule' };
    const modified = { 'unified-delay': true, mode: 'rule' };
    expect(diffKeys(original, modified)).toHaveLength(0);
  });

  it('treats arrays as atomic values', () => {
    const original = { 'proxy-groups': [{ name: 'Proxy', type: 'Selector' }] };
    const modified = { 'proxy-groups': [{ name: 'Proxy', type: 'Selector' }, { name: 'Auto', type: 'URLTest' }] };
    const diffs = diffKeys(original, modified);
    expect(diffs).toHaveLength(1);
    expect(diffs[0].type).toBe('modified');
    expect(diffs[0].path).toBe('proxy-groups');
  });
});

describe('diffRules', () => {
  it('detects added rules', () => {
    const original = ['MATCH,DIRECT'];
    const modified = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const diff = diffRules(original, modified);
    expect(diff.added).toHaveLength(1);
    expect(diff.added[0]).toBe('DOMAIN-SUFFIX,example.com,Proxy');
    expect(diff.removed).toHaveLength(0);
  });

  it('detects removed rules', () => {
    const original = ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'];
    const modified = ['MATCH,DIRECT'];
    const diff = diffRules(original, modified);
    expect(diff.added).toHaveLength(0);
    expect(diff.removed).toHaveLength(1);
    expect(diff.removed[0].rule).toBe('DOMAIN-SUFFIX,example.com,Proxy');
  });

  it('detects no changes', () => {
    const original = ['MATCH,DIRECT'];
    const modified = ['MATCH,DIRECT'];
    const diff = diffRules(original, modified);
    expect(diff.added).toHaveLength(0);
    expect(diff.removed).toHaveLength(0);
    expect(diff.reordered).toBe(false);
  });

  it('detects reordering', () => {
    const original = ['DOMAIN-SUFFIX,a.com,Proxy', 'DOMAIN-SUFFIX,b.com,Proxy'];
    const modified = ['DOMAIN-SUFFIX,b.com,Proxy', 'DOMAIN-SUFFIX,a.com,Proxy'];
    const diff = diffRules(original, modified);
    expect(diff.reordered).toBe(true);
  });

  it('handles empty arrays', () => {
    const diff = diffRules([], []);
    expect(diff.added).toHaveLength(0);
    expect(diff.removed).toHaveLength(0);
  });
});

describe('generateConfigDiff', () => {
  it('separates key changes from rule changes', () => {
    const original = {
      'unified-delay': false,
      rules: ['MATCH,DIRECT'],
    };
    const modified = {
      'unified-delay': true,
      rules: ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'],
    };
    const diff = generateConfigDiff(original, modified);
    expect(diff.keyChanges).toHaveLength(1);
    expect(diff.keyChanges[0].path).toBe('unified-delay');
    expect(diff.ruleChanges.added).toHaveLength(1);
  });

  it('generates a summary string', () => {
    const original = { 'unified-delay': false, rules: ['MATCH,DIRECT'] };
    const modified = { 'unified-delay': true, rules: ['DOMAIN-SUFFIX,example.com,Proxy', 'MATCH,DIRECT'] };
    const diff = generateConfigDiff(original, modified);
    expect(diff.summary).toContain('key change');
    expect(diff.summary).toContain('rule(s) added');
  });

  it('returns no changes for identical configs', () => {
    const config = { 'unified-delay': true, rules: ['MATCH,DIRECT'] };
    const diff = generateConfigDiff(config, structuredClone(config));
    expect(diff.keyChanges).toHaveLength(0);
    expect(diff.ruleChanges.added).toHaveLength(0);
    expect(diff.ruleChanges.removed).toHaveLength(0);
    expect(diff.summary).toBe('no changes');
  });
});

describe('security and duplicate-rule regressions', () => {
  it('redacts sensitive values based on config path', () => {
    const diff = generateConfigDiff(
      { secret: 'old-value' },
      { secret: 'SENSITIVE_PLAINTEXT_987' }
    );
    expect(JSON.stringify(diff)).not.toContain('SENSITIVE_PLAINTEXT_987');
    expect(diff.keyChanges[0]).toMatchObject({ path: 'secret', oldValue: '***', newValue: '***' });
  });

  it('preserves duplicate rule counts in the diff', () => {
    const removed = diffRules(['A', 'A', 'B'], ['A', 'B']);
    const added = diffRules(['A', 'B'], ['A', 'A', 'B']);
    expect(removed.removed).toHaveLength(1);
    expect(added.added).toEqual(['A']);
  });
});
