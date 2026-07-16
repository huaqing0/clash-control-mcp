/**
 * Tests for WorkspaceManager.
 *
 * Per v2.3.1 §9.5: Workspace mode for config modifications.
 * Per v2.3.1 §10.4: Profile change detection with fingerprints.
 *
 * Uses temporary files to simulate real config files.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, symlinkSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { WorkspaceManager } from '../src/workspace.js';
import { ErrorCode, ClashControlMcpError } from '../src/errors.js';

describe('WorkspaceManager', () => {
  let tempDir: string;
  let manager: WorkspaceManager;

  const sampleMergeYaml = `
unified-delay: false
log-level: info
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 8.8.8.8
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
`;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'ccm-test-'));
    mkdirSync(join(tempDir, 'profiles'), { recursive: true });
    manager = new WorkspaceManager();
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  describe('create', () => {
    it('creates workspace from merge file', () => {
      const mergePath = join(tempDir, 'profiles', 'merge001.yaml');
      const profilePath = join(tempDir, 'profiles', 'profile001.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');
      writeFileSync(profilePath, sampleMergeYaml, 'utf-8');

      const result = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge001',
        activeProfilePath: profilePath,
        activeProfileUid: 'profile001',
        generatedConfigPath: null,
      });

      expect(result.workspaceId).toMatch(/^ws_\d+/);
      expect(result.state).toBe('PREPARING');
      expect(result.targetFile).toBe(realpathSync(mergePath));
      expect(result.targetOwner).toBe('verge_merge');
      expect(result.configKeys).toContain('unified-delay');
      expect(result.configKeys).toContain('rules');
      expect(result.ruleCount).toBe(2);
      expect(result.rulesetFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(result.profileFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(result.warnings).toHaveLength(0);
    });

    it('rejects a merge UID that escapes the profiles directory', () => {
      const outsidePath = join(tempDir, '..', 'outside.yaml');
      writeFileSync(outsidePath, 'mode: global\n', 'utf-8');
      try {
        expect(() => manager.create({
          configRoot: tempDir,
          mergeFileUid: '../../outside',
          activeProfilePath: null,
        })).toThrow(ClashControlMcpError);
      } finally {
        rmSync(outsidePath, { force: true });
      }
    });

    it('rejects a merge-file symlink that resolves outside the profiles directory', () => {
      const outsidePath = join(tempDir, 'outside.yaml');
      writeFileSync(outsidePath, 'mode: global\n', 'utf-8');
      symlinkSync(outsidePath, join(tempDir, 'profiles', 'linked.yaml'));
      expect(() => manager.create({
        configRoot: tempDir,
        mergeFileUid: 'linked',
        activeProfilePath: null,
      })).toThrow(ClashControlMcpError);
    });

    it('falls back to profile file when no merge file', () => {
      const profilePath = join(tempDir, 'profile.yaml');
      writeFileSync(profilePath, sampleMergeYaml, 'utf-8');

      const result = manager.create({
        configRoot: tempDir,
        mergeFileUid: null,
        activeProfilePath: profilePath,
        generatedConfigPath: null,
      });

      expect(result.targetOwner).toBe('verge_profile');
      expect(result.warnings.length).toBeGreaterThan(0);
      expect(result.warnings[0]).toContain('No merge file found');
    });

    it('throws when no target file available', () => {
      expect(() => {
        manager.create({
          configRoot: tempDir,
          mergeFileUid: null,
          activeProfilePath: null,
          generatedConfigPath: null,
        });
      }).toThrow(ClashControlMcpError);
    });

    it('throws CONFIG_PARSE_ERROR on invalid YAML', () => {
      const mergePath = join(tempDir, 'profiles', 'bad.yaml');
      // Use a YAML string that parses to a non-object (string), triggering the
      // "not a valid YAML object" error path
      writeFileSync(mergePath, 'just a plain string not an object', 'utf-8');

      expect(() => {
        manager.create({
          configRoot: tempDir,
          mergeFileUid: 'bad',
          activeProfilePath: null,
          generatedConfigPath: null,
        });
      }).toThrow(ClashControlMcpError);
      try {
        manager.create({
          configRoot: tempDir,
          mergeFileUid: 'bad',
          activeProfilePath: null,
          generatedConfigPath: null,
        });
      } catch (err) {
        expect((err as ClashControlMcpError).code).toBe(ErrorCode.CONFIG_PARSE_ERROR);
      }
    });

    it('records generated config fingerprint when available', () => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');
      const genPath = join(tempDir, 'clash-verge.yaml');
      writeFileSync(genPath, 'mode: rule\n', 'utf-8');

      const result = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: genPath,
      });

      // The workspace internally stores the generated config fingerprint
      // We can't directly check it, but create should not fail
      expect(result.workspaceId).toMatch(/^ws_\d+/);
    });
  });

  describe('get', () => {
    it('retrieves an existing workspace', () => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: null,
      });

      const ws = manager.get(created.workspaceId);
      expect(ws.workspaceId).toBe(created.workspaceId);
      expect(ws.state).toBe('PREPARING');
    });

    it('throws WORKSPACE_NOT_FOUND for non-existent ID', () => {
      expect(() => manager.get('ws_nonexistent')).toThrow(ClashControlMcpError);
      try {
        manager.get('ws_nonexistent');
      } catch (err) {
        expect((err as ClashControlMcpError).code).toBe(ErrorCode.WORKSPACE_NOT_FOUND);
      }
    });
  });

  describe('applyChanges', () => {
    let workspaceId: string;

    beforeEach(() => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');
      const result = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: null,
      });
      workspaceId = result.workspaceId;
    });

    it('applies a "set" change', () => {
      const result = manager.applyChanges(workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
      ]);

      expect(result.state).toBe('PREVIEWED');
      expect(result.appliedChanges).toBe(1);
      expect(result.diff.keyChanges).toHaveLength(1);
      expect(result.diff.keyChanges[0].path).toBe('unified-delay');
      expect(result.diff.keyChanges[0].oldValue).toBe(false);
      expect(result.diff.keyChanges[0].newValue).toBe(true);
    });

    it('applies a "merge_section" change', () => {
      const result = manager.applyChanges(workspaceId, [
        { type: 'merge_section', section: 'dns', patch: { 'enhanced-mode': 'redir-host' } },
      ]);

      expect(result.appliedChanges).toBe(1);
      expect(result.diff.keyChanges).toHaveLength(1);
      expect(result.diff.keyChanges[0].path).toBe('dns.enhanced-mode');
    });

    it('applies a "rule_add" at bottom', () => {
      const result = manager.applyChanges(workspaceId, [
        { type: 'rule_add', rule: 'DOMAIN-SUFFIX,test.com,Proxy' },
      ]);

      expect(result.appliedChanges).toBe(1);
      expect(result.diff.ruleChanges.added).toHaveLength(1);
      expect(result.diff.ruleChanges.added[0]).toBe('DOMAIN-SUFFIX,test.com,Proxy');
    });

    it('applies a "rule_add" at top', () => {
      const result = manager.applyChanges(workspaceId, [
        { type: 'rule_add', rule: 'DOMAIN-SUFFIX,top.com,Proxy', position: 'top' },
      ]);

      expect(result.appliedChanges).toBe(1);
      const ws = manager.get(workspaceId);
      const rules = ws.modifiedConfig['rules'] as string[];
      expect(rules[0]).toBe('DOMAIN-SUFFIX,top.com,Proxy');
    });

    it('applies a "rule_remove" by fingerprint', async () => {
      // First get the fingerprint of the first rule
      const ws = manager.get(workspaceId);
      const rules = ws.originalConfig['rules'] as string[];

      // Use ruleFingerprint to get the ID
      const { ruleFingerprint } = await import('../src/rule-fingerprint.js');
      const targetId = ruleFingerprint(rules[0], 0);

      const result = manager.applyChanges(workspaceId, [
        { type: 'rule_remove', ruleId: targetId },
      ]);

      expect(result.appliedChanges).toBe(1);
      expect(result.diff.ruleChanges.removed).toHaveLength(1);
      expect(result.diff.ruleChanges.removed[0].rule).toBe('DOMAIN-SUFFIX,example.com,Proxy');
    });

    it('applies multiple changes in sequence', () => {
      const result = manager.applyChanges(workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
        { type: 'set', key: 'log-level', value: 'debug' },
        { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
      ]);

      expect(result.appliedChanges).toBe(3);
      expect(result.diff.keyChanges).toHaveLength(2);
      expect(result.diff.ruleChanges.added).toHaveLength(1);
    });

    it('throws for unknown change type', () => {
      expect(() => {
        manager.applyChanges(workspaceId, [
          { type: 'unknown' as never, key: 'test', value: 1 },
        ]);
      }).toThrow(ClashControlMcpError);
    });

    it('throws for missing key in "set" change', () => {
      expect(() => {
        manager.applyChanges(workspaceId, [
          { type: 'set', value: true },
        ]);
      }).toThrow(ClashControlMcpError);
    });

    it('throws for missing rule in "rule_add"', () => {
      expect(() => {
        manager.applyChanges(workspaceId, [
          { type: 'rule_add' },
        ]);
      }).toThrow(ClashControlMcpError);
    });

    it('throws for non-existent anchor in rule_add', () => {
      expect(() => {
        manager.applyChanges(workspaceId, [
          { type: 'rule_add', rule: 'MATCH,DIRECT', position: 'after', anchor: 'nonexistent' },
        ]);
      }).toThrow(ClashControlMcpError);
    });
  });

  it('applies a batch atomically when a later change fails', () => {
    const mergePath = join(tempDir, 'profiles', 'merge001.yaml');
    const profilePath = join(tempDir, 'profiles', 'profile001.yaml');
    writeFileSync(mergePath, sampleMergeYaml, 'utf-8');
    writeFileSync(profilePath, sampleMergeYaml, 'utf-8');
    const created = manager.create({ configRoot: tempDir, mergeFileUid: 'merge001', activeProfilePath: profilePath });

    expect(() => manager.applyChanges(created.workspaceId, [
      { type: 'set', key: 'mode', value: 'global' },
      { type: 'rule_remove', ruleId: 'missing' },
    ])).toThrow();

    const workspace = manager.get(created.workspaceId);
    expect(workspace.modifiedConfig.mode).toBeUndefined();
    expect(workspace.changes).toHaveLength(0);
    expect(workspace.state).toBe('PREPARING');
  });

  describe('state transitions', () => {
    it('transitions from PREPARING to PREVIEWED to VALIDATED', () => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: null,
      });

      expect(manager.get(created.workspaceId).state).toBe('PREPARING');

      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
      ]);
      expect(manager.get(created.workspaceId).state).toBe('PREVIEWED');

      manager.markValidated(created.workspaceId);
      expect(manager.get(created.workspaceId).state).toBe('VALIDATED');
    });
  });

  describe('expiration', () => {
    it('expires old workspaces', () => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: null,
      });

      // Manually expire the workspace
      const ws = manager.get(created.workspaceId);
      ws.expiresAt = Date.now() - 1;

      // Next get() should throw because it expired
      expect(() => manager.get(created.workspaceId)).toThrow(ClashControlMcpError);
    });
  });

  describe('remove', () => {
    it('removes a workspace', () => {
      const mergePath = join(tempDir, 'profiles', 'merge.yaml');
      writeFileSync(mergePath, sampleMergeYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: null,
        generatedConfigPath: null,
      });

      expect(manager.size).toBe(1);
      manager.remove(created.workspaceId);
      expect(manager.size).toBe(0);
    });
  });
});
