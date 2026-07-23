/**
 * Tests for config validation engine.
 *
 * Per v2.3.1 §10.4: Profile change detection at key transaction points.
 * Per v2.3.1 §9.3: Ruleset fingerprint comparison before APPLYING.
 * Per v2.3.1 §15: Risk classification of changes.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { WorkspaceManager } from '../src/workspace.js';
import { validateWorkspace, type ValidationResult } from '../src/config-validate.js';

describe('Config Validation Engine', () => {
  let tempDir: string;
  let manager: WorkspaceManager;

  const sampleYaml = `
unified-delay: false
log-level: info
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
`;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'ccm-validate-'));
    manager = new WorkspaceManager();
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  function createWorkspace() {
    const profilesDir = join(tempDir, 'profiles');
    const { mkdirSync } = require('node:fs');
    mkdirSync(profilesDir, { recursive: true });
    const mergePath = join(profilesDir, 'merge.yaml');
    const profilePath = join(profilesDir, 'profile.yaml');
    writeFileSync(mergePath, sampleYaml, 'utf-8');
    writeFileSync(profilePath, sampleYaml, 'utf-8');
    return manager.create({
      configRoot: tempDir,
      mergeFileUid: 'merge',
      activeProfilePath: profilePath,
      activeProfileUid: 'profile',
      generatedConfigPath: null,
    });
  }

  describe('valid config', () => {
    it('passes validation for a valid config with no changes', () => {
      const created = createWorkspace();
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.valid).toBe(true);
      expect(result.state).toBe('VALIDATED');
      const yamlCheck = result.checks.find((c) => c.name === 'yaml_syntax');
      expect(yamlCheck?.status).toBe('passed');
      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('passed');
    });

    it('passes validation for a valid change', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.valid).toBe(true);
    });
  });

  describe('schema validation', () => {
    it('fails for invalid log-level', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'log-level', value: 'INVALID_LEVEL' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('log-level');
    });

    it('fails for invalid mode', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'mode', value: 'INVALID_MODE' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
    });

    it('fails for non-boolean unified-delay', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'unified-delay', value: 'not_a_boolean' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('unified-delay');
    });

    it('fails for invalid port number', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'mixed-port', value: 99999 },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('mixed-port');
    });

    it('fails for invalid dns enhanced-mode', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'merge_section', section: 'dns', patch: { 'enhanced-mode': 'INVALID' } },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('enhanced-mode');
    });

    it('fails for invalid tun stack', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'merge_section', section: 'tun', patch: { stack: 'INVALID_STACK' } },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('tun.stack');
    });

    it('fails for non-array rules', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'rules', value: 'not_an_array' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
      expect(schemaCheck?.message).toContain('rules');
    });
  });

  describe('risk assessment', () => {
    it('classifies unified-delay as low risk', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.level).toBe('low');
      expect(result.risk.lowRiskChanges).toBe(1);
      expect(result.risk.highRiskChanges).toBe(0);
    });

    it('classifies allow-lan as high risk', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'allow-lan', value: true },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.level).toBe('high');
      expect(result.risk.highRiskChanges).toBe(1);
    });

    it('classifies dns merge as high risk because it requires strong confirmation', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'merge_section', section: 'dns', patch: { 'enhanced-mode': 'redir-host' } },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.level).toBe('high');
      expect(result.risk.highRiskChanges).toBe(1);
    });

    it('classifies tun merge as high risk', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'merge_section', section: 'tun', patch: { enable: true } },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.level).toBe('high');
      expect(result.risk.highRiskChanges).toBe(1);
    });

    it.each(['proxy-providers', 'rule-providers'])('classifies %s merge as high risk', (section) => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'merge_section', section, patch: { Example: { type: 'http' } } },
      ]);
      const result = validateWorkspace(manager.get(created.workspaceId), {});

      expect(result.risk.level).toBe('high');
      expect(result.risk.highRiskChanges).toBe(1);
    });

    it('classifies rule_add as low risk', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.level).toBe('low');
      expect(result.risk.lowRiskChanges).toBe(1);
    });

    it('returns correct change count for multiple changes', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [
        { type: 'set', key: 'unified-delay', value: true },
        { type: 'set', key: 'allow-lan', value: true },
        { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
      ]);
      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {});

      expect(result.risk.changeCount).toBe(3);
      expect(result.risk.highRiskChanges).toBe(1);
      expect(result.risk.lowRiskChanges).toBe(2);
      expect(result.risk.level).toBe('high');
    });
  });

  describe('fingerprint checks', () => {
    it('detects external profile change', () => {
      const profilesDir = join(tempDir, 'profiles');
      const { mkdirSync } = require('node:fs');
      mkdirSync(profilesDir, { recursive: true });
      const mergePath = join(profilesDir, 'merge.yaml');
      writeFileSync(mergePath, sampleYaml, 'utf-8');

      const profilePath = join(tempDir, 'profile.yaml');
      writeFileSync(profilePath, sampleYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: profilePath,
        generatedConfigPath: null,
      });

      // Modify the profile externally
      writeFileSync(profilePath, 'mode: global\n', 'utf-8');

      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {
        currentProfilePath: profilePath,
      });

      const profileCheck = result.checks.find((c) => c.name === 'profile_fingerprint');
      expect(profileCheck?.status).toBe('failed');
      expect(profileCheck?.message).toContain('externally modified');
    });

    it('compares distinct merge and active-profile fingerprints independently', () => {
      const profilesDir = join(tempDir, 'profiles');
      const { mkdirSync } = require('node:fs');
      mkdirSync(profilesDir, { recursive: true });
      const mergePath = join(profilesDir, 'merge.yaml');
      const profilePath = join(profilesDir, 'profile.yaml');
      writeFileSync(mergePath, sampleYaml, 'utf-8');
      writeFileSync(profilePath, 'mode: global\nrules:\n  - MATCH,DIRECT\n', 'utf-8');
      const created = manager.create({
        configRoot: tempDir, mergeFileUid: 'merge', activeProfilePath: profilePath, activeProfileUid: 'profile',
      });

      const result = validateWorkspace(manager.get(created.workspaceId), {
        currentActiveProfileUid: 'profile', currentProfilePath: profilePath,
      });
      expect(result.valid).toBe(true);
      expect(result.checks.find(check => check.name === 'profile_fingerprint')?.status).toBe('passed');
    });

    it('fails closed when the target file cannot be re-read', () => {
      const created = createWorkspace();
      const workspace = manager.get(created.workspaceId);
      rmSync(workspace.targetFile, { force: true });
      const result = validateWorkspace(workspace, {});
      expect(result.valid).toBe(false);
      expect(result.state).toBe('VALIDATION_FAILED');
    });

    it('revalidates the generated config fingerprint', () => {
      const profilesDir = join(tempDir, 'profiles');
      const { mkdirSync } = require('node:fs');
      mkdirSync(profilesDir, { recursive: true });
      const mergePath = join(profilesDir, 'merge.yaml');
      const profilePath = join(profilesDir, 'profile.yaml');
      const generatedPath = join(tempDir, 'clash-verge.yaml');
      writeFileSync(mergePath, sampleYaml, 'utf-8');
      writeFileSync(profilePath, sampleYaml, 'utf-8');
      writeFileSync(generatedPath, 'mode: rule\n', 'utf-8');
      const created = manager.create({
        configRoot: tempDir, mergeFileUid: 'merge', activeProfilePath: profilePath,
        activeProfileUid: 'profile', generatedConfigPath: generatedPath,
      });
      writeFileSync(generatedPath, 'mode: global\n', 'utf-8');

      const result = validateWorkspace(manager.get(created.workspaceId), {
        currentActiveProfileUid: 'profile', currentProfilePath: profilePath, currentGeneratedConfigPath: generatedPath,
      });
      expect(result.valid).toBe(false);
      expect(result.checks.find(check => check.name === 'generated_config_fingerprint')?.status).toBe('failed');
    });

    it('passes when profile is unchanged', () => {
      const profilesDir = join(tempDir, 'profiles');
      const { mkdirSync } = require('node:fs');
      mkdirSync(profilesDir, { recursive: true });
      const mergePath = join(profilesDir, 'merge.yaml');
      writeFileSync(mergePath, sampleYaml, 'utf-8');

      const profilePath = join(tempDir, 'profile.yaml');
      writeFileSync(profilePath, sampleYaml, 'utf-8');

      const created = manager.create({
        configRoot: tempDir,
        mergeFileUid: 'merge',
        activeProfilePath: profilePath,
        generatedConfigPath: null,
      });

      const ws = manager.get(created.workspaceId);
      const result = validateWorkspace(ws, {
        currentProfilePath: profilePath,
      });

      const profileCheck = result.checks.find((c) => c.name === 'profile_fingerprint');
      expect(profileCheck?.status).toBe('passed');
    });
  });

  describe('state transition', () => {
    it('marks workspace as VALIDATED', () => {
      const created = createWorkspace();
      const ws = manager.get(created.workspaceId);
      expect(ws.state).toBe('PREPARING');

      const result = validateWorkspace(ws, {});
      expect(result.state).toBe('VALIDATED');
      expect(manager.get(created.workspaceId).state).toBe('VALIDATED');
    });

    it('uses VALIDATION_FAILED when schema validation fails', () => {
      const created = createWorkspace();
      manager.applyChanges(created.workspaceId, [{ type: 'set', key: 'log-level', value: 'INVALID' }]);
      const result = validateWorkspace(manager.get(created.workspaceId), {});
      expect(result.valid).toBe(false);
      expect(result.state).toBe('VALIDATION_FAILED');
    });
  });
});
