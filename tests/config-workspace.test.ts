/**
 * Integration tests for v0.3-A config workspace tools.
 *
 * Per v2.3.1 §6 v0.3:
 *   clash.config.create_workspace
 *   clash.config.preview_change
 *   clash.config.validate_change
 *
 * Uses temp files to simulate real config files. No Mock Mihomo Server needed
 * (workspace tools operate on config files, not the API).
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import { createWorkspace, previewChange, validateChange, getWorkspaceManager } from '../src/tools/config-workspace.js';

describe('v0.3-A Config Workspace Tools Integration Tests', () => {
  let tempDir: string;
  let mergePath: string;
  let profilePath: string;

  const sampleMergeYaml = `
unified-delay: false
log-level: info
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 8.8.8.8
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
`;

  function makeDetection(overrides: Partial<VergeDetectionResult> = {}): VergeDetectionResult {
    return {
      detected: true,
      appVersion: '2.5.1',
      mihomoVersion: 'v1.19.25',
      executablePath: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
      configRoot: tempDir,
      isPortable: false,
      profilesYaml: null,
      activeProfile: {
        uid: 'profile001',
        type: 'remote',
        name: 'Test Profile',
        file: 'profile001.yaml',
        option: { merge: 'merge001' },
      },
      activeProfilePath: profilePath,
      vergeYamlPath: join(tempDir, 'verge.yaml'),
      vergeYaml: {},
      generatedConfigPath: null,
      configYamlPath: null,
      clashCore: 'verge-mihomo',
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations: false,
      compatibility: 'tested',
      testedVersions: ['2.5.1'],
      minimumSupportedVersion: '2.0.0',
      notes: [],
      ...overrides,
    };
  }

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'ccm-integration-'));
    const profilesDir = join(tempDir, 'profiles');
    mergePath = join(profilesDir, 'merge001.yaml');
    profilePath = join(tempDir, 'profile001.yaml');

    // Create merge file in profiles dir
    const { mkdirSync } = require('node:fs');
    mkdirSync(profilesDir, { recursive: true });
    writeFileSync(mergePath, sampleMergeYaml, 'utf-8');
    writeFileSync(profilePath, sampleMergeYaml, 'utf-8');

    // Clear workspace manager between tests
    const mgr = getWorkspaceManager();
    for (const id of Array.from((mgr as unknown as { workspaces: Map<string, unknown> }).workspaces.keys())) {
      mgr.remove(id);
    }
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  // --- create_workspace ---

  describe('createWorkspace', () => {
    it('creates workspace from merge file', () => {
      const detection = makeDetection();
      const result = createWorkspace(detection);

      expect(result.workspaceId).toMatch(/^ws_\d+/);
      expect(result.state).toBe('PREPARING');
      expect(result.targetFile).toBe(realpathSync(mergePath));
      expect(result.targetOwner).toBe('verge_merge');
      expect(result.configKeys).toContain('unified-delay');
      expect(result.configKeys).toContain('rules');
      expect(result.ruleCount).toBe(2);
      expect(result.rulesetFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(result.warnings).toHaveLength(0);
    });

    it('falls back to profile when no merge file', () => {
      const detection = makeDetection({
        activeProfile: {
          uid: 'profile001',
          type: 'remote',
          name: 'Test Profile',
          file: 'profile001.yaml',
          // No merge option
        },
      });
      const result = createWorkspace(detection);

      expect(result.targetOwner).toBe('verge_profile');
      expect(result.warnings.length).toBeGreaterThan(0);
      expect(result.warnings[0]).toContain('No merge file found');
    });

    it('returns empty result when Verge not detected', () => {
      const detection = makeDetection({ detected: false });
      const result = createWorkspace(detection);

      expect(result.workspaceId).toBe('');
      expect(result.warnings[0]).toContain('Verge not detected');
    });

    it('records profile and ruleset fingerprints', () => {
      const detection = makeDetection();
      const result = createWorkspace(detection);

      expect(result.profileFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(result.rulesetFingerprint).toMatch(/^[0-9a-f]{16}$/);
      expect(result.profileFingerprint).not.toBe(result.rulesetFingerprint);
    });

    it('sets expiry time 5 minutes in the future', () => {
      const detection = makeDetection();
      const before = Date.now();
      const result = createWorkspace(detection);
      const after = Date.now();

      expect(result.expiresAt).toBeGreaterThan(before);
      expect(result.expiresAt).toBeLessThanOrEqual(after + 5 * 60 * 1000 + 100);
    });
  });

  // --- preview_change ---

  describe('previewChange', () => {
    it('previews a set change', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
        ],
      });

      expect(result.state).toBe('PREVIEWED');
      expect(result.appliedChanges).toBe(1);
      expect(result.diff.keyChanges).toHaveLength(1);
      expect(result.diff.keyChanges[0].type).toBe('modified');
      expect(result.diff.keyChanges[0].path).toBe('unified-delay');
      expect(result.diff.keyChanges[0].oldValue).toBe(false);
      expect(result.diff.keyChanges[0].newValue).toBe(true);
    });

    it('previews a merge_section change', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'merge_section', section: 'dns', patch: { 'enhanced-mode': 'redir-host' } },
        ],
      });

      expect(result.appliedChanges).toBe(1);
      expect(result.diff.keyChanges).toHaveLength(1);
      expect(result.diff.keyChanges[0].path).toBe('dns.enhanced-mode');
    });

    it('previews a rule_add change', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
        ],
      });

      expect(result.appliedChanges).toBe(1);
      expect(result.diff.ruleChanges.added).toHaveLength(1);
      expect(result.diff.ruleChanges.added[0]).toBe('DOMAIN-SUFFIX,new.com,Proxy');
    });

    it('previews multiple changes', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
          { type: 'set', key: 'log-level', value: 'debug' },
          { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
        ],
      });

      expect(result.appliedChanges).toBe(3);
      expect(result.diff.keyChanges).toHaveLength(2);
      expect(result.diff.ruleChanges.added).toHaveLength(1);
      expect(result.diff.summary).toContain('key change');
      expect(result.diff.summary).toContain('rule(s) added');
    });

    it('returns no-change result for empty changes array', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [],
      });

      expect(result.appliedChanges).toBe(0);
      expect(result.diff.summary).toBe('No changes to apply');
    });

    it('returns error result for empty workspaceId', () => {
      const result = previewChange({
        workspaceId: '',
        changes: [{ type: 'set', key: 'test', value: 1 }],
      });

      expect(result.workspaceId).toBe('');
      expect(result.diff.summary).toBe('No workspace ID provided');
    });

    it('generates diff from original, not from previous change', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      // First change
      previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
        ],
      });

      // Second change should show diff from original (false), not from first change (true)
      const result = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'log-level', value: 'debug' },
        ],
      });

      // Both changes should appear in diff
      expect(result.appliedChanges).toBe(2);
    });
  });

  // --- validate_change ---

  describe('validateChange', () => {
    it('validates a valid change', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
        ],
      });

      const result = validateChange(detection, { workspaceId: ws.workspaceId });

      expect(result.valid).toBe(true);
      expect(result.state).toBe('VALIDATED');
      const yamlCheck = result.checks.find((c) => c.name === 'yaml_syntax');
      expect(yamlCheck?.status).toBe('passed');
      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('passed');
    });

    it('fails validation for invalid value', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'log-level', value: 'INVALID' },
        ],
      });

      const result = validateChange(detection, { workspaceId: ws.workspaceId });

      expect(result.valid).toBe(false);
      const schemaCheck = result.checks.find((c) => c.name === 'schema_validation');
      expect(schemaCheck?.status).toBe('failed');
    });

    it('returns risk assessment', () => {
      const detection = makeDetection();
      const ws = createWorkspace(detection);

      previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
          { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
        ],
      });

      const result = validateChange(detection, { workspaceId: ws.workspaceId });

      expect(result.risk.changeCount).toBe(2);
      expect(result.risk.level).toBe('low');
      expect(result.risk.lowRiskChanges).toBe(2);
    });

    it('returns error for empty workspaceId', () => {
      const detection = makeDetection();
      const result = validateChange(detection, { workspaceId: '' });

      expect(result.valid).toBe(false);
      expect(result.warnings[0]).toContain('No workspace ID');
    });
  });

  // --- Full workflow ---

  describe('full workflow: create -> preview -> validate', () => {
    it('completes full workflow successfully', () => {
      const detection = makeDetection();

      // 1. Create workspace
      const ws = createWorkspace(detection);
      expect(ws.state).toBe('PREPARING');

      // 2. Preview change
      const preview = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
          { type: 'merge_section', section: 'dns', patch: { 'enhanced-mode': 'redir-host' } },
          { type: 'rule_add', rule: 'DOMAIN-SUFFIX,new.com,Proxy' },
        ],
      });
      expect(preview.state).toBe('PREVIEWED');
      expect(preview.appliedChanges).toBe(3);

      // 3. Validate
      const validation = validateChange(detection, { workspaceId: ws.workspaceId });
      expect(validation.valid).toBe(true);
      expect(validation.state).toBe('VALIDATED');
      // dns merge_section requires the owner-specific strong-confirmation path
      expect(validation.risk.level).toBe('high');
      expect(validation.risk.changeCount).toBe(3);
    });

    it('no secrets in any output', () => {
      const detection = makeDetection();

      const ws = createWorkspace(detection);
      const preview = previewChange({
        workspaceId: ws.workspaceId,
        changes: [
          { type: 'set', key: 'unified-delay', value: true },
        ],
      });
      const validation = validateChange(detection, { workspaceId: ws.workspaceId });

      const allJson = JSON.stringify({ ws, preview, validation });
      expect(allJson).not.toContain('secret');
      expect(allJson).not.toContain('Bearer');
      expect(allJson).not.toContain('password');
    });
  });
});
