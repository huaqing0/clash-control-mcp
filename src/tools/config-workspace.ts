/**
 * Tools: clash.config.create_workspace, clash.config.preview_change, clash.config.validate_change
 *
 * v0.3-A: Config workspace management, diff preview, and validation.
 * All three tools are read-only/preview operations - NO persistent file writes.
 *
 * Per v2.3.1 §6 v0.3:
 *   clash.config.create_workspace
 *   clash.config.preview_change
 *   clash.config.validate_change
 *   (clash.config.apply_transaction and clash.config.rollback are v0.3-B)
 *
 * Per v2.3.1 §15: Diff generation and change validation are auto-allowed (no confirmation needed).
 *
 * Per v2.3.1 §9.2: Strategic Merge Patch for DNS, TUN, Provider, health-check.
 * Per v2.3.1 §9.3: Rules use fingerprint-based positioning.
 * Per v2.3.1 §10.4: Profile change detection with fingerprints.
 */

import type { VergeDetectionResult } from '../verge-detector.js';
import { WorkspaceManager, type ConfigChange, type CreateWorkspaceResult, type PreviewChangeResult } from '../workspace.js';
import { validateWorkspace, type ValidationResult } from '../config-validate.js';
import { redactValue } from '../redaction.js';

// Singleton workspace manager for the process
const workspaceManager = new WorkspaceManager();

// --- create_workspace ---

/**
 * Create a config workspace by reading the target config file.
 *
 * Target file selection:
 * 1. If merge file exists -> target = merge file (owner: verge_merge)
 * 2. If no merge file -> target = profile file (owner: verge_profile, warning)
 *
 * Records fingerprints for profile change detection (§10.4).
 * Workspace auto-expires after 5 minutes.
 */
export function createWorkspace(
  detection: VergeDetectionResult
): CreateWorkspaceResult {
  if (!detection.detected) {
    return {
      workspaceId: '',
      state: 'PREPARING' as const,
      targetFile: '',
      targetOwner: 'unknown' as const,
      configKeys: [],
      ruleCount: 0,
      rulesetFingerprint: '',
      profileFingerprint: '',
      targetFingerprint: '',
      createdAt: 0,
      expiresAt: 0,
      warnings: ['Verge not detected - cannot create workspace'],
    };
  }

  return workspaceManager.create({
    configRoot: detection.configRoot!,
    mergeFileUid: detection.activeProfile?.option?.merge ?? null,
    activeProfilePath: detection.activeProfilePath,
    activeProfileUid: detection.activeProfile?.uid ?? null,
    generatedConfigPath: detection.generatedConfigPath,
  });
}

// --- preview_change ---

export interface PreviewChangeParams {
  workspaceId: string;
  changes: ConfigChange[];
}

/**
 * Apply changes to a workspace and generate a diff preview.
 *
 * Per §9.2: set and merge_section use Strategic Merge model.
 * Per §9.3: rule_add and rule_remove use fingerprint-based positioning.
 *
 * This does NOT write to any file. The diff is generated from the
 * in-memory modified config.
 */
export function previewChange(params: PreviewChangeParams): PreviewChangeResult {
  if (!params.workspaceId) {
    return {
      workspaceId: '',
      state: 'PREPARING' as const,
      diff: { keyChanges: [], ruleChanges: { added: [], removed: [], reordered: false }, summary: 'No workspace ID provided' },
      appliedChanges: 0,
    };
  }

  if (!params.changes || params.changes.length === 0) {
    return {
      workspaceId: params.workspaceId,
      state: 'PREPARING' as const,
      diff: { keyChanges: [], ruleChanges: { added: [], removed: [], reordered: false }, summary: 'No changes to apply' },
      appliedChanges: 0,
    };
  }

  const result = workspaceManager.applyChanges(params.workspaceId, params.changes);
  return redactValue(result) as PreviewChangeResult;
}

// --- validate_change ---

export interface ValidateChangeParams {
  workspaceId: string;
}

/**
 * Validate a workspace's modified config.
 *
 * Checks:
 * 1. YAML syntax validity
 * 2. Schema validation for known sections
 * 3. Ruleset fingerprint consistency (external change detection)
 * 4. Profile fingerprint consistency (external change detection)
 * 5. Risk classification of each change
 *
 * Per §10.4: Profile and ruleset fingerprints are re-verified.
 * If external changes are detected, validation fails with
 * PROFILE_CHANGED_DURING_TRANSACTION or RULESET_CHANGED_DURING_TRANSACTION.
 */
export function validateChange(
  detection: VergeDetectionResult,
  params: ValidateChangeParams
): ValidationResult {
  if (!params.workspaceId) {
    return {
      workspaceId: '',
      state: 'VALIDATION_FAILED',
      valid: false,
      checks: [{ name: 'input', status: 'failed', message: 'No workspace ID provided' }],
      risk: { level: 'low', changeCount: 0, highRiskChanges: 0, mediumRiskChanges: 0, lowRiskChanges: 0, details: [] },
      warnings: ['No workspace ID provided'],
    };
  }

  const ws = workspaceManager.get(params.workspaceId);

  const result = validateWorkspace(ws, {
    currentActiveProfileUid: detection.activeProfile?.uid ?? null,
    currentProfilePath: detection.activeProfilePath,
    currentGeneratedConfigPath: detection.generatedConfigPath,
  });

  return result;
}

/**
 * Export the workspace manager for testing and diagnostics.
 */
export function getWorkspaceManager(): WorkspaceManager {
  return workspaceManager;
}
