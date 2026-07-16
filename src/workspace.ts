/**
 * Workspace Manager - In-memory store for config modification workspaces.
 *
 * Per v2.3.1 §9.5: Workspace mode for config modifications.
 * Per v2.3.1 §10: Transaction model (PREPARING -> VALIDATING -> ...).
 * Per v2.3.1 §10.4: Profile change detection with fingerprints.
 *
 * v0.3-A: Workspaces live in memory only. No persistent file writes.
 * The workspace stores the modified config in memory for preview/validate.
 * Actual file writes happen in v0.3-B (apply_transaction).
 *
 * Lifecycle:
 *   create() -> state: PREPARING
 *   applyChange() -> state: PREVIEWED (after first change applied)
 *   validate() -> state: VALIDATED
 *   (v0.3-B: apply_transaction -> writes file, reloads, health check)
 *
 * Workspaces auto-expire after WORKSPACE_TTL_MS (5 minutes).
 */

import { readFileSync, existsSync, realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import * as yaml from 'yaml';
import { ErrorCode, ClashControlMcpError } from './errors.js';
import { rulesetFingerprint, configFingerprint, findRuleByFingerprint } from './rule-fingerprint.js';
import type { CandidateOwner } from './settings-discovery.js';
import type { ConfigDiff } from './config-diff.js';
import { generateConfigDiff } from './config-diff.js';
import { redactValue } from './redaction.js';

// --- Types ---

export type WorkspaceState = 'PREPARING' | 'PREVIEWED' | 'VALIDATED' | 'VALIDATION_FAILED';

export type ConfigChangeType =
  | 'set'
  | 'merge_section'
  | 'rule_add'
  | 'rule_remove';

export interface ConfigChange {
  type: ConfigChangeType;
  key?: string;
  value?: unknown;
  section?: string;
  patch?: Record<string, unknown>;
  rule?: string;
  position?: 'top' | 'bottom' | 'before' | 'after';
  anchor?: string;
  ruleId?: string;
}

export interface AppliedChange {
  change: ConfigChange;
  appliedAt: number;
  result: string;
}

export interface Workspace {
  workspaceId: string;
  state: WorkspaceState;
  createdAt: number;
  expiresAt: number;
  configRoot: string;
  targetFile: string;
  targetOwner: CandidateOwner;
  activeProfileUid: string | null;
  activeProfilePath: string | null;
  generatedConfigPath: string | null;
  originalContent: string;
  originalConfig: Record<string, unknown>;
  modifiedConfig: Record<string, unknown>;
  changes: AppliedChange[];
  profileFingerprint: string;
  targetFingerprint: string;
  generatedConfigFingerprint: string;
  rulesetFingerprint: string;
  warnings: string[];
}

export interface CreateWorkspaceResult {
  workspaceId: string;
  state: WorkspaceState;
  targetFile: string;
  targetOwner: CandidateOwner;
  configKeys: string[];
  ruleCount: number;
  rulesetFingerprint: string;
  profileFingerprint: string;
  targetFingerprint: string;
  createdAt: number;
  expiresAt: number;
  warnings: string[];
}

export interface PreviewChangeResult {
  workspaceId: string;
  state: WorkspaceState;
  diff: ConfigDiff;
  appliedChanges: number;
}

// --- Constants ---

const WORKSPACE_TTL_MS = 5 * 60 * 1000; // 5 minutes

// --- Workspace Manager ---

export class WorkspaceManager {
  private readonly workspaces = new Map<string, Workspace>();

  /**
   * Create a new workspace by reading the target config file.
   *
   * Target file selection (per §5.1 config chain):
   * 1. If merge file exists -> target = merge file (owner: verge_merge)
   * 2. If no merge file -> target = profile file (owner: verge_profile, warning)
   *
   * Records fingerprints for profile change detection (§10.4).
   */
  create(params: {
    configRoot: string;
    mergeFileUid?: string | null;
    activeProfilePath?: string | null;
    activeProfileUid?: string | null;
    generatedConfigPath?: string | null;
  }): CreateWorkspaceResult {
    const now = Date.now();
    const warnings: string[] = [];

    // Determine target file
    let targetFile: string;
    let targetOwner: CandidateOwner;
    let content: string;
    let config: Record<string, unknown>;

    // Try merge file first
    const profilesRoot = resolve(params.configRoot, 'profiles');
    const mergePath = params.mergeFileUid
      ? safeResolveWithin(profilesRoot, `${params.mergeFileUid}.yaml`)
      : null;

    if (mergePath && existsSync(mergePath)) {
      targetFile = mergePath;
      targetOwner = 'verge_merge';
      content = readFileSync(mergePath, 'utf-8');
    } else if (params.activeProfilePath && existsSync(params.activeProfilePath)) {
      targetFile = safeResolveWithin(resolve(params.configRoot), relative(resolve(params.configRoot), resolve(params.activeProfilePath)));
      targetOwner = 'verge_profile';
      content = readFileSync(targetFile, 'utf-8');
      warnings.push(
        'No merge file found. Changes will target the profile directly. ' +
        'Consider creating a merge file for safer modifications (v0.3-B).'
      );
    } else {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        'No merge file or active profile found to create a workspace from.',
        false
      );
    }

    // Parse config
    try {
      config = yaml.parse(content) as Record<string, unknown> ?? {};
    } catch (err) {
      throw new ClashControlMcpError(
        ErrorCode.CONFIG_PARSE_ERROR,
        `Failed to parse target config file: ${err instanceof Error ? err.message : 'unknown error'}`,
        false
      );
    }

    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new ClashControlMcpError(
        ErrorCode.CONFIG_PARSE_ERROR,
        'Target config file is not a valid YAML object.',
        false
      );
    }

    // Compute fingerprints
    const rules = extractRules(config);
    const rsFingerprint = rulesetFingerprint(rules);
    const targetFp = configFingerprint(config);
    let profileFp = '';
    let safeActiveProfilePath: string | null = null;
    if (params.activeProfilePath) {
      safeActiveProfilePath = safeResolveWithin(
        resolve(params.configRoot),
        relative(resolve(params.configRoot), resolve(params.activeProfilePath))
      );
      if (existsSync(safeActiveProfilePath)) {
        try {
          profileFp = configFingerprint(yaml.parse(readFileSync(safeActiveProfilePath, 'utf-8')));
        } catch {
          warnings.push('Failed to compute active profile fingerprint');
        }
      } else {
        warnings.push('Active profile file is unavailable');
      }
    } else {
      warnings.push('Active profile path is unavailable');
    }

    // Generated config fingerprint (for comparison)
    let generatedFp = '';
    let safeGeneratedConfigPath: string | null = null;
    if (params.generatedConfigPath) {
      safeGeneratedConfigPath = safeResolveWithin(
        resolve(params.configRoot),
        relative(resolve(params.configRoot), resolve(params.generatedConfigPath))
      );
    }
    if (safeGeneratedConfigPath && existsSync(safeGeneratedConfigPath)) {
      try {
        const genContent = readFileSync(safeGeneratedConfigPath, 'utf-8');
        const genConfig = yaml.parse(genContent);
        generatedFp = configFingerprint(genConfig);
      } catch {
        warnings.push('Failed to compute generated config fingerprint');
      }
    }

    const workspaceId = `ws_${now}_${Math.random().toString(36).slice(2, 8)}`;

    const workspace: Workspace = {
      workspaceId,
      state: 'PREPARING',
      createdAt: now,
      expiresAt: now + WORKSPACE_TTL_MS,
      configRoot: params.configRoot,
      targetFile,
      targetOwner,
      activeProfileUid: params.activeProfileUid ?? null,
      activeProfilePath: safeActiveProfilePath,
      generatedConfigPath: safeGeneratedConfigPath,
      originalContent: content,
      originalConfig: structuredClone(config),
      modifiedConfig: structuredClone(config),
      changes: [],
      profileFingerprint: profileFp,
      targetFingerprint: targetFp,
      generatedConfigFingerprint: generatedFp,
      rulesetFingerprint: rsFingerprint,
      warnings,
    };

    this.workspaces.set(workspaceId, workspace);

    return redactValue({
      workspaceId,
      state: workspace.state,
      targetFile,
      targetOwner,
      configKeys: Object.keys(config),
      ruleCount: rules.length,
      rulesetFingerprint: rsFingerprint,
      profileFingerprint: profileFp,
      targetFingerprint: targetFp,
      createdAt: now,
      expiresAt: workspace.expiresAt,
      warnings,
    }) as CreateWorkspaceResult;
  }

  /**
   * Get a workspace by ID, checking expiration.
   */
  get(workspaceId: string): Workspace {
    this.expireOld();
    const ws = this.workspaces.get(workspaceId);
    if (!ws) {
      throw new ClashControlMcpError(
        ErrorCode.WORKSPACE_NOT_FOUND,
        `Workspace "${workspaceId}" not found or expired. Create a new workspace with clash.config.create_workspace.`,
        true
      );
    }
    return ws;
  }

  /**
   * Apply a list of changes to the workspace's modified config.
   * Generates a diff between original and modified.
   *
   * Per §9.2: set and merge_section use Strategic Merge model.
   * Per §9.3: rule_add and rule_remove use fingerprint-based positioning.
   */
  applyChanges(workspaceId: string, changes: ConfigChange[]): PreviewChangeResult {
    const ws = this.get(workspaceId);
    const draft = structuredClone(ws);

    for (const change of changes) {
      this.applySingleChange(draft, change);
    }

    ws.modifiedConfig = draft.modifiedConfig;
    ws.changes = draft.changes;
    ws.state = 'PREVIEWED';

    const diff = generateConfigDiff(ws.originalConfig, ws.modifiedConfig);

    return {
      workspaceId,
      state: ws.state,
      diff,
      appliedChanges: ws.changes.length,
    };
  }

  /**
   * Apply a single change to the workspace's modified config.
   */
  private applySingleChange(ws: Workspace, change: ConfigChange): void {
    const now = Date.now();
    let result = '';

    switch (change.type) {
      case 'set': {
        if (!change.key) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Change type "set" requires "key"', false);
        const oldValue = ws.modifiedConfig[change.key];
        ws.modifiedConfig[change.key] = change.value;
        result = `Set ${change.key}`;
        break;
      }

      case 'merge_section': {
        if (!change.section) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Change type "merge_section" requires "section"', false);
        if (!change.patch) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Change type "merge_section" requires "patch"', false);
        const existing = (ws.modifiedConfig[change.section] as Record<string, unknown> | undefined) ?? {};
        ws.modifiedConfig[change.section] = deepMerge(existing, change.patch);
        result = `Merged section "${change.section}"`;
        break;
      }

      case 'rule_add': {
        if (!change.rule) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Change type "rule_add" requires "rule"', false);
        const rules = extractRules(ws.modifiedConfig);
        const position = change.position ?? 'bottom';

        if (position === 'top') {
          rules.unshift(change.rule);
        } else if (position === 'bottom') {
          rules.push(change.rule);
        } else if ((position === 'before' || position === 'after') && change.anchor) {
          const anchorEntry = findRuleByFingerprint(rules, change.anchor);
          if (!anchorEntry) {
            throw new ClashControlMcpError(
              ErrorCode.OPERATION_NOT_ALLOWED,
              `Anchor rule "${change.anchor}" not found for ${position} positioning`,
              false
            );
          }
          const insertAt = position === 'before' ? anchorEntry.index : anchorEntry.index + 1;
          rules.splice(insertAt, 0, change.rule);
        } else {
          rules.push(change.rule);
        }

        ws.modifiedConfig['rules'] = rules;
        result = 'Added rule';
        break;
      }

      case 'rule_remove': {
        if (!change.ruleId) throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, 'Change type "rule_remove" requires "ruleId"', false);
        const rules = extractRules(ws.modifiedConfig);
        const entry = findRuleByFingerprint(rules, change.ruleId);
        if (!entry) {
          throw new ClashControlMcpError(
            ErrorCode.OPERATION_NOT_ALLOWED,
            `Rule with fingerprint "${change.ruleId}" not found`,
            false
          );
        }
        rules.splice(entry.index, 1);
        ws.modifiedConfig['rules'] = rules;
        result = 'Removed rule';
        break;
      }

      default:
        throw new ClashControlMcpError(
          ErrorCode.OPERATION_NOT_ALLOWED,
          `Unknown change type: ${change.type}`,
          false
        );
    }

    ws.changes.push({ change, appliedAt: now, result });
  }

  /**
   * Mark workspace as validated.
   */
  markValidated(workspaceId: string): void {
    const ws = this.get(workspaceId);
    ws.state = 'VALIDATED';
  }

  /**
   * Remove a workspace (for cleanup or after apply in v0.3-B).
   */
  remove(workspaceId: string): void {
    this.workspaces.delete(workspaceId);
  }

  /**
   * Get count of active workspaces (for testing/diagnostics).
   */
  get size(): number {
    return this.workspaces.size;
  }

  /**
   * Remove expired workspaces.
   */
  private expireOld(): void {
    const now = Date.now();
    for (const [id, ws] of this.workspaces) {
      if (now >= ws.expiresAt) {
        this.workspaces.delete(id);
      }
    }
  }
}

// --- Helpers ---

/**
 * Extract rules array from config as string[].
 */
function extractRules(config: Record<string, unknown>): string[] {
  const rules = config['rules'];
  if (!Array.isArray(rules)) return [];
  return rules.filter((r): r is string => typeof r === 'string');
}

/**
 * Deep merge two objects (Strategic Merge Patch style).
 * - For objects: merge recursively
 * - For arrays: replace entirely (not merge)
 * - For primitives: replace with new value
 */
function deepMerge(
  target: Record<string, unknown>,
  patch: Record<string, unknown>
): Record<string, unknown> {
  const result = { ...target };
  for (const [key, value] of Object.entries(patch)) {
    if (
      value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      result[key] !== null &&
      typeof result[key] === 'object' &&
      !Array.isArray(result[key])
    ) {
      result[key] = deepMerge(result[key] as Record<string, unknown>, value as Record<string, unknown>);
    } else {
      result[key] = value;
    }
  }
  return result;
}

function safeResolveWithin(root: string, child: string): string {
  const resolvedRoot = resolve(root);
  const resolvedPath = resolve(resolvedRoot, child);
  const canonicalRoot = existsSync(resolvedRoot) ? realpathSync(resolvedRoot) : resolvedRoot;
  const canonicalPath = existsSync(resolvedPath) ? realpathSync(resolvedPath) : resolvedPath;
  const rel = relative(canonicalRoot, canonicalPath);
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) return canonicalPath;
  throw new ClashControlMcpError(
    ErrorCode.OPERATION_NOT_ALLOWED,
    'Configuration path escapes the allowed config directory.',
    false
  );
}
