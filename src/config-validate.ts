/**
 * Config Validation Engine - Validate workspace changes.
 *
 * Per v2.3.1 §10.4: Profile change detection at key transaction points.
 * Per v2.3.1 §9.3: Ruleset fingerprint comparison before APPLYING.
 * Per v2.3.1 §15: Low-risk config changes need light confirmation.
 *
 * v0.3-A validation checks:
 * 1. YAML syntax validity of modified config
 * 2. Schema validation for known sections (dns, tun, log-level, etc.)
 * 3. Ruleset fingerprint consistency
 * 4. Profile fingerprint consistency
 * 5. Risk classification of each change
 */

import { readFileSync, existsSync } from 'node:fs';
import * as yaml from 'yaml';
import { ErrorCode, ClashControlMcpError } from './errors.js';
import { rulesetFingerprint, configFingerprint } from './rule-fingerprint.js';
import type { Workspace } from './workspace.js';
import { redactValue } from './redaction.js';

// --- Types ---

export type CheckStatus = 'passed' | 'failed' | 'warning';

export interface ValidationCheck {
  name: string;
  status: CheckStatus;
  message?: string;
}

export type RiskLevel = 'low' | 'medium' | 'high';

export interface RiskAssessment {
  level: RiskLevel;
  changeCount: number;
  highRiskChanges: number;
  mediumRiskChanges: number;
  lowRiskChanges: number;
  details: Array<{ change: string; risk: RiskLevel; reason: string }>;
}

export interface ValidationResult {
  workspaceId: string;
  state: 'VALIDATED' | 'VALIDATION_FAILED';
  valid: boolean;
  checks: ValidationCheck[];
  risk: RiskAssessment;
  warnings: string[];
}

// --- High-risk keys (per §15 and §4.3) ---

const HIGH_RISK_KEYS = new Set([
  'allow-lan',
  'bind-address',
  'external-controller',
  'secret',
  'mixed-port',
  'port',
  'socks-port',
  'redir-port',
  'tproxy-port',
  'authentication',
  'proxy-providers',
  'rule-providers',
  'tuic-server',
  'ss-config',
  'vmess-config',
  'dns',
  'tun',
]);

const MEDIUM_RISK_KEYS = new Set([
  'ipv6',
  'sniffer',
  'sniffing',
  'proxy-groups',
  'geodata-mode',
  'geodata-loader',
  'find-process-mode',
  'tcp-concurrent',
]);

const MEDIUM_RISK_SECTIONS = new Set([
  'sniffer',
  'proxy-groups',
]);

// Valid log-level values per Mihomo docs
const VALID_LOG_LEVELS = new Set(['debug', 'info', 'warning', 'error', 'silent']);

// Valid mode values
const VALID_MODES = new Set(['rule', 'global', 'direct']);

// Valid DNS enhanced-mode values
const VALID_DNS_MODES = new Set(['fake-ip', 'redir-host']);

// --- Main validation function ---

/**
 * Validate a workspace's modified config.
 *
 * Checks:
 * 1. YAML syntax validity
 * 2. Schema validation for known sections
 * 3. Ruleset fingerprint (detect external rule changes)
 * 4. Profile fingerprint (detect external config changes)
 * 5. Risk classification
 */
export function validateWorkspace(
  ws: Workspace,
  externalParams?: {
    currentActiveProfileUid?: string | null;
    currentProfilePath?: string | null;
    currentGeneratedConfigPath?: string | null;
  }
): ValidationResult {
  const checks: ValidationCheck[] = [];
  const warnings: string[] = [...ws.warnings];

  // 1. YAML syntax check
  let yamlValid = true;
  try {
    const yamlStr = yaml.stringify(ws.modifiedConfig);
    const reparsed = yaml.parse(yamlStr);
    if (reparsed === null || typeof reparsed !== 'object') {
      yamlValid = false;
      checks.push({
        name: 'yaml_syntax',
        status: 'failed',
        message: 'Modified config does not serialize to a valid YAML object',
      });
    } else {
      checks.push({ name: 'yaml_syntax', status: 'passed' });
    }
  } catch (err) {
    yamlValid = false;
    checks.push({
      name: 'yaml_syntax',
      status: 'failed',
      message: `YAML serialization failed: ${err instanceof Error ? err.message : 'unknown error'}`,
    });
  }

  // 2. Schema validation
  const schemaErrors = validateSchema(ws.modifiedConfig);
  if (schemaErrors.length === 0) {
    checks.push({ name: 'schema_validation', status: 'passed' });
  } else {
    checks.push({
      name: 'schema_validation',
      status: 'failed',
      message: schemaErrors.join('; '),
    });
  }

  // 3. Re-read the actual target. Fingerprint checks fail closed because a
  // future transaction must never apply against an unverified base file.
  try {
    const fileConfig = yaml.parse(readFileSync(ws.targetFile, 'utf-8')) as Record<string, unknown> | null;
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) throw new Error('invalid target');
    checks.push({
      name: 'target_fingerprint',
      status: configFingerprint(fileConfig) === ws.targetFingerprint ? 'passed' : 'failed',
      ...(configFingerprint(fileConfig) === ws.targetFingerprint ? {} : { message: 'Target config has been externally modified since workspace creation' }),
    });
    checks.push({
      name: 'ruleset_fingerprint',
      status: rulesetFingerprint(extractRules(fileConfig)) === ws.rulesetFingerprint ? 'passed' : 'failed',
      ...(rulesetFingerprint(extractRules(fileConfig)) === ws.rulesetFingerprint ? {} : { message: 'Ruleset has been externally modified since workspace creation' }),
    });
  } catch {
    checks.push({ name: 'target_fingerprint', status: 'failed', message: 'Target config could not be re-read for fingerprint verification' });
    checks.push({ name: 'ruleset_fingerprint', status: 'failed', message: 'Ruleset could not be re-read for fingerprint verification' });
  }

  // 4. Active profile identity and fingerprint are independent from the merge target.
  if (ws.activeProfileUid !== (externalParams?.currentActiveProfileUid ?? ws.activeProfileUid)) {
    checks.push({ name: 'active_profile_identity', status: 'failed', message: 'Active profile changed since workspace creation' });
  } else {
    checks.push({ name: 'active_profile_identity', status: 'passed' });
  }

  const currentProfilePath = externalParams?.currentProfilePath ?? ws.activeProfilePath;
  if (ws.profileFingerprint && currentProfilePath && existsSync(currentProfilePath)) {
    try {
      const currentProfileFp = configFingerprint(yaml.parse(readFileSync(currentProfilePath, 'utf-8')));
      checks.push({
        name: 'profile_fingerprint',
        status: currentProfileFp === ws.profileFingerprint ? 'passed' : 'failed',
        ...(currentProfileFp === ws.profileFingerprint ? {} : { message: 'Profile has been externally modified since workspace creation' }),
      });
    } catch {
      checks.push({ name: 'profile_fingerprint', status: 'failed', message: 'Active profile could not be re-read for fingerprint verification' });
    }
  } else {
    checks.push({ name: 'profile_fingerprint', status: 'failed', message: 'Active profile fingerprint is unavailable' });
  }

  if (ws.generatedConfigFingerprint) {
    const generatedPath = externalParams?.currentGeneratedConfigPath ?? ws.generatedConfigPath;
    if (generatedPath && existsSync(generatedPath)) {
      try {
        const currentGeneratedFp = configFingerprint(yaml.parse(readFileSync(generatedPath, 'utf-8')));
        checks.push({
          name: 'generated_config_fingerprint',
          status: currentGeneratedFp === ws.generatedConfigFingerprint ? 'passed' : 'failed',
          ...(currentGeneratedFp === ws.generatedConfigFingerprint ? {} : { message: 'Generated config changed since workspace creation' }),
        });
      } catch {
        checks.push({ name: 'generated_config_fingerprint', status: 'failed', message: 'Generated config could not be re-read' });
      }
    } else {
      checks.push({ name: 'generated_config_fingerprint', status: 'failed', message: 'Generated config is unavailable' });
    }
  }

  // 5. Risk assessment
  const risk = assessWorkspaceRisk(ws);

  // Determine overall validity
  const failedChecks = checks.filter((c) => c.status === 'failed');
  const valid = failedChecks.length === 0;

  if (!valid) {
    warnings.push(`Validation failed: ${failedChecks.map((c) => c.name).join(', ')}`);
  }

  ws.state = valid ? 'VALIDATED' : 'VALIDATION_FAILED';

  return redactValue({
    workspaceId: ws.workspaceId,
    state: ws.state,
    valid,
    checks,
    risk,
    warnings,
  }) as ValidationResult;
}

// --- Schema validation ---

/**
 * Validate config against known Mihomo schema constraints.
 * Only checks types and enum values for known keys, not full schema.
 */
function validateSchema(config: Record<string, unknown>): string[] {
  const errors: string[] = [];

  // log-level
  if ('log-level' in config) {
    const val = config['log-level'];
    if (typeof val !== 'string' || !VALID_LOG_LEVELS.has(val)) {
      errors.push(`log-level must be one of: ${[...VALID_LOG_LEVELS].join(', ')}`);
    }
  }

  // mode
  if ('mode' in config) {
    const val = config['mode'];
    if (typeof val !== 'string' || !VALID_MODES.has(val)) {
      errors.push(`mode must be one of: ${[...VALID_MODES].join(', ')}`);
    }
  }

  // unified-delay
  if ('unified-delay' in config) {
    const val = config['unified-delay'];
    if (typeof val !== 'boolean') {
      errors.push('unified-delay must be a boolean');
    }
  }

  // ipv6
  if ('ipv6' in config) {
    const val = config['ipv6'];
    if (typeof val !== 'boolean') {
      errors.push('ipv6 must be a boolean');
    }
  }

  // allow-lan
  if ('allow-lan' in config) {
    const val = config['allow-lan'];
    if (typeof val !== 'boolean') {
      errors.push('allow-lan must be a boolean');
    }
  }

  // ports
  for (const portKey of ['mixed-port', 'port', 'socks-port', 'redir-port', 'tproxy-port']) {
    if (portKey in config) {
      const val = config[portKey];
      if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > 65535) {
        errors.push(`${portKey} must be an integer between 0 and 65535`);
      }
    }
  }

  // dns section
  if ('dns' in config && config['dns'] !== null && typeof config['dns'] === 'object') {
    const dns = config['dns'] as Record<string, unknown>;
    if ('enhanced-mode' in dns) {
      const mode = dns['enhanced-mode'];
      if (typeof mode !== 'string' || !VALID_DNS_MODES.has(mode)) {
        errors.push(`dns.enhanced-mode must be one of: ${[...VALID_DNS_MODES].join(', ')}`);
      }
    }
    if ('enable' in dns && typeof dns['enable'] !== 'boolean') {
      errors.push('dns.enable must be a boolean');
    }
  }

  // tun section
  if ('tun' in config && config['tun'] !== null && typeof config['tun'] === 'object') {
    const tun = config['tun'] as Record<string, unknown>;
    if ('enable' in tun && typeof tun['enable'] !== 'boolean') {
      errors.push('tun.enable must be a boolean');
    }
    if ('stack' in tun) {
      const stack = tun['stack'];
      if (typeof stack !== 'string' || !['system', 'gvisor', 'mixed'].includes(stack)) {
        errors.push('tun.stack must be one of: system, gvisor, mixed');
      }
    }
  }

  // rules
  if ('rules' in config) {
    const rules = config['rules'];
    if (!Array.isArray(rules)) {
      errors.push('rules must be an array');
    } else {
      for (let i = 0; i < rules.length; i++) {
        if (typeof rules[i] !== 'string') {
          errors.push(`rules[${i}] must be a string`);
          break;
        }
      }
    }
  }

  return errors;
}

// --- Risk assessment ---

/**
 * Assess the risk level of each change in the workspace.
 *
 * Per §15:
 * - Low risk: unified-delay, log-level, provider interval, health-check, fake-ip-filter, rule add/remove, DNS params, proxy group config
 * - Medium risk: ipv6, sniffer, proxy-groups
 * - High risk: allow-lan, external-controller, secret, bind-address, ports, TUN, DNS override, system proxy
 */
export function assessWorkspaceRisk(ws: Workspace): RiskAssessment {
  const details: Array<{ change: string; risk: RiskLevel; reason: string }> = [];
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  const ruleRemovalCount = ws.changes.filter((entry) => entry.change.type === 'rule_remove').length;

  for (const applied of ws.changes) {
    const change = applied.change;
    let risk: RiskLevel = 'low';
    let reason = '';

    switch (change.type) {
      case 'set': {
        const key = change.key ?? '';
        if (HIGH_RISK_KEYS.has(key)) {
          risk = 'high';
          reason = `${key} is a high-risk setting (§15)`;
        } else if (MEDIUM_RISK_KEYS.has(key)) {
          risk = 'medium';
          reason = `${key} is a medium-risk setting`;
        } else {
          risk = 'low';
          reason = `${key} is a low-risk setting`;
        }
        break;
      }
      case 'merge_section': {
        const section = change.section ?? '';
        if (section === 'tun' || section === 'dns' || HIGH_RISK_KEYS.has(section)) {
          risk = 'high';
          reason = `${section.toUpperCase()} is a high-risk section requiring strong confirmation (§15)`;
        } else if (MEDIUM_RISK_SECTIONS.has(section)) {
          risk = 'medium';
          reason = `${section} is a medium-risk section`;
        } else {
          risk = 'low';
          reason = `${section} is a low-risk section`;
        }
        break;
      }
      case 'rule_add': {
        risk = 'low';
        reason = 'Rule addition is low-risk (§15)';
        break;
      }
      case 'rule_remove': {
        if (ruleRemovalCount > 10) {
          risk = 'high';
          reason = 'Removing more than 10 rules is a high-risk batch change (§15)';
        } else {
          risk = 'low';
          reason = 'Rule removal is low-risk (§15)';
        }
        break;
      }
    }

    details.push({ change: applied.result, risk, reason });
    if (risk === 'high') highCount++;
    else if (risk === 'medium') mediumCount++;
    else lowCount++;
  }

  const level: RiskLevel = highCount > 0 ? 'high' : mediumCount > 0 ? 'medium' : 'low';

  return {
    level,
    changeCount: ws.changes.length,
    highRiskChanges: highCount,
    mediumRiskChanges: mediumCount,
    lowRiskChanges: lowCount,
    details,
  };
}

// --- Helper ---

function extractRules(config: Record<string, unknown>): string[] {
  const rules = config['rules'];
  if (!Array.isArray(rules)) return [];
  return rules.filter((r): r is string => typeof r === 'string');
}
