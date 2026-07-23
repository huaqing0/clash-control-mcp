/**
 * Tools: clash.config.get_effective, clash.config.get_generated, clash.config.get_persistent, clash.config.audit
 *
 * get_effective:  Mihomo runtime config (from API /configs) - summarized by default
 * get_generated:  Verge generated config (clash-verge.yaml) - summarized by default
 * get_persistent: Real persistent sources summary (profile, merge, script, verge settings)
 * audit:          Audit current configuration for issues (conditional recommendations)
 *
 * Per review: never return full raw config by default. Use summary mode with section support.
 * Per review: clash-verge.yaml is NOT the persistent source - don't let Agent think it is.
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import * as yaml from 'yaml';
import { redactValue, redactString, redactUrlForDisplay } from '../redaction.js';

// --- Config summary helper ---

export interface ConfigSummary {
  configKeys: string[];
  mode?: string;
  mixedPort?: number;
  socksPort?: number;
  port?: number;
  redirPort?: number;
  allowLan?: boolean;
  ipv6?: boolean;
  unifiedDelay?: boolean;
  logLevel?: string;
  dnsSummary?: string | null;
  tunSummary?: string | null;
  proxyGroupCount?: number;
  providerCount?: number;
  ruleCount?: number;
}

export interface ConfigDetail {
  summary: ConfigSummary;
  section?: unknown;
}

/**
 * Section allowlist for get_effective and get_generated.
 *
 * Per P0-1: never allow arbitrary section names. Only return sections that
 * have been reviewed and confirmed safe (no secrets, tokens, subscription URLs,
 * or credentials).
 *
 * Blocked sections (never returned via section param):
 *   - secret (controller secret)
 *   - authentication (proxy credentials)
 *   - proxy-providers (may contain subscription URLs with tokens)
 *   - rule-providers (may contain subscription URLs with tokens)
 *   - proxies (may contain server passwords)
 *   - external-controller (contains secret/credential info)
 */
const SAFE_SECTIONS = new Set([
  'mode',
  'mixed-port',
  'socks-port',
  'port',
  'redir-port',
  'tproxy-port',
  'allow-lan',
  'bind-address',
  'ipv6',
  'unified-delay',
  'log-level',
  'sniffing',
  'find-process-mode',
  'tcp-concurrent',
  'geodata-mode',
  'geodata-loader',
  'tun',
  'dns',
  'sniffer',
  'profile',
  'rules',         // rules themselves don't contain secrets
  'proxy-groups',   // group structure without server details
]);

function isSafeSection(section: string): boolean {
  return SAFE_SECTIONS.has(section.toLowerCase());
}

/**
 * Blocked section names that must never be returned as a section value.
 * These sections may contain secrets, credentials, or subscription URLs.
 */
const BLOCKED_SECTIONS = new Set([
  'secret',
  'authentication',
  'proxy-providers',
  'rule-providers',
  'proxies',
  'external-controller',
  'external-controller-cors',
  'skip-auth-prefixes',
  'tuic-server',
  'ss-config',
  'vmess-config',
  'geox-url', // may contain subscription URLs
]);

export function getBlockedSections(): string[] {
  return Array.from(BLOCKED_SECTIONS).sort();
}

export function getSafeSections(): string[] {
  return Array.from(SAFE_SECTIONS).sort();
}

function summarizeConfig(config: Record<string, unknown> | null): ConfigSummary {
  if (!config) return { configKeys: [] };

  const dns = config['dns'] as Record<string, unknown> | undefined;
  const tun = config['tun'] as Record<string, unknown> | undefined;
  const proxyGroups = config['proxy-groups'] as unknown[] | undefined;
  const proxies = config['proxies'] as unknown[] | undefined;
  const rules = config['rules'] as unknown[] | undefined;

  return {
    configKeys: Object.keys(config),
    mode: config['mode'] as string | undefined,
    mixedPort: config['mixed-port'] as number | undefined,
    socksPort: config['socks-port'] as number | undefined,
    port: config['port'] as number | undefined,
    redirPort: config['redir-port'] as number | undefined,
    allowLan: config['allow-lan'] as boolean | undefined,
    ipv6: config['ipv6'] as boolean | undefined,
    unifiedDelay: config['unified-delay'] as boolean | undefined,
    logLevel: config['log-level'] as string | undefined,
    dnsSummary: dns ? `enable=${dns['enable']}, mode=${dns['enhanced-mode']}, nameservers=${Array.isArray(dns['nameserver']) ? dns['nameserver'].length : 0}` : null,
    tunSummary: tun ? `enable=${tun['enable']}, stack=${tun['stack']}, device=${tun['device']}` : null,
    proxyGroupCount: proxyGroups?.length,
    providerCount: proxies?.length,
    ruleCount: rules?.length,
  };
}

function extractSection(config: Record<string, unknown>, section?: string): { value?: unknown; error?: string } {
  if (!section) return {};
  const lowerSection = section.toLowerCase();

  // Explicitly blocked sections
  if (BLOCKED_SECTIONS.has(lowerSection)) {
    return {
      error: 'The requested section is blocked because it may contain secrets, credentials, or subscription URLs. Use summary mode instead.',
    };
  }

  // Only allow explicitly safe sections
  if (!isSafeSection(lowerSection)) {
    return {
      error: `The requested section is not in the safe allowlist. Allowed sections: ${getSafeSections().join(', ')}`,
    };
  }

  // Return the section value (will be passed through redactValue by caller)
  return { value: config[section] ?? config[lowerSection] };
}

// --- get_effective ---

export async function getEffectiveConfig(client: MihomoClient, section?: string): Promise<ConfigDetail | { error: string }> {
  const config = await client.getConfigs();
  const cfg = config as Record<string, unknown>;
  const summary = summarizeConfig(cfg);
  const extracted = extractSection(cfg, section);
  if (extracted.error) {
    return redactValue({ summary, error: extracted.error }) as { summary: ConfigSummary; error: string };
  }
  return redactValue({ summary, ...(extracted.value !== undefined ? { section: extracted.value } : {}) }) as ConfigDetail;
}

// --- get_generated ---

export function getGeneratedConfig(detection: VergeDetectionResult, section?: string): ConfigDetail | { error: string } {
  if (!detection.generatedConfigPath || !existsSync(detection.generatedConfigPath)) {
    return { error: 'Generated config file (clash-verge.yaml) not found. This file is produced by Verge and is not a persistent source.' };
  }

  try {
    const content = readFileSync(detection.generatedConfigPath, 'utf-8');
    const config = yaml.parse(content) as Record<string, unknown> | null;
    if (!config) return { error: 'Generated config is empty or invalid.' };
    const summary = summarizeConfig(config);
    const extracted = extractSection(config, section);
    if (extracted.error) {
      return redactValue({ summary, error: extracted.error }) as { summary: ConfigSummary; error: string };
    }
    return redactValue({ summary, ...(extracted.value !== undefined ? { section: extracted.value } : {}) }) as ConfigDetail;
  } catch (err) {
    return { error: redactString(`Failed to read generated config: ${normalizeError(err)}`) };
  }
}

// --- get_persistent ---

export interface PersistentSourceSummary {
  generatedConfigPath: string | null;
  generatedConfigNote: string;
  activeProfile: {
    uid: string | null;
    type: string | null;
    name: string | null;
    path: string | null;
    hasMerge: boolean;
    hasScript: boolean;
    hasRules: boolean;
    hasProxies: boolean;
    hasGroups: boolean;
  };
  mergeFile: {
    uid: string | null;
    path: string | null;
    exists: boolean;
    keys: string[];
  };
  vergeSettings: {
    path: string | null;
    exists: boolean;
    keyCount: number;
  };
  configChainNote: string;
}

export function getPersistentConfig(detection: VergeDetectionResult): PersistentSourceSummary {
  const mergeUid = detection.activeProfile?.option?.merge ?? null;
  const mergePath = mergeUid && detection.configRoot ? join(detection.configRoot, 'profiles', `${mergeUid}.yaml`) : null;
  const mergeExists = mergePath ? existsSync(mergePath) : false;
  let mergeKeys: string[] = [];
  if (mergePath && mergeExists) {
    try {
      const content = readFileSync(mergePath, 'utf-8');
      const parsed = yaml.parse(content) as Record<string, unknown> | null;
      if (parsed) mergeKeys = Object.keys(parsed);
    } catch {
      // ignore parse errors for discovery
    }
  }

  return {
    generatedConfigPath: detection.generatedConfigPath,
    generatedConfigNote: 'clash-verge.yaml is a GENERATED file, not a persistent source. Do NOT modify it directly. Modify the profile/merge/override layer instead.',
    activeProfile: {
      uid: detection.activeProfile?.uid ?? null,
      type: detection.activeProfile?.type ?? null,
      name: detection.activeProfile?.name ?? null,
      path: detection.activeProfilePath,
      hasMerge: !!detection.activeProfile?.option?.merge,
      hasScript: !!detection.activeProfile?.option?.script,
      hasRules: !!detection.activeProfile?.option?.rules,
      hasProxies: !!detection.activeProfile?.option?.proxies,
      hasGroups: !!detection.activeProfile?.option?.groups,
    },
    mergeFile: {
      uid: mergeUid,
      path: mergePath,
      exists: mergeExists,
      keys: mergeKeys,
    },
    vergeSettings: {
      path: detection.vergeYamlPath,
      exists: !!detection.vergeYaml,
      keyCount: detection.vergeYaml ? Object.keys(detection.vergeYaml).length : 0,
    },
    configChainNote: 'Persistent config chain: remote/local profile -> merge/script/rules/proxies/groups -> Verge generates clash-verge.yaml -> Mihomo runtime. Persistent modifications must target the profile/merge layer, not the generated file.',
  };
}

// --- audit ---

export interface AuditIssue {
  severity: 'critical' | 'warning' | 'info';
  section: string;
  currentFact: string;
  potentialImpact: string;
  recommendation: string;
  applicabilityCondition: string;
}

export async function auditConfig(
  client: MihomoClient,
  detection: VergeDetectionResult
): Promise<{ issues: AuditIssue[]; summary: string }> {
  const issues: AuditIssue[] = [];

  // 1. Check runtime config
  try {
    const config = await client.getConfigs();
    const cfg = config as Record<string, unknown>;

    // Mode
    if (cfg.mode === 'global') {
      issues.push({
        severity: 'info',
        section: 'mode',
        currentFact: 'Running in global mode - all traffic goes through the selected proxy',
        potentialImpact: 'No rule-based routing; all traffic uses the same proxy regardless of destination',
        recommendation: 'Consider switching to rule mode if you need granular traffic routing',
        applicabilityCondition: 'Only relevant if you want different proxies for different services/regions',
      });
    }

    // allow-lan
    if (cfg['allow-lan'] === true) {
      issues.push({
        severity: 'warning',
        section: 'allow-lan',
        currentFact: 'Allow LAN is enabled - other devices on your network can use this proxy',
        potentialImpact: 'Any device on the same LAN can route traffic through your proxy',
        recommendation: 'If you do not share the proxy with other devices, consider disabling allow-lan. If you do share, ensure authentication is configured.',
        applicabilityCondition: 'High risk on public/shared networks; low risk on trusted home networks',
      });
    }

    // sniffer - use correct field name from Mihomo v1.19.x
    // Mihomo v1.19.x exposes 'sniffing' in /configs (deprecated field).
    // The newer 'sniffer' block may not appear in /configs if not configured.
    const sniffingEnabled = cfg['sniffing'] === true;
    const snifferBlock = cfg['sniffer'] as Record<string, unknown> | undefined;
    const snifferEnabled = snifferBlock?.['enable'] === true;

    if (!sniffingEnabled && !snifferEnabled) {
      issues.push({
        severity: 'info',
        section: 'sniffer',
        currentFact: 'Sniffer is not enabled (sniffing=false, sniffer.enable not found)',
        potentialImpact: 'Domain-based rules may not work correctly for HTTPS traffic because the destination is known only by IP until SNI is sniffed',
        recommendation: 'Consider enabling sniffer if you rely on domain-based rules (e.g. DOMAIN-SUFFIX, GEOSITE)',
        applicabilityCondition: 'Only relevant if you use domain-based routing rules. If you use only IP-based rules or global mode, this has no effect.',
      });
    }

    // TUN strict-route
    if (typeof cfg.tun === 'object' && cfg.tun !== null) {
      const tun = cfg.tun as Record<string, unknown>;
      if (tun['strict-route'] === false) {
        issues.push({
          severity: 'info',
          section: 'tun.strict-route',
          currentFact: 'TUN strict-route is disabled',
          potentialImpact: 'Some traffic may bypass the TUN interface, potentially leaking outside the proxy',
          recommendation: 'Consider enabling strict-route for more complete traffic capture',
          applicabilityCondition: 'Only relevant when TUN mode is active. Enabling may affect LAN connectivity or certain VPN configurations.',
        });
      }
    }
  } catch (err) {
    issues.push({
      severity: 'critical',
      section: 'runtime',
      currentFact: `Failed to read runtime config: ${normalizeError(err)}`,
      potentialImpact: 'Cannot audit runtime configuration',
      recommendation: 'Check Mihomo controller connectivity and secret configuration',
      applicabilityCondition: 'Always applicable',
    });
  }

  // 2. Check persistent config (generated file - for reference only)
  if (detection.generatedConfigPath && existsSync(detection.generatedConfigPath)) {
    try {
      const content = readFileSync(detection.generatedConfigPath, 'utf-8');
      const config = yaml.parse(content) as Record<string, unknown> | null;

      if (config) {
        const ruleCount = (config['rules'] as unknown[] | undefined)?.length ?? 0;
        if (ruleCount === 0) {
          issues.push({
            severity: 'warning',
            section: 'rules',
            currentFact: 'No rules found in generated config',
            potentialImpact: 'In rule mode, all traffic would go to the default/MATCH rule',
            recommendation: 'Add rules for proper traffic routing if using rule mode',
            applicabilityCondition: 'Only relevant in rule mode. In global mode, rules are bypassed.',
          });
        }

        const groupCount = (config['proxy-groups'] as unknown[] | undefined)?.length ?? 0;
        if (groupCount === 0) {
          issues.push({
            severity: 'info',
            section: 'proxy-groups',
            currentFact: 'No proxy groups found in generated config',
            potentialImpact: 'Cannot switch between proxies via groups',
            recommendation: 'Consider adding proxy groups for better proxy management',
            applicabilityCondition: 'Only relevant if you want group-based proxy selection',
          });
        }
      }
    } catch (err) {
      issues.push({
        severity: 'warning',
        section: 'generated-config',
        currentFact: `Failed to parse generated config: ${normalizeError(err)}`,
        potentialImpact: 'Cannot audit persistent config structure',
        recommendation: 'Check clash-verge.yaml syntax',
        applicabilityCondition: 'Always applicable',
      });
    }
  }

  // 3. Compatibility
  if (detection.compatibility === 'unsupported') {
    issues.push({
      severity: 'critical',
      section: 'compatibility',
      currentFact: `Verge version ${detection.appVersion} is below minimum supported ${detection.minimumSupportedVersion}`,
      potentialImpact: 'Config structure may have changed; detection and settings discovery may be inaccurate',
      recommendation: 'Upgrade Clash Verge Rev',
      applicabilityCondition: 'Always applicable',
    });
  } else if (detection.compatibility === 'compatible') {
    issues.push({
      severity: 'info',
      section: 'compatibility',
      currentFact: `Verge version ${detection.appVersion} is compatible but not fully tested (tested: ${detection.testedVersions.join(', ')})`,
      potentialImpact: 'Some features may behave differently than on tested versions',
      recommendation: 'If you encounter issues, consider switching to a tested version',
      applicabilityCondition: 'Only relevant if you experience unexpected behavior',
    });
  }

  // 4. Privileged service
  if (!detection.privilegedServiceInstalled) {
    issues.push({
      severity: 'info',
      section: 'privileged-service',
      currentFact: 'Verge privileged service is not installed',
      potentialImpact: 'TUN mode and system proxy may require manual setup or elevated permissions',
      recommendation: 'Install privileged service via Verge Settings > Service Mode if you need TUN or system proxy',
      applicabilityCondition: 'Only relevant if you use TUN mode or system proxy. If you use manual proxy configuration, this is not needed.',
    });
  }

  const critical = issues.filter((i) => i.severity === 'critical').length;
  const warnings = issues.filter((i) => i.severity === 'warning').length;
  const info = issues.filter((i) => i.severity === 'info').length;
  const summary = `${critical} critical, ${warnings} warnings, ${info} info - ${issues.length} total issues`;

  return { issues: redactValue(issues) as AuditIssue[], summary };
}

/**
 * Normalize any error into a safe redacted string.
 * Never leaks file paths, subscription URLs, secrets, or YAML content.
 */
export function normalizeError(err: unknown): string {
  if (err instanceof Error) {
    return redactString(err.message);
  }
  if (typeof err === 'string') {
    return redactString(err);
  }
  return redactString(String(err ?? 'unknown error'));
}

/**
 * v1.0 整改 P0-3: 安全读取 generated config 中的 proxy-providers health-check 结构。
 *
 * proxy-providers 段被 BLOCKED_SECTIONS 阻止（可能含订阅 URL），但 health-checks 优化器
 * 需要读取 Provider 的 health-check 子结构（enable/interval/url/lazy/timeout）。
 *
 * 本函数只提取 health-check 子字段，不返回 proxy-providers 的其他字段（如 url、path、token），
 * 并对 health-check.url 进行脱敏（虽然是公开的 generate_204 端点，但仍统一脱敏）。
 *
 * 返回格式：{ [providerName: string]: { 'health-check': { enable?, interval?, url?, lazy?, timeout? } } }
 */
export function getGeneratedProxyProviderHealthChecks(
  detection: VergeDetectionResult,
): { settings: Record<string, Record<string, unknown>> } | { error: string } {
  if (!detection.generatedConfigPath || !existsSync(detection.generatedConfigPath)) {
    return { error: 'Generated config file (clash-verge.yaml) not found.' };
  }

  try {
    const content = readFileSync(detection.generatedConfigPath, 'utf-8');
    const config = yaml.parse(content) as Record<string, unknown> | null;
    if (!config) return { error: 'Generated config is empty or invalid.' };

    const proxyProviders = config['proxy-providers'] as Record<string, Record<string, unknown>> | undefined;
    if (!proxyProviders || typeof proxyProviders !== 'object') {
      // A valid generated config may contain only inline proxies/groups. The
      // absence of proxy-providers is evidence that there are no persisted
      // Provider health-check targets, not a read failure.
      return { settings: {} };
    }

    // 只提取 health-check 子字段，不返回其他字段（url/path/token 等）
    const result: Record<string, Record<string, unknown>> = {};
    for (const [name, provider] of Object.entries(proxyProviders)) {
      const hc = provider?.['health-check'];
      if (hc && typeof hc === 'object') {
        const hcRecord = hc as Record<string, unknown>;
        result[name] = {
          'health-check': {
            enable: hcRecord['enable'],
            interval: hcRecord['interval'],
            url: hcRecord['url'] ? redactUrlForDisplay(String(hcRecord['url'])) : undefined,
            lazy: hcRecord['lazy'],
            timeout: hcRecord['timeout'],
          },
        };
      } else {
        // 即使没有 health-check，也记录 provider 存在（但无 hc 配置）
        result[name] = {};
      }
    }

    return { settings: result };
  } catch (err) {
    return { error: redactString(`Failed to read proxy-providers health-check: ${normalizeError(err)}`) };
  }
}
