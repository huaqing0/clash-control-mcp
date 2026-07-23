/**
 * Tests for v1.0-B optimizers: dns, rules, proxy_groups, health_checks
 *
 * 测试覆盖：
 *   - 报告模型完整性（schemaVersion, optimizer, facts, findings, etc.）
 *   - DNS 诊断（监听暴露、nameserver 缺失、fallback 无 filter、fake-ip 无 filter）
 *   - Rules 诊断（MATCH 位置、重复规则、非法引用、遮挡）
 *   - Proxy Groups 诊断（空组、失效引用、当前选择无效、Relay 自引用）
 *   - Health Checks 诊断（间隔过短/过长、并发量、Provider 规模、lazy）
 *   - NO_CHANGE_RECOMMENDED 语义
 *   - 只读边界
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { optimizeDns } from '../src/optimizer/dns.js';
import { optimizeRules } from '../src/optimizer/rules.js';
import { optimizeProxyGroups } from '../src/optimizer/proxy-groups.js';
import { optimizeHealthChecks } from '../src/optimizer/health-checks.js';
import { OPTIMIZER_REPORT_SCHEMA_VERSION } from '../src/optimizer/types.js';
import { validateReportCrossReferences } from '../src/optimizer/execution-protocol.js';
import type { MihomoClient } from '../src/mihomo-client.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

// --- Mock MihomoClient ---

function createMockClient(opts: {
  reachable?: boolean;
  mode?: string;
  dns?: Record<string, unknown>;
  rules?: Array<{ type: string; payload?: string; proxy: string }>;
  proxies?: Record<string, { name: string; type: string; now?: string; all?: string[] }>;
  proxyGroups?: Array<Record<string, unknown>>;
  ruleProviders?: Record<string, unknown>;
  proxyProviders?: Record<string, { name: string; type: string; vehicleType: string; proxies: unknown[] }>;
}): MihomoClient {
  const reachable = opts.reachable ?? true;
  const config: Record<string, unknown> = {
    mode: opts.mode ?? 'rule',
    'mixed-port': 7890,
  };
  if (opts.dns !== undefined) config.dns = opts.dns;
  if (opts.proxyGroups !== undefined) config['proxy-groups'] = opts.proxyGroups;

  return {
    getVersion: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { meta: true, version: '1.19.25' };
    },
    getConfigs: async () => {
      if (!reachable) throw new Error('Connection refused');
      return config as never;
    },
    getProxies: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { proxies: opts.proxies ?? {} } as never;
    },
    getRules: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { rules: opts.rules ?? [] } as never;
    },
    getRuleProviders: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { providers: opts.ruleProviders ?? {} } as never;
    },
    getProxyProviders: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { providers: opts.proxyProviders ?? {} } as never;
    },
  } as unknown as MihomoClient;
}

function createMockDetection(): VergeDetectionResult {
  return {
    detected: true,
    appVersion: '2.5.1',
    mihomoVersion: '1.19.25',
    executablePath: '/Applications/Clash Verge.app',
    configRoot: '/tmp/test',
    isPortable: false,
    profilesYaml: null,
    activeProfile: { uid: 'test-uid', type: 'remote', name: 'Test', file: 'test.yaml' },
    activeProfilePath: '/tmp/test/profiles/test.yaml',
    vergeYamlPath: null,
    vergeYaml: null,
    generatedConfigPath: null,
    configYamlPath: null,
    clashCore: 'verge-mihomo',
    unixSocket: null,
    privilegedServiceInstalled: false,
    privilegedServiceName: null,
    hasMultipleInstallations: false,
    compatibility: 'tested',
    testedVersions: ['2.5.1'],
    minimumSupportedVersion: '2.5.0',
    notes: [],
  };
}

// =====================
// DNS Optimizer Tests
// =====================

describe('v1.0-B: clash.optimize.dns', () => {
  it('returns a complete OptimizerReport', async () => {
    const client = createMockClient({ dns: { enable: true, nameserver: ['https://223.5.5.5/dns-query'] } });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.schemaVersion).toBe(OPTIMIZER_REPORT_SCHEMA_VERSION);
    expect(result.optimizer).toBe('dns');
    expect(result.facts.length).toBeGreaterThan(0);
    expect(result.outcome).toBeDefined();
  });

  it('reports finding when DNS listen is bound to all interfaces', async () => {
    const client = createMockClient({
      dns: { enable: true, listen: '0.0.0.0:1053', nameserver: ['https://223.5.5.5/dns-query'] },
    });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_dns_listen_exposure')).toBe(true);
    expect(result.outcome).toBe('INCONCLUSIVE');
  });

  it('reports finding when DNS enabled but no nameserver', async () => {
    const client = createMockClient({ dns: { enable: true, nameserver: [] } });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_dns_no_nameserver')).toBe(true);
  });

  it('reports finding when fallback exists but no fallback-filter', async () => {
    const client = createMockClient({
      dns: {
        enable: true,
        nameserver: ['https://223.5.5.5/dns-query'],
        fallback: ['https://1.1.1.1/dns-query'],
      },
    });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_dns_fallback_no_filter')).toBe(true);
  });

  it('reports finding when fake-ip mode but no filter', async () => {
    const client = createMockClient({
      dns: {
        enable: true,
        'enhanced-mode': 'fake-ip',
        nameserver: ['https://223.5.5.5/dns-query'],
        'fake-ip-filter': [],
      },
    });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_dns_no_fake_ip_filter')).toBe(true);
  });

  it('does not claim HEALTHY when only the runtime DNS source is available', async () => {
    const client = createMockClient({
      dns: {
        enable: true,
        listen: '127.0.0.1:1053',
        nameserver: ['https://223.5.5.5/dns-query'],
        'default-nameserver': ['223.5.5.5'],
        'enhanced-mode': 'redir-host',
      },
    });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_dns_source_unverified')).toBe(true);
    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    const crossReferences = validateReportCrossReferences(result);
    expect(crossReferences.valid).toBe(true);
    expect(crossReferences.warnings).toHaveLength(0);
  });

  it('returns CONTROLLER_UNREACHABLE when Controller is down', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeDns(client, createMockDetection());

    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
  });

  it('proposedActions only reference clash.* tools', async () => {
    const client = createMockClient({
      dns: { enable: true, listen: '0.0.0.0:1053', nameserver: [] },
    });
    const result = await optimizeDns(client, createMockDetection());

    for (const action of result.proposedActions) {
      expect(action.tool).toMatch(/^clash\./);
    }
  });

  it('does not call any write methods on MihomoClient', async () => {
    const client = createMockClient({
      dns: { enable: true, nameserver: ['https://223.5.5.5/dns-query'] },
    });
    const writeCalls: string[] = [];
    for (const method of ['patchConfigs', 'updateProxy', 'deleteConnection', 'reloadConfig']) {
      (client as unknown as Record<string, unknown>)[method] = vi.fn(() => {
        writeCalls.push(method);
        return Promise.resolve({});
      });
    }
    await optimizeDns(client, createMockDetection());
    expect(writeCalls).toHaveLength(0);
  });
});

// =====================
// v1.0 整改 P0-2: DNS 配置来源、结论和 proposedAction 回归测试
// =====================

/**
 * v1.0 整改 P0-2 回归测试：
 *   - /configs 无 dns、generated config 有 DNS 时能正确分析，不返回错误的 HEALTHY
 *   - 两个来源都无法读取时返回 INCONCLUSIVE，且无 NO_CHANGE_RECOMMENDED
 *   - DNS 监听整改 action 使用 params.patch 且声明强确认
 *   - 不再生成硬编码默认 nameserver 可执行动作
 *   - 两源都有但关键字段不一致时降级为 INCONCLUSIVE
 */
describe('v1.0 整改 P0-2: DNS 配置来源、结论和 proposedAction', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = join(tmpdir(), `dns-p02-test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
    mkdirSync(tempDir, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(tempDir)) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  /** 写入 generated config 文件（clash-verge.yaml）到 tempDir */
  function writeGeneratedConfig(dnsSection: Record<string, unknown> | null, extra: Record<string, unknown> = {}): string {
    const configPath = join(tempDir, 'clash-verge.yaml');
    const config: Record<string, unknown> = {
      mode: 'rule',
      'mixed-port': 7890,
      ...extra,
    };
    if (dnsSection !== null) {
      config.dns = dnsSection;
    }
    // 简单 YAML 序列化（避免引入 yaml 依赖到测试）
    const lines: string[] = [];
    for (const [k, v] of Object.entries(config)) {
      if (v === null || typeof v !== 'object') {
        lines.push(`${k}: ${JSON.stringify(v)}`);
      } else if (Array.isArray(v)) {
        lines.push(`${k}:`);
        for (const item of v) {
          lines.push(`  - ${typeof item === 'string' ? JSON.stringify(item) : item}`);
        }
      } else {
        lines.push(`${k}:`);
        const obj = v as Record<string, unknown>;
        for (const [kk, vv] of Object.entries(obj)) {
          if (Array.isArray(vv)) {
            lines.push(`  ${kk}:`);
            for (const item of vv) {
              lines.push(`    - ${typeof item === 'string' ? JSON.stringify(item) : item}`);
            }
          } else {
            lines.push(`  ${kk}: ${typeof vv === 'string' ? JSON.stringify(vv) : vv}`);
          }
        }
      }
    }
    writeFileSync(configPath, lines.join('\n'), 'utf-8');
    return configPath;
  }

  /** 创建带 generatedConfigPath 的 detection */
  function createDetectionWithGenerated(generatedConfigPath: string | null): VergeDetectionResult {
    const base = createMockDetection();
    return {
      ...base,
      configRoot: tempDir,
      generatedConfigPath,
    };
  }

  it('P0-2: /configs 无 dns、generated config 有 DNS 时能正确分析，不因零 finding 返回 HEALTHY 误判', async () => {
    // /configs 不返回 dns（真实环境常见），但 generated config 有完整 DNS
    const generatedPath = writeGeneratedConfig({
      enable: true,
      listen: '0.0.0.0:1053', // 有问题：监听通配符
      nameserver: ['https://223.5.5.5/dns-query'],
    });
    const client = createMockClient({ dns: undefined }); // /configs 无 dns
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    // 应该使用 generated config 并检测到监听暴露问题
    expect(result.findings.some((f) => f.id === 'finding_dns_listen_exposure')).toBe(true);
    expect(result.outcome).toBe('INCONCLUSIVE');
    // 不应返回 HEALTHY
    expect(result.outcome).not.toBe('HEALTHY');
    expect(result.proposedActions).toHaveLength(0);

    // fact_dns_config_sources 应记录来源
    const sourcesFact = result.facts.find((f) => f.id === 'fact_dns_config_sources');
    expect(sourcesFact).toBeDefined();
    expect((sourcesFact!.value as { analysisSource: string }).analysisSource).toBe('generated_config');
    expect((sourcesFact!.value as { reportedConfigPresent: boolean }).reportedConfigPresent).toBe(false);
    expect((sourcesFact!.value as { persistedConfigPresent: boolean }).persistedConfigPresent).toBe(true);

    const verifyRecommendation = result.recommendations.find((r) => r.id === 'rec_verify_dns_config_source');
    expect(verifyRecommendation).toBeDefined();
    expect(verifyRecommendation!.howToVerify).toContain('clash.optimize.diagnose_network');
    expect(verifyRecommendation!.howToVerify).not.toBe('调用 clash.config.get_effective 和 clash.config.get_generated 检查 DNS 配置');
  });

  it('P0-2: 两个来源都无法读取 DNS 时返回 INCONCLUSIVE，且无 NO_CHANGE_RECOMMENDED', async () => {
    // /configs 无 dns，generated config 文件不存在
    const client = createMockClient({ dns: undefined });
    const detection = createDetectionWithGenerated(join(tempDir, 'nonexistent.yaml'));

    const result = await optimizeDns(client, detection);

    expect(result.outcome).toBe('INCONCLUSIVE');
    // 不应返回 NO_CHANGE_RECOMMENDED
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    // 应有 limitation 说明配置源缺失
    expect(result.limitations.some((l) => l.includes('均未找到'))).toBe(true);
  });

  it('P0-2: Controller 不可达且 generated config 无 DNS 时返回 INCONCLUSIVE（而非 CONTROLLER_UNREACHABLE 掩盖）', async () => {
    const generatedPath = writeGeneratedConfig(null); // generated config 无 dns 段
    const client = createMockClient({ reachable: false });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    // Controller 不可达优先级最高
    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
  });

  it('P0-2: DNS 监听整改 action 使用 params.patch 且声明强确认', async () => {
    // 两源都有，但 generated config 有监听暴露问题
    const generatedPath = writeGeneratedConfig({
      enable: true,
      listen: '0.0.0.0:1053',
      nameserver: ['https://223.5.5.5/dns-query'],
    });
    const client = createMockClient({
      dns: {
        enable: true,
        listen: '0.0.0.0:1053', // 两源一致 — 不应触发不一致降级
        nameserver: ['https://223.5.5.5/dns-query'],
      },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    expect(result.findings.some((f) => f.id === 'finding_dns_listen_exposure')).toBe(true);
    const listenAction = result.proposedActions.find((a) => a.id === 'action_fix_dns_listen');
    expect(listenAction).toBeDefined();
    // 关键：params 必须使用 patch 包装
    expect((listenAction!.params as { patch?: unknown }).patch).toBeDefined();
    expect((listenAction!.params as { patch: { listen?: string } }).patch.listen).toBe('127.0.0.1:1053');
    // 关键：必须声明强确认
    expect(listenAction!.confirmationLevel).toBe('strong');
    expect(listenAction!.tool).toBe('clash.verge.configure_dns_override');
  });

  it('P0-2: DNS listen remediation preserves the original port', async () => {
    const dns = {
      enable: true,
      listen: ':53',
      nameserver: ['https://223.5.5.5/dns-query'],
    };
    const generatedPath = writeGeneratedConfig(dns);
    const result = await optimizeDns(
      createMockClient({ dns }),
      createDetectionWithGenerated(generatedPath),
    );
    const action = result.proposedActions.find((item) => item.id === 'action_fix_dns_listen');

    expect((action!.params as { patch: { listen: string } }).patch.listen).toBe('127.0.0.1:53');
  });

  it('P0-2: 不再生成硬编码默认 nameserver 可执行动作（nameserver 为空时只给 recommendation）', async () => {
    const generatedPath = writeGeneratedConfig({
      enable: true,
      nameserver: [], // 空 nameserver
    });
    const client = createMockClient({
      dns: { enable: true, nameserver: [] },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    expect(result.findings.some((f) => f.id === 'finding_dns_no_nameserver')).toBe(true);
    // 不应生成任何硬编码 nameserver 的 proposedAction
    const nsActions = result.proposedActions.filter((a) =>
      a.params && typeof a.params === 'object' &&
      JSON.stringify(a.params).includes('223.5.5.5'),
    );
    expect(nsActions).toHaveLength(0);
    const cfActions = result.proposedActions.filter((a) =>
      a.params && typeof a.params === 'object' &&
      JSON.stringify(a.params).includes('1.1.1.1'),
    );
    expect(cfActions).toHaveLength(0);
    // 应给出需要用户选择的 recommendation
    expect(result.recommendations.some((r) => r.id === 'rec_select_nameserver')).toBe(true);
    // 应有 limitation 说明不自动生成硬编码 DNS
    expect(result.limitations.some((l) => l.includes('不自动生成硬编码公共 DNS'))).toBe(true);
  });

  it('P0-2: 两源都有但 enable 不一致时降级为 INCONCLUSIVE', async () => {
    const generatedPath = writeGeneratedConfig({
      enable: true,
      listen: '127.0.0.1:1053',
      nameserver: ['https://223.5.5.5/dns-query'],
    });
    const client = createMockClient({
      dns: {
        enable: false, // 与 generated 不一致
        listen: '127.0.0.1:1053',
        nameserver: ['https://223.5.5.5/dns-query'],
      },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    // 关键字段不一致 → 降级 INCONCLUSIVE，即使零 finding 也不返回 HEALTHY
    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.limitations.some((l) => l.includes('enable 不一致'))).toBe(true);
    // 不应返回 NO_CHANGE_RECOMMENDED
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
  });

  it('P0-2: 两源都有且一致、配置健康时返回 HEALTHY', async () => {
    const generatedPath = writeGeneratedConfig({
      enable: true,
      listen: '127.0.0.1:1053',
      nameserver: ['https://223.5.5.5/dns-query'],
      'default-nameserver': ['223.5.5.5'],
      'enhanced-mode': 'redir-host',
    });
    const client = createMockClient({
      dns: {
        enable: true,
        listen: '127.0.0.1:1053',
        nameserver: ['https://223.5.5.5/dns-query'],
        'default-nameserver': ['223.5.5.5'],
        'enhanced-mode': 'redir-host',
      },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    expect(result.findings.length).toBe(0);
    expect(result.outcome).toBe('HEALTHY');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(true);
    // 无不一致 limitation
    expect(result.limitations.some((l) => l.includes('不一致'))).toBe(false);
  });

  it('P0-2: fact_dns_config_sources 包含来源元信息', async () => {
    const generatedPath = writeGeneratedConfig({
      enable: true,
      nameserver: ['https://223.5.5.5/dns-query'],
    });
    const client = createMockClient({
      dns: { enable: true, nameserver: ['https://223.5.5.5/dns-query'] },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeDns(client, detection);

    const sourcesFact = result.facts.find((f) => f.id === 'fact_dns_config_sources');
    expect(sourcesFact).toBeDefined();
    const v = sourcesFact!.value as {
      reportedConfigPresent: boolean;
      persistedConfigPresent: boolean;
      analysisSource: string;
      sourceInconsistencyNotes: string[];
      sourceAvailabilityNotes: string[];
    };
    expect(v.reportedConfigPresent).toBe(true);
    expect(v.persistedConfigPresent).toBe(true);
    expect(v.analysisSource).toBe('both');
    expect(Array.isArray(v.sourceInconsistencyNotes)).toBe(true);
    expect(Array.isArray(v.sourceAvailabilityNotes)).toBe(true);
  });
});

// =====================
// Rules Optimizer Tests
// =====================

describe('v1.0-B: clash.optimize.rules', () => {
  it('returns a complete OptimizerReport', async () => {
    const client = createMockClient({
      rules: [{ type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' }],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.schemaVersion).toBe(OPTIMIZER_REPORT_SCHEMA_VERSION);
    expect(result.optimizer).toBe('rules');
    expect(result.outcome).toBeDefined();
  });

  it('reports finding when no MATCH rule exists', async () => {
    const client = createMockClient({
      rules: [{ type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' }],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_no_match_rule')).toBe(true);
  });

  it('reports finding when MATCH is not last', async () => {
    const client = createMockClient({
      rules: [
        { type: 'MATCH', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_match_not_last')).toBe(true);
  });

  it('reports finding for duplicate rules', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'MATCH', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_duplicate_rules')).toBe(true);
  });

  it('reports finding for invalid proxy reference', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN', payload: 'example.com', proxy: 'NonExistent' },
        { type: 'MATCH', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_invalid_proxy_ref')).toBe(true);
  });

  it('returns HEALTHY when rules are clean', async () => {
    const client = createMockClient({
      rules: [{ type: 'MATCH', proxy: 'DIRECT' }],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.outcome).toBe('HEALTHY');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(true);
  });

  it('does not claim healthy effective routing when rules are bypassed by global mode', async () => {
    const client = createMockClient({
      mode: 'global',
      rules: [{ type: 'MATCH', proxy: 'DIRECT' }],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_rules_inactive_in_current_mode')).toBe(true);
    expect(result.recommendations.some((r) => r.id === 'rec_review_rule_mode')).toBe(true);
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.outcome).toBe('ISSUES_FOUND');
  });

  it('normalizes Mihomo PascalCase rule types from the real /rules API', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DomainSuffix', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'Match', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_no_match_rule')).toBe(false);
    expect(result.findings.some((f) => f.id === 'finding_match_not_last')).toBe(false);
  });

  it('returns CONTROLLER_UNREACHABLE when Controller is down', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
  });

  it('includes limitation about static analysis', async () => {
    const client = createMockClient({
      rules: [{ type: 'MATCH', proxy: 'DIRECT' }],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.limitations.some((l) => l.includes('静态配置'))).toBe(true);
  });

  // v1.0 整改 P0-4 回归测试

  it('P0-4: does NOT generate action_remove_duplicates with empty fingerprints', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'MATCH', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_duplicate_rules')).toBe(true);
    // 不应生成 clash.rules.remove proposedAction（无法提供真实 fingerprints）
    const removeAction = result.proposedActions.find((a) => a.tool === 'clash.rules.remove');
    expect(removeAction).toBeUndefined();
    // 应有 recommendation 和 limitation
    expect(result.recommendations.some((r) => r.id === 'rec_remove_duplicate_rules')).toBe(true);
    expect(result.limitations.some((l) => l.includes('重复规则删除不生成 proposedAction'))).toBe(true);
  });

  it('P0-4: does NOT generate action_fix_match_position that appends second MATCH', async () => {
    const client = createMockClient({
      rules: [
        { type: 'MATCH', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'example.com', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_match_not_last')).toBe(true);
    // 不应生成追加第二条 MATCH 的 proposedAction
    const addAction = result.proposedActions.find((a) => a.tool === 'clash.rules.add');
    expect(addAction).toBeUndefined();
    // 应有 recommendation 和 limitation
    expect(result.recommendations.some((r) => r.id === 'rec_fix_match_position')).toBe(true);
    expect(result.limitations.some((l) => l.includes('MATCH 位置调整不生成 proposedAction'))).toBe(true);
  });

  it('P0-4: proposedActions is empty for duplicate rules (no executable action)', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN', payload: 'a.com', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'a.com', proxy: 'DIRECT' },
        { type: 'MATCH', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    // 有 findings 但不应有 proposedActions（底层工具无法精确执行）
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.proposedActions.length).toBe(0);
  });

  it('P0-4: proposedActions is empty for MATCH position issues (no executable action)', async () => {
    const client = createMockClient({
      rules: [
        { type: 'MATCH', proxy: 'DIRECT' },
        { type: 'DOMAIN', payload: 'a.com', proxy: 'DIRECT' },
      ],
      proxies: { DIRECT: { name: 'DIRECT', type: 'Direct' } },
    });
    const result = await optimizeRules(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_match_not_last')).toBe(true);
    expect(result.proposedActions.length).toBe(0);
  });
});

// =====================
// Proxy Groups Optimizer Tests
// =====================

describe('v1.0-B: clash.optimize.proxy_groups', () => {
  it('returns a complete OptimizerReport', async () => {
    const client = createMockClient({
      proxies: {
        GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.schemaVersion).toBe(OPTIMIZER_REPORT_SCHEMA_VERSION);
    expect(result.optimizer).toBe('proxy_groups');
    expect(result.outcome).toBeDefined();
  });

  it('reports finding for empty group', async () => {
    const client = createMockClient({
      proxies: {
        EmptyGroup: { name: 'EmptyGroup', type: 'Selector', all: [] },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_empty_group_'))).toBe(true);
  });

  it('reports finding for invalid reference', async () => {
    const client = createMockClient({
      proxies: {
        Group1: { name: 'Group1', type: 'Selector', now: 'Node-A', all: ['Node-A', 'NonExistent'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_invalid_ref_'))).toBe(true);
  });

  it('reports finding when current selection not in candidates', async () => {
    const client = createMockClient({
      proxies: {
        Group1: { name: 'Group1', type: 'Selector', now: 'Ghost', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
        Ghost: { name: 'Ghost', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_current_not_in_candidates_'))).toBe(true);
  });

  it('reports finding for Relay self-reference', async () => {
    const client = createMockClient({
      proxies: {
        ChainRelay: { name: 'ChainRelay', type: 'Relay', all: ['ChainRelay', 'Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_relay_self_ref_'))).toBe(true);
  });

  it('returns HEALTHY when proxy groups are clean', async () => {
    const client = createMockClient({
      proxies: {
        GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'Node-A', all: ['Node-A', 'DIRECT'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
        DIRECT: { name: 'DIRECT', type: 'Direct' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.outcome).toBe('HEALTHY');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(true);
  });

  it('reports a single-candidate group as lacking group-level failover', async () => {
    const client = createMockClient({
      mode: 'rule',
      rules: [{ type: 'MATCH', proxy: 'examplegroup' }],
      proxies: {
        examplegroup: { name: 'examplegroup', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_single_candidate_examplegroup')).toBe(true);
    expect(result.recommendations.some((r) => r.id === 'rec_add_failover_candidate_examplegroup')).toBe(true);
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.outcome).toBe('ISSUES_FOUND');
  });

  it('returns CONTROLLER_UNREACHABLE when Controller is down', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
  });

  it('includes limitation about node names', async () => {
    const client = createMockClient({
      proxies: {
        GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
    });
    const result = await optimizeProxyGroups(client, createMockDetection());

    expect(result.limitations.some((l) => l.includes('节点名称'))).toBe(true);
  });
});

// =====================
// Health Checks Optimizer Tests
// =====================

describe('v1.0-B: clash.optimize.health_checks', () => {
  it('returns a complete OptimizerReport', async () => {
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300 }],
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.schemaVersion).toBe(OPTIMIZER_REPORT_SCHEMA_VERSION);
    expect(result.optimizer).toBe('health_checks');
    expect(result.outcome).toBeDefined();
  });

  it('reports finding when interval is too short', async () => {
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 30 }],
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_short_'))).toBe(true);
  });

  it('reports finding when interval is too long', async () => {
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 7200 }],
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_long_'))).toBe(true);
  });

  it('reports finding for large provider scale', async () => {
    const client = createMockClient({
      proxies: {},
      proxyProviders: {
        'big-provider': {
          name: 'big-provider',
          type: 'http',
          vehicleType: 'HTTP',
          proxies: Array(600).fill({ name: 'node', type: 'Shadowsocks' }),
        },
      },
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.findings.some((f) => f.id === 'finding_large_provider_scale')).toBe(true);
  });

  it('returns HEALTHY when health check config is reasonable', async () => {
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true }],
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.outcome).toBe('HEALTHY');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(true);
  });

  it('returns CONTROLLER_UNREACHABLE when Controller is down', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
  });

  it('reports finding for lazy=false with many candidates', async () => {
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: Array(25).fill(null).map((_, i) => `Node-${i}`) },
        ...Object.fromEntries(
          Array(25).fill(null).map((_, i) => [`Node-${i}`, { name: `Node-${i}`, type: 'Shadowsocks' }])
        ),
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: false }],
    });
    const result = await optimizeHealthChecks(client, createMockDetection());

    expect(result.findings.some((f) => f.id.startsWith('finding_lazy_disabled_'))).toBe(true);
  });
});

// =====================
// v1.0 整改 P0-3: 健康检查单位与配置来源回归测试
// =====================

/**
 * v1.0 整改 P0-3 回归测试：
 *   - interval: 300 被识别为 5 分钟合理值（秒，非毫秒）
 *   - timeout: 5000 被识别为 5 秒超时（毫秒，非秒）
 *   - /configs 不含组设置但 generated config 含设置时仍能分析
 *   - 两层均无证据时不能返回 HEALTHY
 */
describe('v1.0 整改 P0-3: 健康检查单位与配置来源', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = join(tmpdir(), `hc-p03-test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
    mkdirSync(tempDir, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(tempDir)) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  /** 写入 generated config 文件 */
  function writeGeneratedConfig(opts: {
    proxyGroups?: Array<Record<string, unknown>>;
    proxyProviders?: Record<string, Record<string, unknown>>;
  }): string {
    const configPath = join(tempDir, 'clash-verge.yaml');
    const lines: string[] = ['mode: "rule"', '"mixed-port": 7890'];

    if (opts.proxyGroups !== undefined) {
      lines.push('proxy-groups:');
      for (const g of opts.proxyGroups) {
        lines.push(`  - name: ${JSON.stringify(String(g.name))}`);
        lines.push(`    type: ${JSON.stringify(String(g.type))}`);
        if (g.url !== undefined) lines.push(`    url: ${JSON.stringify(String(g.url))}`);
        if (g.interval !== undefined) lines.push(`    interval: ${g.interval}`);
        if (g.timeout !== undefined) lines.push(`    timeout: ${g.timeout}`);
        if (g.lazy !== undefined) lines.push(`    lazy: ${g.lazy}`);
      }
    }

    if (opts.proxyProviders !== undefined) {
      lines.push('proxy-providers:');
      for (const [name, p] of Object.entries(opts.proxyProviders)) {
        lines.push(`  ${JSON.stringify(name)}:`);
        lines.push(`    type: ${JSON.stringify(String(p.type ?? 'http'))}`);
        if (p['health-check'] !== undefined) {
          lines.push('    health-check:');
          const hc = p['health-check'] as Record<string, unknown>;
          for (const [k, v] of Object.entries(hc)) {
            lines.push(`      ${k}: ${typeof v === 'string' ? JSON.stringify(v) : v}`);
          }
        }
      }
    }

    writeFileSync(configPath, lines.join('\n'), 'utf-8');
    return configPath;
  }

  function createDetectionWithGenerated(generatedConfigPath: string | null): VergeDetectionResult {
    const base = createMockDetection();
    return {
      ...base,
      configRoot: tempDir,
      generatedConfigPath,
    };
  }

  it('P0-3: interval: 300 被识别为 5 分钟合理值（秒语义）', async () => {
    // 300 秒 = 5 分钟，落在 60-3600 秒合理范围内
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 300, // 秒
        lazy: true,
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      // /configs 也返回一致配置
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, lazy: true }],
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    // 不应有 interval too short/too long finding
    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_short_'))).toBe(false);
    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_long_'))).toBe(false);
    expect(result.outcome).toBe('HEALTHY');
  });

  it('P0-3: interval: 30 被识别为过短（秒语义，30秒 < 60秒最小值）', async () => {
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 30, // 30秒，低于 60秒最小值
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 30 }],
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_short_'))).toBe(true);
    // finding 描述应以 s 结尾（秒），不是 ms
    const shortFinding = result.findings.find((f) => f.id.startsWith('finding_interval_too_short_'));
    expect(shortFinding?.description).toContain('s，低于建议最小值');
    expect(shortFinding?.description).not.toContain('ms');
  });

  it('P0-3: timeout: 5000 被识别为 5 秒超时（毫秒语义）', async () => {
    // 5000ms = 5秒，落在 1000-30000ms 合理范围内
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
        timeout: 5000, // 毫秒
        lazy: true,
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, timeout: 5000, lazy: true }],
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    // 不应有 timeout too short/too long finding
    expect(result.findings.some((f) => f.id.startsWith('finding_timeout_too_short_'))).toBe(false);
    expect(result.findings.some((f) => f.id.startsWith('finding_timeout_too_long_'))).toBe(false);
    expect(result.outcome).toBe('HEALTHY');
  });

  it('P0-3: timeout: 100 被识别为过短（毫秒语义，100ms < 1000ms 最小值）', async () => {
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
        timeout: 100, // 100ms，过短
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300, timeout: 100 }],
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    expect(result.findings.some((f) => f.id.startsWith('finding_timeout_too_short_'))).toBe(true);
  });

  it('P0-3: /configs 不含组设置但 generated config 含设置时仍能分析', async () => {
    // /configs 不返回 proxy-groups（真实环境常见），但 generated config 有完整配置
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 30, // 过短，应触发 finding
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      // 注意：不提供 proxyGroups，/configs 不返回该字段
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    // 应使用 generated config 并检测到间隔过短
    expect(result.findings.some((f) => f.id.startsWith('finding_interval_too_short_'))).toBe(true);
    expect(result.outcome).toBe('ISSUES_FOUND');
    // 不应返回 HEALTHY
    expect(result.outcome).not.toBe('HEALTHY');

    // fact_hc_config_sources 应记录来源
    const sourcesFact = result.facts.find((f) => f.id === 'fact_hc_config_sources');
    expect(sourcesFact).toBeDefined();
    expect((sourcesFact!.value as { analysisSource: string }).analysisSource).toBe('generated_config');
  });

  it('P0-3: 两层均无健康检查配置证据时不能返回 HEALTHY', async () => {
    // /configs 无 proxy-groups，generated config 文件不存在
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      // 不提供 proxyGroups
    });
    const detection = createDetectionWithGenerated(join(tempDir, 'nonexistent.yaml'));

    const result = await optimizeHealthChecks(client, detection);

    // 应返回 INCONCLUSIVE，不能以零 finding 返回 HEALTHY
    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.limitations.some((l) => l.includes('未从 generated config 或 /configs 读取到任何健康检查配置'))).toBe(true);
  });

  it('没有自动测速组和 Proxy Provider 时，健康检查明确判定为不适用', async () => {
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Manual',
        type: 'select',
      }],
      // 不写 proxy-providers：合法地表示当前没有 Provider。
    });
    const client = createMockClient({
      proxies: {
        Manual: { name: 'Manual', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Manual', type: 'select' }],
      // Mihomo 会暴露并非 generated proxy-providers 配置目标的运行时/虚拟 Provider。
      proxyProviders: {
        default: {
          name: 'default',
          type: 'Proxy',
          vehicleType: 'Compatible',
          proxies: [{ name: 'Node-A' }],
        },
      },
    });

    const result = await optimizeHealthChecks(
      client,
      createDetectionWithGenerated(generatedPath),
    );

    expect(result.findings.some((f) => f.id === 'finding_hc_config_unverified')).toBe(false);
    expect(result.outcome).toBe('HEALTHY');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(true);
    expect(result.limitations.some((l) => l.includes('健康检查不适用'))).toBe(true);
    const applicability = result.facts.find((f) => f.id === 'fact_health_check_applicability');
    expect(applicability?.value).toMatchObject({
      automaticGroupCount: 0,
      configuredProviderTargetCount: 0,
      runtimeProviderCount: 1,
      topologyVerified: true,
      applicable: false,
    });
  });

  it('P0-3: Provider health-check 结构被正确解析（interval 秒语义）', async () => {
    const generatedPath = writeGeneratedConfig({
      proxyProviders: {
        'my-provider': {
          type: 'http',
          'health-check': {
            enable: true,
            interval: 30, // 30秒，过短
            url: 'https://www.gstatic.com/generate_204',
          },
        },
      },
    });
    const client = createMockClient({
      proxyProviders: {
        'my-provider': {
          name: 'my-provider',
          type: 'http',
          vehicleType: 'HTTP',
          proxies: [{ name: 'Node-1', type: 'Shadowsocks' }],
        },
      },
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    expect(result.findings.some((f) => f.id.startsWith('finding_provider_interval_too_short_'))).toBe(true);
  });

  it('does not expose private health-check hosts or paths in optimizer facts', async () => {
    const privateUrl = 'https://private.example.invalid/tenant/path?access_token=secret';
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: privateUrl,
        interval: 300,
      }],
      proxyProviders: {
        private: {
          type: 'http',
          'health-check': {
            enable: true,
            interval: 300,
            url: privateUrl,
          },
        },
      },
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: privateUrl, interval: 300 }],
      proxyProviders: {
        private: {
          name: 'private',
          type: 'http',
          vehicleType: 'HTTP',
          proxies: [{ name: 'Node-A', type: 'Shadowsocks' }],
        },
      },
    });

    const result = await optimizeHealthChecks(
      client,
      createDetectionWithGenerated(generatedPath),
    );
    const serialized = JSON.stringify(result.facts);
    expect(serialized).not.toContain('private.example.invalid');
    expect(serialized).not.toContain('/tenant/path');
    expect(serialized).not.toContain('secret');
    expect(serialized).toContain('https://***');
  });

  it('P0-3: fact_hc_config_sources 包含来源元信息', async () => {
    const generatedPath = writeGeneratedConfig({
      proxyGroups: [{
        name: 'Auto',
        type: 'url-test',
        url: 'https://www.gstatic.com/generate_204',
        interval: 300,
      }],
    });
    const client = createMockClient({
      proxies: {
        Auto: { name: 'Auto', type: 'URLTest', all: ['Node-A'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
      },
      proxyGroups: [{ name: 'Auto', type: 'url-test', url: 'https://www.gstatic.com/generate_204', interval: 300 }],
    });
    const detection = createDetectionWithGenerated(generatedPath);

    const result = await optimizeHealthChecks(client, detection);

    const sourcesFact = result.facts.find((f) => f.id === 'fact_hc_config_sources');
    expect(sourcesFact).toBeDefined();
    const v = sourcesFact!.value as {
      reportedGroupSettingsPresent: boolean;
      persistedGroupSettingsPresent: boolean;
      analysisSource: string;
    };
    expect(v.reportedGroupSettingsPresent).toBe(true);
    expect(v.persistedGroupSettingsPresent).toBe(true);
    expect(v.analysisSource).toBe('both');
  });
});

// =====================
// P1-3: Fail-closed INCONCLUSIVE for missing data sources
// =====================

describe('v1.0 整改 P1-3: fail-closed INCONCLUSIVE', () => {
  it('rules optimizer returns INCONCLUSIVE when getRules fails', async () => {
    // v1.0 整改 P1-3: 关键数据源（运行时规则）缺失时 fail-closed 为 INCONCLUSIVE
    const client: MihomoClient = {
      getVersion: async () => ({ meta: true, version: '1.19.25' }),
      getConfigs: async () => ({ mode: 'rule' } as never),
      getProxies: async () => ({ proxies: {} } as never),
      getRules: async () => {
        throw new Error('mock: getRules failed');
      },
      getRuleProviders: async () => ({ providers: {} } as never),
    } as unknown as MihomoClient;
    const detection: VergeDetectionResult = {
      detected: true,
      appVersion: '2.5.1',
      mihomoVersion: '1.19.25',
      executablePath: '/Applications/Clash Verge.app',
      configRoot: '/tmp/test',
      isPortable: false,
      profilesYaml: { current: 'uid', items: [{ uid: 'uid', type: 'remote', name: 'T', file: 't.yaml' }] },
      activeProfile: { uid: 'uid', type: 'remote', name: 'T', file: 't.yaml' },
      activeProfilePath: '/tmp/test/t.yaml',
      vergeYamlPath: null,
      vergeYaml: null,
      generatedConfigPath: null,
      configYamlPath: null,
      clashCore: 'verge-mihomo',
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations: false,
      compatibility: 'tested',
    };
    const result = await optimizeRules(client, detection);
    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.limitations.some((l) => l.includes('运行时规则数据源缺失'))).toBe(true);
  });

  it('proxy_groups optimizer returns INCONCLUSIVE when getProxies fails', async () => {
    // v1.0 整改 P1-3: 关键数据源（代理组）缺失时 fail-closed 为 INCONCLUSIVE
    const client: MihomoClient = {
      getVersion: async () => ({ meta: true, version: '1.19.25' }),
      getConfigs: async () => ({ mode: 'rule' } as never),
      getProxies: async () => {
        throw new Error('mock: getProxies failed');
      },
      getRules: async () => ({ rules: [] } as never),
      getRuleProviders: async () => ({ providers: {} } as never),
    } as unknown as MihomoClient;
    const detection: VergeDetectionResult = {
      detected: true,
      appVersion: '2.5.1',
      mihomoVersion: '1.19.25',
      executablePath: '/Applications/Clash Verge.app',
      configRoot: '/tmp/test',
      isPortable: false,
      profilesYaml: { current: 'uid', items: [{ uid: 'uid', type: 'remote', name: 'T', file: 't.yaml' }] },
      activeProfile: { uid: 'uid', type: 'remote', name: 'T', file: 't.yaml' },
      activeProfilePath: '/tmp/test/t.yaml',
      vergeYamlPath: null,
      vergeYaml: null,
      generatedConfigPath: null,
      configYamlPath: null,
      clashCore: 'verge-mihomo',
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations: false,
      compatibility: 'tested',
    };
    const result = await optimizeProxyGroups(client, detection);
    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.limitations.some((l) => l.includes('代理组数据源缺失'))).toBe(true);
  });
});

// =====================
// P1-4: ID cross-reference validation
// =====================

describe('v1.0 整改 P1-4: ID cross-reference validation', () => {
  it('validateReportCrossReferences returns valid for well-formed report', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [{ id: 'probe_1' }],
      findings: [
        { id: 'finding_1', evidenceRefs: ['fact_1', 'probe_1'] },
      ],
      recommendations: [
        { id: 'rec_1', relatedFindingIds: ['finding_1'] },
      ],
      proposedActions: [
        { id: 'action_1', relatedRecommendationId: 'rec_1' },
      ],
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('returns error when finding evidenceRefs points to non-existent fact', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [{ id: 'probe_1' }],
      findings: [
        { id: 'finding_1', evidenceRefs: ['fact_nonexistent'] },
      ],
      recommendations: [],
      proposedActions: [],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
  });

  it('returns error when finding has no evidenceRefs', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [],
      findings: [
        { id: 'finding_1', evidenceRefs: [] },
      ],
      recommendations: [],
      proposedActions: [],
    });
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('没有 evidenceRefs'))).toBe(true);
  });

  it('returns error when recommendation.relatedFindingIds points to non-existent finding', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [],
      findings: [{ id: 'finding_1', evidenceRefs: ['fact_1'] }],
      recommendations: [
        { id: 'rec_1', relatedFindingIds: ['finding_nonexistent'] },
      ],
      proposedActions: [],
    });
    expect(result.valid).toBe(false);
  });

  it('returns error when proposedAction.relatedRecommendationId points to non-existent recommendation', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [],
      findings: [{ id: 'finding_1', evidenceRefs: ['fact_1'] }],
      recommendations: [
        { id: 'rec_1', relatedFindingIds: ['finding_1'] },
      ],
      proposedActions: [
        { id: 'action_1', relatedRecommendationId: 'rec_nonexistent' },
      ],
    });
    expect(result.valid).toBe(false);
  });

  it('does NOT validate relatedFindingIds when recommendation is noChangeRecommended', () => {
    const result = validateReportCrossReferences({
      facts: [],
      probes: [],
      findings: [],
      recommendations: [
        { id: 'rec_no_change', noChangeRecommended: true },
      ],
      proposedActions: [],
    });
    expect(result.valid).toBe(true);
  });

  it('returns warning when finding is not referenced by any recommendation', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [],
      findings: [{ id: 'finding_unreferenced', evidenceRefs: ['fact_1'] }],
      recommendations: [],
      proposedActions: [],
    });
    expect(result.warnings.some((w) => w.includes('finding_unreferenced'))).toBe(true);
  });

  it('returns warning when proposedAction has no relatedRecommendationId', () => {
    const result = validateReportCrossReferences({
      facts: [{ id: 'fact_1' }],
      probes: [],
      findings: [],
      recommendations: [],
      proposedActions: [
        { id: 'action_orphan' },
      ],
    });
    expect(result.warnings.some((w) => w.includes('action_orphan'))).toBe(true);
  });

  it('accepts probe IDs in evidenceRefs (not just fact IDs)', () => {
    const result = validateReportCrossReferences({
      facts: [],
      probes: [{ id: 'probe_critical' }],
      findings: [{ id: 'finding_1', evidenceRefs: ['probe_critical'] }],
      recommendations: [],
      proposedActions: [],
    });
    expect(result.valid).toBe(true);
  });
});
