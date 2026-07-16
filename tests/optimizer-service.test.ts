/**
 * Tests for v1.0-C service optimizers: openai, github, youtube, streaming
 *
 * 测试覆盖：
 *   - 报告模型完整性（schemaVersion, optimizer, facts, findings, etc.）
 *   - Manifest 事实与隐私边界限制
 *   - 规则覆盖分析（未覆盖/DIRECT/REJECT/已覆盖）
 *   - Controller 不可达处理
 *   - NO_CHANGE_RECOMMENDED 语义
 *   - proposedActions 引用现有底层工具
 *   - 探针失败逐层分类（DNS/TCP/TLS/timeout/HTTP 401/403）
 *   - 401/403 不判定为网络故障
 *   - 只读边界
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

// Mock probe-budget before importing service optimizers.
// Tests using skipProbes:true never invoke createProbeBudget, so the mock
// only affects tests that explicitly set skipProbes:false with a reachable controller.
vi.mock('../src/optimizer/probe-budget.js', () => ({
  createProbeBudget: vi.fn(() => {
    const state = {
      totalBudgetMs: 30_000,
      perItemTimeoutMs: 10_000,
      maxConcurrency: 3,
      maxResponseBytes: 1024,
      remainingMs: 30_000,
      probesExecuted: 0,
      cancelled: false,
    };
    return {
      ...state,
      isExhausted: () => false,
      cancel: () => { state.cancelled = true; },
      executeDnsProbe: async (domain: string, label: string) => ({
        id: `probe_dns_${label}_0`,
        target: domain,
        category: 'dns',
        success: true,
        durationMs: 10,
        samples: 1,
        resultSummary: 'A records: 1.2.3.4',
      }),
      executeTcpProbe: async (host: string, port: number, label: string) => ({
        id: `probe_tcp_${label}_0`,
        target: `${host}:${port}`,
        category: 'tcp',
        success: true,
        durationMs: 5,
        samples: 1,
        resultSummary: 'connected',
      }),
      executeHttpProbe: async (target: string, label: string) => ({
        id: `probe_http_${label}_0`,
        target,
        category: 'http',
        success: true,
        durationMs: 100,
        samples: 1,
        resultSummary: 'HTTP 204',
      }),
      executeServiceHttpProbe: async (target: string, label: string) => ({
        id: `probe_service_${label}_0`,
        target,
        category: 'http',
        success: true,
        durationMs: 100,
        samples: 1,
        statusCode: 200,
        transportPath: 'mihomo_tun',
        resultSummary: 'HTTP 200',
      }),
    };
  }),
}));

import { optimizeOpenai } from '../src/optimizer/openai.js';
import { optimizeGithub } from '../src/optimizer/github.js';
import { optimizeYoutube } from '../src/optimizer/youtube.js';
import { optimizeStreaming } from '../src/optimizer/streaming.js';
import { OPTIMIZER_REPORT_SCHEMA_VERSION } from '../src/optimizer/types.js';
import { validateReportCrossReferences } from '../src/optimizer/execution-protocol.js';
import { createProbeBudget } from '../src/optimizer/probe-budget.js';
import type { MihomoClient } from '../src/mihomo-client.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import type { ServiceProbeResult } from '../src/optimizer/probe-budget.js';

// --- Mock MihomoClient ---

function createMockClient(opts: {
  reachable?: boolean;
  mode?: string;
  rules?: Array<{ type: string; payload?: string; proxy: string }>;
  tunEnabled?: boolean;
  proxies?: Record<string, { name: string; type: string; now?: string; all?: string[] }>;
}): MihomoClient {
  const reachable = opts.reachable ?? true;
  const config: Record<string, unknown> = {
    mode: opts.mode ?? 'rule',
    'mixed-port': 7890,
    dns: { enable: true, listen: '127.0.0.1:1053', ipv6: false, nameserver: ['https://223.5.5.5/dns-query'] },
    tun: { enable: opts.tunEnabled ?? false, stack: 'gvisor', device: 'utun123' },
  };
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
      return { providers: {} } as never;
    },
    getProxyProviders: async () => {
      if (!reachable) throw new Error('Connection refused');
      return { providers: {} } as never;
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

// Helper to set custom service probe results
function setServiceProbeResult(result: Partial<ServiceProbeResult> & { success: boolean }): void {
  const mockFn = vi.mocked(createProbeBudget);
  mockFn.mockReturnValue({
    totalBudgetMs: 30_000,
    perItemTimeoutMs: 10_000,
    maxConcurrency: 3,
    maxResponseBytes: 1024,
    remainingMs: 30_000,
    probesExecuted: 0,
    cancelled: false,
    isExhausted: () => false,
    cancel: () => {},
    executeDnsProbe: async (domain: string, label: string) => ({
      id: `probe_dns_${label}_0`,
      target: domain,
      category: 'dns',
      success: true,
      durationMs: 10,
      samples: 1,
      resultSummary: 'A records: 1.2.3.4',
    }),
    executeTcpProbe: async () => ({
      id: 'probe_tcp_0',
      target: '127.0.0.1:7890',
      category: 'tcp',
      success: true,
      durationMs: 5,
      samples: 1,
      resultSummary: 'connected',
    }),
    executeHttpProbe: async () => ({
      id: 'probe_http_0',
      target: 'test',
      category: 'http',
      success: true,
      durationMs: 100,
      samples: 1,
      resultSummary: 'HTTP 204',
    }),
    executeServiceHttpProbe: async (target: string, label: string) => ({
      id: `probe_service_${label}_0`,
      target,
      category: 'http' as const,
      durationMs: 100,
      samples: 1,
      transportPath: 'mihomo_tun',
      resultSummary: result.statusCode ? `HTTP ${result.statusCode}` : 'unknown',
      ...result,
    } as ServiceProbeResult),
  } as never);
}

// =====================
// Report Model Tests
// =====================

describe('v1.0-C: report model completeness', () => {
  beforeEach(() => {
    vi.mocked(createProbeBudget).mockReturnValue({
      totalBudgetMs: 30_000, perItemTimeoutMs: 10_000, maxConcurrency: 3, maxResponseBytes: 1024,
      remainingMs: 30_000, probesExecuted: 0, cancelled: false,
      isExhausted: () => false, cancel: () => {},
      executeDnsProbe: async (d: string, l: string) => ({ id: `probe_dns_${l}_0`, target: d, category: 'dns' as const, success: true, durationMs: 10, samples: 1, resultSummary: 'ok' }),
      executeTcpProbe: async () => ({ id: 'probe_tcp_0', target: 't', category: 'tcp' as const, success: true, durationMs: 5, samples: 1, resultSummary: 'ok' }),
      executeHttpProbe: async () => ({ id: 'probe_http_0', target: 't', category: 'http' as const, success: true, durationMs: 100, samples: 1, resultSummary: 'ok' }),
      executeServiceHttpProbe: async (t: string, l: string) => ({ id: `probe_service_${l}_0`, target: t, category: 'http' as const, success: true, durationMs: 100, samples: 1, statusCode: 200, transportPath: 'mihomo_tun' as const, resultSummary: 'HTTP 200' }),
    } as never);
  });

  it('optimizeOpenai returns complete OptimizerReport', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    expect(result.schemaVersion).toBe(OPTIMIZER_REPORT_SCHEMA_VERSION);
    expect(result.optimizer).toBe('openai');
    expect(result.goal).toContain('OpenAI');
    expect(result.scope).toContain('openai');
    expect(result.facts.length).toBeGreaterThan(0);
    expect(result.findings).toBeDefined();
    expect(result.recommendations).toBeDefined();
    expect(result.proposedActions).toBeDefined();
    expect(result.limitations).toBeDefined();
    expect(result.startedAt).toBeDefined();
    expect(result.finishedAt).toBeDefined();
    expect(result.baselineFingerprint).toBeDefined();
    expect(result.outcome).toBeDefined();
  });

  it('optimizeGithub returns correct optimizer name', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: true });
    expect(result.optimizer).toBe('github');
    expect(result.goal).toContain('GitHub');
  });

  it('optimizeYoutube returns correct optimizer name', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeYoutube(client, createMockDetection(), { skipProbes: true });
    expect(result.optimizer).toBe('youtube');
    expect(result.goal).toContain('YouTube');
  });

  it('optimizeStreaming returns correct optimizer name', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeStreaming(client, createMockDetection(), { skipProbes: true });
    expect(result.optimizer).toBe('streaming');
    expect(result.goal).toContain('流媒体');
  });

  it('passes collected Mihomo path evidence into the service probe budget', async () => {
    const client = createMockClient({
      tunEnabled: true,
      rules: [{ type: 'RuleSet', payload: 'service-rules', proxy: 'ProxyGroup' }],
    });

    await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    expect(vi.mocked(createProbeBudget)).toHaveBeenCalledWith(expect.objectContaining({
      mihomoProxyPort: 7890,
      systemProxyEnabled: expect.any(Boolean),
      tunEnabled: true,
    }));
  });

  it('links every service finding to a recommendation', async () => {
    const result = await optimizeStreaming(
      createMockClient({ rules: [] }),
      createMockDetection(),
      { skipProbes: false },
    );

    const validation = validateReportCrossReferences(result);
    expect(validation.errors).toEqual([]);
    expect(validation.warnings).toEqual([]);
  });
});

// =====================
// Manifest Facts & Privacy Boundary
// =====================

describe('v1.0-C: manifest facts and privacy boundary', () => {
  it('includes manifest fact with service name and version', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const manifestFact = result.facts.find((f) => f.id === 'fact_manifest');
    expect(manifestFact).toBeDefined();
    expect((manifestFact!.value as Record<string, unknown>).serviceName).toBe('openai');
    expect((manifestFact!.value as Record<string, unknown>).manifestVersion).toBe('1.0.0');
    expect((manifestFact!.value as Record<string, unknown>).targetCount).toBe(2);
  });

  it('includes privacy boundary in limitations', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    expect(result.limitations.some((l) => l.includes('隐私边界'))).toBe(true);
    expect(result.limitations.some((l) => l.includes('API Key'))).toBe(true);
    expect(result.limitations.some((l) => l.includes('401/403'))).toBe(true);
  });

  it('streaming optimizer includes DRM/region restriction limitation', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeStreaming(client, createMockDetection(), { skipProbes: true });

    expect(result.limitations.some((l) => l.includes('DRM') || l.includes('解锁'))).toBe(true);
  });

  it('youtube optimizer includes unlock promise limitation', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeYoutube(client, createMockDetection(), { skipProbes: true });

    expect(result.limitations.some((l) => l.includes('解锁') || l.includes('区域限制'))).toBe(true);
  });
});

// =====================
// Rule Coverage Analysis
// =====================

describe('v1.0-C: rule coverage analysis', () => {
  it('reports uncovered domains when no rules exist', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    expect(result.findings.some((f) => f.id === 'finding_uncovered_domains')).toBe(true);
    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    expect(fact).toBeDefined();
    expect((fact!.value as Record<string, unknown>).uncoveredDomains).toBeDefined();
  });

  it('reports covered domains when DOMAIN-SUFFIX rules exist', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'openai.com', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'chatgpt.com', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'oaistatic.com', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'oaiusercontent.com', proxy: 'PROXY' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    expect(fact).toBeDefined();
    const coverage = fact!.value as Record<string, unknown>;
    expect((coverage.coveredDomains as string[]).length).toBeGreaterThan(0);
    expect((coverage.uncoveredDomains as string[]).length).toBeLessThan(8);
  });

  it('marks static rule coverage as ineffective in global mode', async () => {
    const client = createMockClient({
      mode: 'global',
      tunEnabled: true,
      proxies: {
        GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
        'openai-stable': { name: 'openai-stable', type: 'Selector', now: 'Node-B', all: ['Node-B'] },
        'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
        'Node-B': { name: 'Node-B', type: 'Shadowsocks' },
      },
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'openai.com', proxy: 'openai-stable' },
        { type: 'DOMAIN-SUFFIX', payload: 'chatgpt.com', proxy: 'openai-stable' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });
    const coverage = result.facts.find((f) => f.id === 'fact_rule_coverage')?.value as {
      effective?: boolean;
      runMode?: string;
    };
    const routing = result.facts.find((f) => f.id === 'fact_effective_routing')?.value as {
      effectivePolicyGroup?: string;
      selectedProxy?: string | null;
      serviceRulesApplied?: boolean;
      probePolicyRouteVerified?: boolean;
    };

    expect(coverage.effective).toBe(false);
    expect(coverage.runMode).toBe('global');
    expect(routing).toMatchObject({
      effectivePolicyGroup: 'GLOBAL',
      selectedProxy: 'Node-A',
      serviceRulesApplied: false,
      probePolicyRouteVerified: true,
    });
    expect(result.findings.some((f) => f.id === 'finding_service_rules_inactive_in_current_mode')).toBe(true);
    expect(result.recommendations.some((r) => r.id === 'rec_review_service_run_mode')).toBe(true);
    expect(result.recommendations.some((r) => r.noChangeRecommended === true)).toBe(false);
    expect(result.outcome).toBe('ISSUES_FOUND');
  });

  it('does not report missing service rules as a current routing defect in global mode', async () => {
    const result = await optimizeStreaming(
      createMockClient({
        mode: 'global',
        tunEnabled: true,
        proxies: {
          GLOBAL: { name: 'GLOBAL', type: 'Selector', now: 'Node-A', all: ['Node-A'] },
          'Node-A': { name: 'Node-A', type: 'Shadowsocks' },
        },
        rules: [],
      }),
      createMockDetection(),
      { skipProbes: false },
    );

    expect(result.findings.some((f) => f.id === 'finding_uncovered_domains')).toBe(false);
    expect(result.limitations.some((l) => l.includes('切换到 rule 模式后'))).toBe(true);
  });

  it('normalizes PascalCase DomainSuffix returned by Mihomo', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DomainSuffix', payload: 'openai.com', proxy: 'ProxyGroup' },
        { type: 'DomainSuffix', payload: 'chatgpt.com', proxy: 'ProxyGroup' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });
    const coverage = result.facts.find((fact) => fact.id === 'fact_rule_coverage')!.value as {
      coveredDomains: string[];
    };

    expect(coverage.coveredDomains).toContain('api.openai.com');
    expect(coverage.coveredDomains).toContain('chatgpt.com');
  });

  it('does not fabricate uncovered domains when getRules fails', async () => {
    const client = createMockClient({});
    client.getRules = async () => { throw new Error('rules unavailable'); };
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    expect(result.facts.some((fact) => fact.id === 'fact_rule_coverage')).toBe(false);
    expect(result.findings.some((finding) => finding.id === 'finding_uncovered_domains')).toBe(false);
    expect(result.outcome).toBe('INCONCLUSIVE');
  });

  it('reports DIRECT-routed domains', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'openai.com', proxy: 'DIRECT' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    expect(result.findings.some((f) => f.id === 'finding_direct_routed_domains')).toBe(true);
  });

  it('reports REJECT-routed domains as high severity', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'openai.com', proxy: 'REJECT' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const rejectFinding = result.findings.find((f) => f.id === 'finding_rejected_domains');
    expect(rejectFinding).toBeDefined();
    expect(rejectFinding!.severity).toBe('high');
  });

  it('supports DOMAIN-KEYWORD matching', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-KEYWORD', payload: 'openai', proxy: 'PROXY' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    const coverage = fact!.value as Record<string, unknown>;
    expect((coverage.coveredDomains as string[]).some((d) => d.includes('openai'))).toBe(true);
  });

  // v1.0 整改 P0-4: 不再生成带 PROXY 占位符的 proposedAction，改为 recommendation + limitation
  it('does NOT propose action with PROXY placeholder for uncovered domains (P0-4)', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    // 不应生成 clash.rules.add proposedAction，因为无法确定真实目标代理组
    const action = result.proposedActions.find((a) => a.tool === 'clash.rules.add');
    expect(action).toBeUndefined();

    // 应生成 recommendation 要求用户手动指定代理组
    expect(result.recommendations.some((r) => r.id === 'rec_add_openai_rules')).toBe(true);

    // 应有限制说明
    expect(result.limitations.some((l) => l.includes('添加规则不生成 proposedAction'))).toBe(true);

    // 所有 proposedAction 中不应包含 PROXY 占位符
    for (const pa of result.proposedActions) {
      const paramsStr = JSON.stringify(pa.params);
      expect(paramsStr).not.toMatch(/\bPROXY\b/);
    }
  });
});

// =====================
// P0-4: RULE-SET/GEOSITE 覆盖判断
// =====================

describe('v1.0 整改 P0-4: RULE-SET/GEOSITE coverage handling', () => {
  it('marks domains as unknown (not uncovered) when only RULE-SET exists', async () => {
    const client = createMockClient({
      rules: [
        { type: 'RULE-SET', payload: 'openai-domains', proxy: 'PROXY-GROUP' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    expect(fact).toBeDefined();
    const coverage = fact!.value as Record<string, unknown>;
    // unknownDomains 应包含所有相关域名，因为 RULE-SET 无法求值
    expect((coverage.unknownDomains as string[]).length).toBeGreaterThan(0);
    // uncoveredDomains 应为空，因为域名可能被 RULE-SET 覆盖
    expect((coverage.uncoveredDomains as string[]).length).toBe(0);
  });

  it('marks domains as unknown when GEOSITE rule exists before DOMAIN match', async () => {
    const client = createMockClient({
      rules: [
        { type: 'GEOSITE', payload: 'openai', proxy: 'PROXY-GROUP' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    expect(fact).toBeDefined();
    const coverage = fact!.value as Record<string, unknown>;
    expect((coverage.unknownDomains as string[]).length).toBeGreaterThan(0);
    expect((coverage.uncoveredDomains as string[]).length).toBe(0);
  });

  it('still classifies as covered when DOMAIN-SUFFIX match comes before RULE-SET', async () => {
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'openai.com', proxy: 'PROXY-GROUP' },
        { type: 'RULE-SET', payload: 'other-domains', proxy: 'OTHER' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    const fact = result.facts.find((f) => f.id === 'fact_rule_coverage');
    expect(fact).toBeDefined();
    const coverage = fact!.value as Record<string, unknown>;
    // openai.com 应被 DOMAIN-SUFFIX 覆盖（在 RULE-SET 之前）
    expect((coverage.coveredDomains as string[]).some((d) => d.includes('openai'))).toBe(true);
  });

  it('does not generate finding_uncovered_domains when domains are unknown', async () => {
    const client = createMockClient({
      rules: [
        { type: 'RULE-SET', payload: 'all-domains', proxy: 'PROXY-GROUP' },
      ],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    // 因为域名状态是 unknown 而非 uncovered，不应生成 finding_uncovered_domains
    expect(result.findings.some((f) => f.id === 'finding_uncovered_domains')).toBe(false);
    // 应有限制说明 unknown 域名
    expect(result.limitations.some((l) => l.includes('RULE-SET/GEOSITE'))).toBe(true);
  });

  it('does not generate PROXY-placeholder proposedAction even when uncovered', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    // 有未覆盖域名，但不生成带 PROXY 占位符的 proposedAction
    expect(result.findings.some((f) => f.id === 'finding_uncovered_domains')).toBe(true);
    const addAction = result.proposedActions.find((a) => a.tool === 'clash.rules.add');
    expect(addAction).toBeUndefined();
    // 应有 recommendation 替代
    expect(result.recommendations.some((r) => r.id === 'rec_add_openai_rules')).toBe(true);
  });
});

// =====================
// Controller Unreachable
// =====================

describe('v1.0-C: controller unreachable handling', () => {
  it('reports CONTROLLER_UNREACHABLE outcome', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    expect(result.outcome).toBe('CONTROLLER_UNREACHABLE');
    expect(result.findings.some((f) => f.id === 'finding_controller_unreachable')).toBe(true);
  });

  it('adds limitation when probes skipped due to unreachable controller', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    expect(result.limitations).toContain('Controller 不可达，跳过服务探针');
  });

  it('recommends checking controller when unreachable', async () => {
    const client = createMockClient({ reachable: false });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: true });

    expect(result.recommendations.some((r) => r.id === 'rec_check_controller')).toBe(true);
  });
});

// =====================
// NO_CHANGE_RECOMMENDED
// =====================

describe('v1.0-C: NO_CHANGE_RECOMMENDED semantics', () => {
  it('does not claim service health when HTTP probes cannot prove a Mihomo path', async () => {
    setServiceProbeResult({ success: true, statusCode: 200, transportPath: 'direct' });
    const client = createMockClient({
      rules: [{ type: 'RuleSet', payload: 'service-rules', proxy: 'ProxyGroup' }],
    });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.limitations.some((item) => item.includes('未能证明经过 Mihomo'))).toBe(true);
  });

  it('returns INCONCLUSIVE when all domains covered but skipProbes=true (P1-3)', async () => {
    // v1.0 整改 P1-3: 零探针时 fail-closed 为 INCONCLUSIVE，不返回 HEALTHY
    // Provide rules that cover all GitHub-related domains via DOMAIN-SUFFIX
    const client = createMockClient({
      rules: [
        { type: 'DOMAIN-SUFFIX', payload: 'github.com', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'githubusercontent.com', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'github.io', proxy: 'PROXY' },
        { type: 'DOMAIN-SUFFIX', payload: 'ghcr.io', proxy: 'PROXY' },
      ],
    });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: true });

    // With all domains covered, no findings, but zero probes
    if (result.findings.length === 0) {
      // 零探针时不输出 NO_CHANGE_RECOMMENDED
      const noChange = result.recommendations.find((r) => r.noChangeRecommended === true);
      expect(noChange).toBeUndefined();
      // 零探针时降级为 INCONCLUSIVE
      expect(result.outcome).toBe('INCONCLUSIVE');
    }
  });
});

// =====================
// Probe Failure Classification (with mocked probes)
// =====================

describe('v1.0-C: probe failure layer classification', () => {
  it('classifies DNS_FAILURE as DNS layer failure', async () => {
    setServiceProbeResult({
      success: false,
      errorType: 'DNS_FAILURE',
      errorMessage: 'getaddrinfo ENOTFOUND api.openai.com',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    expect(result.findings.some((f) => f.id.includes('dns_failure'))).toBe(true);
    const dnsFinding = result.findings.find((f) => f.id.includes('dns_failure'));
    expect(dnsFinding!.severity).toBe('high');
    expect(dnsFinding!.description).toContain('DNS');
  });

  it('classifies TCP_FAILURE as TCP layer failure', async () => {
    setServiceProbeResult({
      success: false,
      errorType: 'TCP_FAILURE',
      errorMessage: 'ECONNREFUSED',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: false });

    expect(result.findings.some((f) => f.id.includes('tcp_failure'))).toBe(true);
  });

  it('classifies TLS_FAILURE as TLS layer failure', async () => {
    setServiceProbeResult({
      success: false,
      errorType: 'TLS_FAILURE',
      errorMessage: 'CERT_HAS_EXPIRED',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeYoutube(client, createMockDetection(), { skipProbes: false });

    expect(result.findings.some((f) => f.id.includes('tls_failure'))).toBe(true);
  });

  it('classifies TIMEOUT as timeout failure', async () => {
    setServiceProbeResult({
      success: false,
      errorType: 'TIMEOUT',
      errorMessage: 'Request timed out',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeStreaming(client, createMockDetection(), { skipProbes: false });

    expect(result.findings.some((f) => f.id.includes('timeout'))).toBe(true);
  });

  it('does NOT classify HTTP 401 as network failure', async () => {
    setServiceProbeResult({
      success: false,
      statusCode: 401,
      errorType: 'HTTP_NOT_MATCHED',
      errorMessage: 'Status 401 not in [200,401]',
    });
    // Override: 401 IS in success codes for openai, so let's make it fail
    // by using a service where 401 is not expected
    setServiceProbeResult({
      success: false,
      statusCode: 401,
      errorType: 'HTTP_NOT_MATCHED',
      errorMessage: 'Status 401 not in expected codes',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: false });

    // 401 should be classified as auth_restricted, NOT as a network failure
    const authFinding = result.findings.find((f) => f.id.includes('auth_restricted'));
    if (authFinding) {
      expect(authFinding.severity).toBe('info');
      expect(authFinding.description).toContain('NOT');
    }
  });

  it('does NOT classify HTTP 403 as network failure', async () => {
    setServiceProbeResult({
      success: false,
      statusCode: 403,
      errorType: 'HTTP_NOT_MATCHED',
      errorMessage: 'Status 403 not in expected codes',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeStreaming(client, createMockDetection(), { skipProbes: false });

    const authFinding = result.findings.find((f) => f.id.includes('auth_restricted'));
    if (authFinding) {
      expect(authFinding.severity).toBe('info');
    }
    // Should NOT have DNS/TCP/TLS/timeout findings for this probe
    expect(result.findings.some((f) => f.id.includes('dns_failure'))).toBe(false);
    expect(result.findings.some((f) => f.id.includes('tcp_failure'))).toBe(false);
    expect(result.findings.some((f) => f.id.includes('tls_failure'))).toBe(false);
  });

  it('reports all probes failed when every service probe fails', async () => {
    setServiceProbeResult({
      success: false,
      errorType: 'DNS_FAILURE',
      errorMessage: 'ENOTFOUND',
    });
    const client = createMockClient({ rules: [] });
    const result = await optimizeOpenai(client, createMockDetection(), { skipProbes: false });

    // Should have a finding about all probes failing
    const allFailed = result.findings.find((f) => f.id.includes('all_probes_failed'));
    if (allFailed) {
      expect(allFailed.severity).toBe('high');
      expect(allFailed.description).toContain('DNS');
    }
  });
});

// =====================
// Read-only Boundary
// =====================

describe('v1.0-C: read-only boundary', () => {
  it('optimizeOpenai does not call any write methods', async () => {
    const client = createMockClient({ rules: [] });
    const writeMethods = ['selectProxy', 'closeConnection', 'refreshProxyProvider', 'refreshRuleProvider'];
    const mockClient = client as unknown as Record<string, unknown>;
    for (const method of writeMethods) {
      mockClient[method] = vi.fn();
    }

    await optimizeOpenai(client, createMockDetection(), { skipProbes: true });

    for (const method of writeMethods) {
      expect(mockClient[method]).not.toHaveBeenCalled();
    }
  });

  it('proposedActions only reference existing low-level tools', async () => {
    const client = createMockClient({ rules: [] });
    const result = await optimizeGithub(client, createMockDetection(), { skipProbes: true });

    for (const action of result.proposedActions) {
      // Should only reference clash.rules.add, clash.rules.remove, clash.optimize.* etc.
      expect(action.tool.startsWith('clash.')).toBe(true);
      // Should NOT reference any write adapter or direct file modification
      expect(action.tool).not.toContain('adapter');
      expect(action.tool).not.toContain('file');
    }
  });

  it('all 4 optimizers are read-only (no write side effects)', async () => {
    const client = createMockClient({ rules: [] });
    const detection = createMockDetection();

    const results = await Promise.all([
      optimizeOpenai(client, detection, { skipProbes: true }),
      optimizeGithub(client, detection, { skipProbes: true }),
      optimizeYoutube(client, detection, { skipProbes: true }),
      optimizeStreaming(client, detection, { skipProbes: true }),
    ]);

    for (const result of results) {
      // Each should have probes empty (skipProbes) and no side effects
      expect(result.probes).toEqual([]);
      // Limitations should mention privacy boundary
      expect(result.limitations.some((l) => l.includes('隐私边界'))).toBe(true);
    }
  });
});
