/**
 * Tool: clash.optimize.health_checks
 *
 * v1.0-B：健康检查配置专项优化（只读）。
 *
 * 职责：
 *   - 检查测试地址类别、间隔、超时、并发和 Provider 规模
 *   - 避免过度探测
 *   - 建议必须说明资源开销和时效性权衡
 *
 * v1.0 整改 P0-3:
 *   - interval 单位为秒（Mihomo 官方语义），timeout 单位为毫秒
 *   - 代理组和 Provider 健康检查配置优先读取 generated/effective config；Mihomo API 只作为运行时状态证据
 *   - 配置缺失时返回 INCONCLUSIVE，不能以零 finding 返回 HEALTHY
 *   - Provider 与 proxy-group 两种 health-check 结构分别解析和验证
 *
 * 边界：只读。不修改健康检查配置。
 * Per v2.3.1 §6 v1.0-B：本阶段只生成报告和 proposedActions。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type {
  OptimizerReport,
  Fact,
  Finding,
  Recommendation,
  ProposedAction,
  DiagnosticOutcome,
} from './types.js';
import { OPTIMIZER_REPORT_SCHEMA_VERSION } from './types.js';
import { collectBaselineFingerprint } from './baseline.js';
import { normalizeError } from '../errors.js';
import { redactString, redactUrlForDisplay } from '../redaction.js';
import { getGeneratedConfig, getGeneratedProxyProviderHealthChecks } from '../tools/audit.js';

export interface HealthChecksOptimizerResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
}

// 合理的健康检查测试 URL 类别
const SAFE_HEALTH_CHECK_URLS = new Set([
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
  'http://www.gstatic.com/generate_204',
  'http://cp.cloudflare.com/generate_204',
  'https://www.google.com/generate_204',
  'http://www.google.com/generate_204',
]);

// v1.0 整改 P0-3: interval 单位为秒（Mihomo 官方语义）
// 参考: https://wiki.metacubex.one/en/config/proxy-groups/ 与 proxy-providers
const MIN_INTERVAL_SEC = 60; // 1 分钟
const MAX_INTERVAL_SEC = 3_600; // 1 小时
const REASONABLE_INTERVAL_SEC = 300; // 5 分钟

// v1.0 整改 P0-3: timeout 单位为毫秒
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 30_000;
const REASONABLE_TIMEOUT_MS = 5_000;

/**
 * 执行健康检查专项优化诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeHealthChecks(
  client: MihomoClient,
  detection: VergeDetectionResult,
): Promise<HealthChecksOptimizerResult> {
  const startedAt = new Date().toISOString();
  const facts: Fact[] = [];
  const findings: Finding[] = [];
  const recommendations: Recommendation[] = [];
  const proposedActions: ProposedAction[] = [];
  const limitations: string[] = [];

  // 1. 基线指纹
  const baseline = await collectBaselineFingerprint(client, detection);
  facts.push({
    id: 'fact_baseline',
    category: 'baseline',
    source: 'mihomo_api',
    collectedAt: baseline.collectedAt,
    value: baseline,
    description: '基线指纹',
  });

  // 2. Controller 连通性
  let controllerReachable = false;
  try {
    await client.getVersion({ timeoutMs: 5_000 });
    controllerReachable = true;
  } catch (err) {
    findings.push({
      id: 'finding_controller_unreachable',
      title: 'Mihomo Controller 不可达',
      severity: 'critical',
      confidence: 'high',
      evidenceRefs: ['fact_baseline'],
      applicability: 'always',
      potentialImpact: '无法读取代理组和 Provider 配置',
      description: `Controller 不可达: ${normalizeError(err)}`,
    });
  }

  // 3. v1.0 整改 P0-3: 读取健康检查配置 — 优先 generated config，/configs 作为运行时状态证据
  // 代理组健康检查结构（proxy-groups）: 组内含 url/interval/lazy/timeout
  // Provider 健康检查结构（proxy-providers）: health-check 子对象含 enable/interval/url/lazy/timeout
  const hcResolution = await resolveHealthCheckConfig(client, detection, controllerReachable);

  facts.push({
    id: 'fact_hc_config_sources',
    category: 'health_checks',
    source: 'mihomo_api',
    collectedAt: new Date().toISOString(),
    value: {
      reportedGroupSettingsPresent: hcResolution.reportedGroupSettings !== null,
      reportedProviderSettingsPresent: hcResolution.reportedProviderSettings !== null,
      persistedGroupSettingsPresent: hcResolution.persistedGroupSettings !== null,
      persistedProviderSettingsPresent: hcResolution.persistedProviderSettings !== null,
      analysisSource: hcResolution.source,
      sourceInconsistencyNotes: hcResolution.sourceInconsistencyNotes,
      sourceAvailabilityNotes: hcResolution.sourceAvailabilityNotes,
    },
    description: `健康检查配置来源：reported(/configs)=${hcResolution.reportedGroupSettings !== null || hcResolution.reportedProviderSettings !== null}, persisted(generated)=${hcResolution.persistedGroupSettings !== null || hcResolution.persistedProviderSettings !== null}, 分析使用=${hcResolution.source}`,
  });

  for (const note of hcResolution.sourceInconsistencyNotes) {
    limitations.push(note);
  }
  for (const note of hcResolution.sourceAvailabilityNotes) {
    limitations.push(note);
  }

  const groupSettings = hcResolution.groupSettings;
  const providerSettings = hcResolution.providerSettings;

  // 4. 读取运行时代理组状态（仅用于获取 candidateCount）
  let groupHealthChecks: Array<{
    groupName: string;
    type: string;
    testUrl?: string;
    intervalSec?: number; // v1.0 整改 P0-3: 秒
    timeoutMs?: number; // v1.0 整改 P0-3: 毫秒
    lazy?: boolean;
    candidateCount: number;
  }> = [];

  if (controllerReachable) {
    try {
      const proxiesResp = await client.getProxies();
      const proxies = proxiesResp.proxies;
      const groupTypes = new Set(['URLTest', 'Fallback', 'LoadBalance']);
      const groups = Object.values(proxies).filter((p) => groupTypes.has(p.type));

      for (const g of groups) {
        const settings = groupSettings?.[g.name];
        groupHealthChecks.push({
          groupName: g.name,
          type: g.type,
          testUrl: settings?.['url'] as string | undefined,
          intervalSec: settings?.['interval'] as number | undefined,
          timeoutMs: settings?.['timeout'] as number | undefined,
          lazy: settings?.['lazy'] as boolean | undefined,
          candidateCount: g.all?.length ?? 0,
        });
      }

      facts.push({
        id: 'fact_group_health_checks',
        category: 'health_checks',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: groupHealthChecks.map((g) => ({
          ...g,
          testUrl: g.testUrl
            ? SAFE_HEALTH_CHECK_URLS.has(g.testUrl)
              ? g.testUrl
              : redactUrlForDisplay(g.testUrl)
            : undefined,
        })),
        description: `${groupHealthChecks.length} 个自动选择组的健康检查配置（interval 单位: 秒, timeout 单位: 毫秒）`,
      });
    } catch (err) {
      limitations.push(`无法读取代理组运行时状态: ${normalizeError(err)}`);
    }
  }

  // 5. v1.0 整改 P0-3: 读取 Proxy Providers 运行时状态 + 配置中的 health-check 结构
  let providerCount = 0;
  let totalProviderProxies = 0;
  const providerHealthChecks: Array<{
    providerName: string;
    type: string;
    vehicleType: string;
    proxyCount: number;
    healthCheckEnable?: boolean;
    healthCheckUrl?: string;
    healthCheckIntervalSec?: number; // 秒
    healthCheckTimeoutMs?: number; // 毫秒
    healthCheckLazy?: boolean;
  }> = [];

  if (controllerReachable) {
    try {
      const providersResp = await client.getProxyProviders();
      const providers = Object.values(providersResp.providers);
      providerCount = providers.length;
      totalProviderProxies = providers.reduce((sum, p) => sum + (p.proxies?.length ?? 0), 0);

      for (const p of providers) {
        const cfgSettings = providerSettings?.[p.name];
        const hc = cfgSettings?.['health-check'] as Record<string, unknown> | undefined;
        providerHealthChecks.push({
          providerName: p.name,
          type: p.type,
          vehicleType: p.vehicleType,
          proxyCount: p.proxies?.length ?? 0,
          healthCheckEnable: hc?.['enable'] as boolean | undefined,
          healthCheckUrl: hc?.['url'] as string | undefined,
          healthCheckIntervalSec: hc?.['interval'] as number | undefined,
          healthCheckTimeoutMs: hc?.['timeout'] as number | undefined,
          healthCheckLazy: hc?.['lazy'] as boolean | undefined,
        });
      }

      if (providers.length > 0) {
        facts.push({
          id: 'fact_proxy_providers',
          category: 'proxy_providers',
          source: 'mihomo_api',
          collectedAt: new Date().toISOString(),
          value: {
            providerCount: providers.length,
            totalProxies: totalProviderProxies,
            providers: providerHealthChecks.map((p) => ({
              name: p.providerName,
              type: p.type,
              vehicleType: p.vehicleType,
              proxyCount: p.proxyCount,
              healthCheck: {
                enable: p.healthCheckEnable,
                intervalSec: p.healthCheckIntervalSec,
                timeoutMs: p.healthCheckTimeoutMs,
                lazy: p.healthCheckLazy,
                url: p.healthCheckUrl
                  ? SAFE_HEALTH_CHECK_URLS.has(p.healthCheckUrl)
                    ? p.healthCheckUrl
                    : redactUrlForDisplay(p.healthCheckUrl)
                  : undefined,
              },
            })),
          },
          description: `${providers.length} 个 Proxy Provider，共 ${totalProviderProxies} 个代理节点（health-check interval 单位: 秒, timeout 单位: 毫秒）`,
        });
      }
    } catch (err) {
      limitations.push(`无法读取 Proxy Providers 运行时状态: ${normalizeError(err)}`);
    }
  }

  // 6. 分析健康检查配置

  // 6a. 检查代理组测试 URL 类别
  for (const g of groupHealthChecks) {
    if (g.testUrl) {
      if (!SAFE_HEALTH_CHECK_URLS.has(g.testUrl)) {
        const isHttp = g.testUrl.startsWith('http://') || g.testUrl.startsWith('https://');
        if (!isHttp) {
          findings.push({
            id: `finding_invalid_test_url_${g.groupName}`,
            title: `健康检查 URL 格式异常: ${g.groupName}`,
            severity: 'medium',
            confidence: 'high',
            evidenceRefs: ['fact_group_health_checks'],
            applicability: 'conditional',
            potentialImpact: '健康检查可能无法正确执行',
            description: `代理组 ${g.groupName} 的测试 URL 不是 HTTP/HTTPS 端点。`,
          });
        }
      }
    } else if (g.type === 'URLTest' || g.type === 'Fallback') {
      limitations.push(`代理组 ${g.groupName} (${g.type}) 未在配置中显式设置测试 URL（可能使用默认值）`);
    }
  }

  // 6b. v1.0 整改 P0-3: 检查代理组间隔（单位: 秒）
  for (const g of groupHealthChecks) {
    if (g.intervalSec !== undefined) {
      if (g.intervalSec < MIN_INTERVAL_SEC) {
        findings.push({
          id: `finding_interval_too_short_${g.groupName}`,
          title: `健康检查间隔过短: ${g.groupName}`,
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_group_health_checks'],
          applicability: 'conditional',
          potentialImpact: `每 ${g.intervalSec} 秒探测一次，${g.candidateCount} 个候选节点会产生过多请求`,
          description: `代理组 ${g.groupName} 的健康检查间隔为 ${g.intervalSec}s，低于建议最小值 ${MIN_INTERVAL_SEC}s。资源开销: 每个间隔约 ${g.candidateCount} 个并发请求。`,
        });
      } else if (g.intervalSec > MAX_INTERVAL_SEC) {
        findings.push({
          id: `finding_interval_too_long_${g.groupName}`,
          title: `健康检查间隔过长: ${g.groupName}`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_group_health_checks'],
          applicability: 'conditional',
          potentialImpact: '节点状态更新不及时',
          description: `代理组 ${g.groupName} 的健康检查间隔为 ${g.intervalSec}s，高于建议最大值 ${MAX_INTERVAL_SEC}s。时效性降低。`,
        });
      }
    }
  }

  // 6c. v1.0 整改 P0-3: 检查代理组超时（单位: 毫秒）
  for (const g of groupHealthChecks) {
    if (g.timeoutMs !== undefined) {
      if (g.timeoutMs < MIN_TIMEOUT_MS) {
        findings.push({
          id: `finding_timeout_too_short_${g.groupName}`,
          title: `健康检查超时过短: ${g.groupName}`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_group_health_checks'],
          applicability: 'conditional',
          potentialImpact: '高延迟节点可能被误判为不可用',
          description: `代理组 ${g.groupName} 的健康检查超时为 ${g.timeoutMs}ms，低于建议最小值 ${MIN_TIMEOUT_MS}ms。`,
        });
      } else if (g.timeoutMs > MAX_TIMEOUT_MS) {
        findings.push({
          id: `finding_timeout_too_long_${g.groupName}`,
          title: `健康检查超时过长: ${g.groupName}`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_group_health_checks'],
          applicability: 'conditional',
          potentialImpact: '健康检查响应过慢，影响节点切换时效',
          description: `代理组 ${g.groupName} 的健康检查超时为 ${g.timeoutMs}ms，高于建议最大值 ${MAX_TIMEOUT_MS}ms。`,
        });
      }
    }
  }

  // 6d. v1.0 整改 P0-3: 检查 Provider 健康检查间隔（单位: 秒）
  for (const p of providerHealthChecks) {
    if (p.healthCheckEnable === true && p.healthCheckIntervalSec !== undefined) {
      if (p.healthCheckIntervalSec < MIN_INTERVAL_SEC) {
        findings.push({
          id: `finding_provider_interval_too_short_${p.providerName}`,
          title: `Provider 健康检查间隔过短: ${p.providerName}`,
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_proxy_providers'],
          applicability: 'conditional',
          potentialImpact: `每 ${p.healthCheckIntervalSec} 秒探测一次，${p.proxyCount} 个节点会产生过多请求`,
          description: `Provider ${p.providerName} 的健康检查间隔为 ${p.healthCheckIntervalSec}s，低于建议最小值 ${MIN_INTERVAL_SEC}s。`,
        });
      } else if (p.healthCheckIntervalSec > MAX_INTERVAL_SEC) {
        findings.push({
          id: `finding_provider_interval_too_long_${p.providerName}`,
          title: `Provider 健康检查间隔过长: ${p.providerName}`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_proxy_providers'],
          applicability: 'conditional',
          potentialImpact: '节点状态更新不及时',
          description: `Provider ${p.providerName} 的健康检查间隔为 ${p.healthCheckIntervalSec}s，高于建议最大值 ${MAX_INTERVAL_SEC}s。`,
        });
      }
    }
  }

  // 6e. 检查并发规模（总探测数）
  let totalConcurrentProbes = 0;
  for (const g of groupHealthChecks) {
    if (g.intervalSec !== undefined && g.intervalSec < REASONABLE_INTERVAL_SEC) {
      totalConcurrentProbes += g.candidateCount;
    }
  }

  if (totalConcurrentProbes > 100) {
    findings.push({
      id: 'finding_excessive_concurrent_probes',
      title: '并发健康检查请求量较大',
      severity: 'medium',
      confidence: 'high',
      evidenceRefs: ['fact_group_health_checks'],
      applicability: 'conditional',
      potentialImpact: '可能产生大量网络请求，增加带宽和目标服务器负载',
      description: `短间隔（<${REASONABLE_INTERVAL_SEC}s）组共 ${totalConcurrentProbes} 个候选节点需并发探测。建议调整间隔或减少候选。`,
    });
  }

  // 6f. 检查 Provider 规模
  if (providerCount > 0 && totalProviderProxies > 0) {
    const avgPerProvider = totalProviderProxies / providerCount;
    if (totalProviderProxies > 500) {
      findings.push({
        id: 'finding_large_provider_scale',
        title: 'Proxy Provider 节点规模较大',
        severity: 'info',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_providers'],
        applicability: 'conditional',
        potentialImpact: '大量节点会增加健康检查和内存开销',
        description: `${providerCount} 个 Provider 共 ${totalProviderProxies} 个节点（平均每个 ${Math.round(avgPerProvider)} 个）。`,
      });
    }
  }

  // 6g. 检查 lazy 配置
  for (const g of groupHealthChecks) {
    if (g.lazy === false && (g.type === 'URLTest' || g.type === 'Fallback')) {
      if (g.candidateCount > 20) {
        findings.push({
          id: `finding_lazy_disabled_${g.groupName}`,
          title: `lazy=false 且候选较多: ${g.groupName}`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_group_health_checks'],
          applicability: 'conditional',
          potentialImpact: '即使组未被使用也会持续探测所有候选',
          description: `代理组 ${g.groupName} lazy=false 且有 ${g.candidateCount} 个候选。建议启用 lazy 以减少不必要的探测。`,
        });
      }
    }
  }

  // 7. v1.0 整改 P0-3: 生成建议 — 配置源缺失或无健康检查配置时 fail-closed
  const hasAnyGroupConfig = groupHealthChecks.some((g) => g.intervalSec !== undefined || g.testUrl !== undefined);
  const hasAnyProviderConfig = providerHealthChecks.some((p) => p.healthCheckIntervalSec !== undefined);
  const hasAnyHealthCheckConfig = hasAnyGroupConfig || hasAnyProviderConfig;
  const healthCheckTopologyVerified = hcResolution.persistedGroupSettings !== null
    && hcResolution.persistedProviderSettings !== null
    && hcResolution.sourceInconsistencyNotes.length === 0;
  const configuredProviderTargetCount = Object.keys(providerSettings ?? {}).length;
  // /providers/proxies may expose runtime/virtual providers even when the
  // generated config has no configurable proxy-providers section. Once the
  // persisted topology is verified, only persisted Provider entries are
  // health-check configuration targets. Runtime inventory remains evidence,
  // but must not turn a selector-only topology into a false requirement.
  const healthCheckTargetsPresent = groupHealthChecks.length > 0
    || configuredProviderTargetCount > 0
    || (!healthCheckTopologyVerified && providerHealthChecks.length > 0);
  const healthChecksNotApplicable = !healthCheckTargetsPresent && healthCheckTopologyVerified;

  facts.push({
    id: 'fact_health_check_applicability',
    category: 'health_checks',
    source: 'verge_config',
    collectedAt: new Date().toISOString(),
    value: {
      automaticGroupCount: groupHealthChecks.length,
      configuredProviderTargetCount,
      runtimeProviderCount: providerHealthChecks.length,
      topologyVerified: healthCheckTopologyVerified,
      applicable: healthChecksNotApplicable ? false : healthCheckTargetsPresent ? true : null,
    },
    description: healthChecksNotApplicable
      ? 'generated config 已验证：当前没有自动测速组或 Proxy Provider，健康检查不适用'
      : '健康检查适用性由自动测速组、Proxy Provider 与 generated config 证据共同判断',
  });

  if (healthChecksNotApplicable) {
    limitations.push('当前无 URLTest/Fallback/LoadBalance 自动测速组或 proxy-providers，健康检查不适用');
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: '当前拓扑没有需要健康检查配置的自动测速对象',
      risk: 'none',
      applicabilityCondition: 'generated config 已确认不存在自动测速组和 Proxy Provider',
      mayInterruptConnections: false,
      howToVerify: '新增自动测速组或 Proxy Provider 后重新运行 clash.optimize.health_checks',
      noChangeRecommended: true,
    });
  } else if (!hasAnyHealthCheckConfig && controllerReachable) {
    // v1.0 整改 P0-3: 配置缺失时不能以零 finding 返回 HEALTHY
    limitations.push('未从 generated config 或 /configs 读取到任何健康检查配置（interval/url/health-check）；无法判断健康检查配置是否合理');
    findings.push({
      id: 'finding_hc_config_unverified',
      title: '健康检查配置来源未验证',
      severity: 'info',
      confidence: 'inconclusive',
      evidenceRefs: ['fact_hc_config_sources'],
      applicability: 'conditional',
      potentialImpact: '无法判断健康检查间隔、超时和探测规模是否合理',
      description: 'generated config 与 /configs 均未提供可验证的健康检查设置。',
    });
    recommendations.push({
      id: 'rec_verify_hc_config_source',
      title: '验证健康检查配置来源',
      expectedBenefit: '确定健康检查配置是否存在以及从哪里读取',
      risk: 'none',
      applicabilityCondition: '健康检查配置来源不可用时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.config.get_effective 和 clash.config.get_generated 检查 proxy-groups 和 proxy-providers 的 health-check 设置',
      relatedFindingIds: ['finding_hc_config_unverified'],
    });
  } else if (findings.length === 0) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: '健康检查配置合理',
      risk: 'none',
      applicabilityCondition: '无健康检查配置问题',
      mayInterruptConnections: false,
      howToVerify: '重新运行 clash.optimize.health_checks',
      noChangeRecommended: true,
    });
  }

  limitations.push('健康检查实际资源开销需结合真实运行时数据验证');

  // 8. v1.0 整改 P0-3: 结果分类 — 配置源缺失时不返回 HEALTHY
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (healthChecksNotApplicable) {
    outcome = 'HEALTHY';
  } else if (!hasAnyHealthCheckConfig) {
    // v1.0 整改 P0-3: 无任何健康检查配置证据时返回 INCONCLUSIVE
    outcome = 'INCONCLUSIVE';
  } else if (hcResolution.sourceInconsistencyNotes.length > 0) {
    // v1.0 整改 P0-3: 两源都有但关键字段不一致时降级 INCONCLUSIVE
    outcome = 'INCONCLUSIVE';
  } else if (findings.length === 0) {
    outcome = 'HEALTHY';
  } else if (findings.every((f) => f.confidence === 'inconclusive')) {
    outcome = 'INCONCLUSIVE';
  } else {
    outcome = 'ISSUES_FOUND';
  }

  return {
    schemaVersion: OPTIMIZER_REPORT_SCHEMA_VERSION,
    optimizer: 'health_checks',
    goal: '健康检查配置专项诊断：测试地址类别、间隔（秒）、超时（毫秒）、并发和 Provider 规模',
    scope: 'Mihomo 代理组健康检查配置（reported + generated）和 Proxy Providers health-check 结构',
    baselineFingerprint: baseline,
    facts,
    probes: [],
    findings,
    recommendations,
    proposedActions,
    limitations,
    startedAt,
    finishedAt: new Date().toISOString(),
    outcome,
  };
}

/**
 * v1.0 整改 P0-3: 同时从 /configs (reported) 和 generated config (persisted) 读取健康检查配置。
 *
 * 代理组健康检查结构：proxy-groups[].{url, interval, lazy, timeout}
 * Provider 健康检查结构：proxy-providers[].health-check.{enable, interval, url, lazy, timeout}
 *
 * 优先级：
 *   1. 两源都有 → 使用 persisted，检查关键字段一致性，不一致则降级 INCONCLUSIVE
 *   2. 只有 persisted → 使用 persisted
 *   3. 只有 reported → 使用 reported
 *   4. 都没有 → 调用方应返回 INCONCLUSIVE
 */
interface HealthCheckConfigResolution {
  /** 最终用于分析的代理组配置（按组名索引） */
  groupSettings: Record<string, Record<string, unknown>> | null;
  /** 最终用于分析的 Provider 配置（按名称索引） */
  providerSettings: Record<string, Record<string, unknown>> | null;
  reportedGroupSettings: Record<string, Record<string, unknown>> | null;
  reportedProviderSettings: Record<string, Record<string, unknown>> | null;
  persistedGroupSettings: Record<string, Record<string, unknown>> | null;
  persistedProviderSettings: Record<string, Record<string, unknown>> | null;
  source: 'mihomo_api' | 'generated_config' | 'both';
  sourceInconsistencyNotes: string[];
  sourceAvailabilityNotes: string[];
}

async function resolveHealthCheckConfig(
  client: MihomoClient,
  detection: VergeDetectionResult,
  controllerReachable: boolean,
): Promise<HealthCheckConfigResolution> {
  const sourceInconsistencyNotes: string[] = [];
  const sourceAvailabilityNotes: string[] = [];

  // 读取 /configs (reported state)
  let reportedGroupSettings: Record<string, Record<string, unknown>> | null = null;
  let reportedProviderSettings: Record<string, Record<string, unknown>> | null = null;
  if (controllerReachable) {
    try {
      const config = await client.getConfigs();
      const cfg = config as Record<string, unknown>;
      const proxyGroups = cfg['proxy-groups'] as Array<Record<string, unknown>> | undefined;
      if (proxyGroups && Array.isArray(proxyGroups)) {
        reportedGroupSettings = {};
        for (const g of proxyGroups) {
          const name = g.name as string;
          if (name) reportedGroupSettings[name] = g;
        }
      }
      const proxyProviders = cfg['proxy-providers'] as Record<string, Record<string, unknown>> | undefined;
      if (proxyProviders && typeof proxyProviders === 'object') {
        reportedProviderSettings = proxyProviders;
      }
    } catch (err) {
      sourceAvailabilityNotes.push(`无法从 /configs 读取 proxy-groups/proxy-providers: ${normalizeError(err)}`);
    }
  }

  // 读取 generated config (persisted state)
  let persistedGroupSettings: Record<string, Record<string, unknown>> | null = null;
  let persistedProviderSettings: Record<string, Record<string, unknown>> | null = null;
  try {
    // 读取 proxy-groups 段
    const groupsResult = getGeneratedConfig(detection, 'proxy-groups');
    if ('section' in groupsResult && Array.isArray(groupsResult.section)) {
      persistedGroupSettings = {};
      for (const g of groupsResult.section as Array<Record<string, unknown>>) {
        const name = g.name as string;
        if (name) persistedGroupSettings[name] = g;
      }
    } else if ('error' in groupsResult) {
      sourceAvailabilityNotes.push(`generated config 无 proxy-groups: ${groupsResult.error}`);
    } else {
      // A parsed generated config without proxy-groups validly proves that
      // there are no persisted automatic group health-check targets.
      persistedGroupSettings = {};
    }
  } catch (err) {
    sourceAvailabilityNotes.push(`读取 generated config proxy-groups 异常: ${normalizeError(err)}`);
  }
  try {
    // v1.0 整改 P0-3: 使用安全方法读取 proxy-providers 的 health-check 结构
    // proxy-providers 段被 BLOCKED_SECTIONS 阻止（可能含订阅 URL），但 health-checks 优化器
    // 需要读取 health-check 子结构。getGeneratedProxyProviderHealthChecks 只返回 health-check 字段。
    const providersResult = getGeneratedProxyProviderHealthChecks(detection);
    if ('settings' in providersResult) {
      persistedProviderSettings = providersResult.settings;
    } else if ('error' in providersResult) {
      sourceAvailabilityNotes.push(`generated config 无 proxy-providers health-check: ${providersResult.error}`);
    }
  } catch (err) {
    sourceAvailabilityNotes.push(`读取 generated config proxy-providers health-check 异常: ${normalizeError(err)}`);
  }

  // 决定分析使用的配置和来源
  const persistedAvailable = persistedGroupSettings !== null || persistedProviderSettings !== null;
  const reportedAvailable = reportedGroupSettings !== null || reportedProviderSettings !== null;
  let groupSettings: Record<string, Record<string, unknown>> | null;
  let providerSettings: Record<string, Record<string, unknown>> | null;
  let source: 'mihomo_api' | 'generated_config' | 'both';

  if (persistedAvailable && reportedAvailable) {
    source = 'both';
    groupSettings = persistedGroupSettings ?? reportedGroupSettings;
    providerSettings = persistedProviderSettings ?? reportedProviderSettings;
    // 检查一致性：组数量
    const pGroupCount = Object.keys(persistedGroupSettings ?? {}).length;
    const rGroupCount = Object.keys(reportedGroupSettings ?? {}).length;
    if (pGroupCount !== rGroupCount) {
      sourceInconsistencyNotes.push(`proxy-groups 数量不一致: persisted=${pGroupCount}, reported=${rGroupCount}`);
    }
    const pProvCount = Object.keys(persistedProviderSettings ?? {}).length;
    const rProvCount = Object.keys(reportedProviderSettings ?? {}).length;
    if (pProvCount !== rProvCount) {
      sourceInconsistencyNotes.push(`proxy-providers 数量不一致: persisted=${pProvCount}, reported=${rProvCount}`);
    }
  } else if (persistedAvailable) {
    source = 'generated_config';
    groupSettings = persistedGroupSettings;
    providerSettings = persistedProviderSettings;
    sourceAvailabilityNotes.push('/configs 未返回 proxy-groups/proxy-providers，仅从 generated config 读取');
  } else if (reportedAvailable) {
    source = 'mihomo_api';
    groupSettings = reportedGroupSettings;
    providerSettings = reportedProviderSettings;
    sourceAvailabilityNotes.push('generated config 未找到 proxy-groups/proxy-providers，仅从 /configs 读取');
  } else {
    source = 'mihomo_api'; // 占位
    groupSettings = null;
    providerSettings = null;
  }

  return {
    groupSettings,
    providerSettings,
    reportedGroupSettings,
    reportedProviderSettings,
    persistedGroupSettings,
    persistedProviderSettings,
    source,
    sourceInconsistencyNotes,
    sourceAvailabilityNotes,
  };
}
