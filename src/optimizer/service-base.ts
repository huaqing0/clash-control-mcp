/**
 * v1.0-C 服务专项优化共享逻辑 — 所有 clash.optimize.{openai,github,youtube,streaming} 复用。
 *
 * Per v2.3.1 §6 v1.0-C：
 *   - 每个服务使用版本化的 Service Probe Manifest
 *   - 区分 DNS、TCP、TLS、HTTP、规则匹配、代理组选择和节点质量，逐层报告失败位置
 *   - 不读取账号 Cookie、Token、浏览记录或私人内容
 *   - 登录失败、区域限制、HTTP 401/403、DRM 状态不判定为 Clash 网络故障
 *
 * 边界：只读。不修改 Profile、节点、规则、DNS、端口、TUN、系统代理或连接。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type {
  OptimizerReport,
  OptimizerName,
  Fact,
  ProbeResult,
  Finding,
  Recommendation,
  ProposedAction,
  DiagnosticOutcome,
} from './types.js';
import { OPTIMIZER_REPORT_SCHEMA_VERSION } from './types.js';
import { collectBaselineFingerprint } from './baseline.js';
import { createProbeBudget, type ServiceProbeResult } from './probe-budget.js';
import type { ServiceManifest } from './service-manifests.js';
import { normalizeError } from '../errors.js';
import type { MihomoRule } from '../mihomo/types.js';
import { normalizeRuleType } from './rule-types.js';

export interface ServiceOptimizerResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
}

export interface ServiceOptimizerParams {
  /** 是否跳过网络探针（仅收集本地事实与规则覆盖检查） */
  skipProbes?: boolean;
  /** 探针总预算（ms），默认 30000 */
  probeBudgetMs?: number;
}

/**
 * 执行服务专项诊断的共享逻辑。
 * 全程只读，不修改任何配置。
 */
export async function runServiceOptimizer(
  client: MihomoClient,
  detection: VergeDetectionResult,
  manifest: ServiceManifest,
  optimizerName: OptimizerName,
  goal: string,
  params: ServiceOptimizerParams = {},
): Promise<ServiceOptimizerResult> {
  const startedAt = new Date().toISOString();
  const facts: Fact[] = [];
  const probes: ProbeResult[] = [];
  const findings: Finding[] = [];
  const recommendations: Recommendation[] = [];
  const proposedActions: ProposedAction[] = [];
  const limitations: string[] = [];

  // ========================================
  // 1. 基线指纹
  // ========================================
  const baseline = await collectBaselineFingerprint(client, detection);
  const normalizedRunMode = baseline.runMode?.toLowerCase() ?? null;
  const ruleRoutingActive = normalizedRunMode === 'rule';
  const globalSelection = baseline.proxyGroupSelections.find((selection) => selection.group === 'GLOBAL')?.selected ?? null;
  facts.push({
    id: 'fact_baseline',
    category: 'baseline',
    source: 'mihomo_api',
    collectedAt: baseline.collectedAt,
    value: baseline,
    description: '基线指纹',
  });

  // ========================================
  // 2. Controller 连通性
  // ========================================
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
      potentialImpact: '无法读取运行时规则和代理组状态，无法执行服务探针',
      description: `Controller 不可达: ${normalizeError(err)}`,
    });
  }

  // ========================================
  // 3. Manifest 事实
  // ========================================
  facts.push({
    id: 'fact_manifest',
    category: 'service_manifest',
    source: 'capabilities',
    collectedAt: new Date().toISOString(),
    value: {
      serviceName: manifest.serviceName,
      manifestVersion: manifest.manifestVersion,
      description: manifest.description,
      targetCount: manifest.targets.length,
      relatedDomainCount: manifest.relatedDomains.length,
      privacyBoundary: manifest.privacyBoundary,
      prohibitedActions: manifest.prohibitedActions,
    },
    description: `${manifest.serviceName} 服务探针清单 v${manifest.manifestVersion}`,
  });

  // ========================================
  // 4. 规则覆盖检查（读取运行时规则）
  // ========================================
  let runtimeRules: MihomoRule[] = [];
  let runtimeRulesLoaded = false;
  if (controllerReachable) {
    try {
      const rulesResp = await client.getRules();
      runtimeRules = rulesResp.rules ?? [];
      runtimeRulesLoaded = true;
      facts.push({
        id: 'fact_runtime_rules',
        category: 'rules',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: { totalRules: runtimeRules.length },
        description: `运行时规则总数: ${runtimeRules.length}`,
      });
    } catch (err) {
      limitations.push(`无法读取运行时规则: ${normalizeError(err)}`);
    }
  }

  // 检查 manifest.relatedDomains 的规则覆盖
  const ruleCoverage = runtimeRulesLoaded
    ? analyzeRuleCoverage(runtimeRules, manifest.relatedDomains)
    : null;
  if (controllerReachable && !runtimeRulesLoaded) {
    limitations.push('运行时规则来源不可用；规则覆盖状态为未验证，禁止把相关域名判定为 uncovered');
  }
  if (ruleCoverage) {
    facts.push({
      id: 'fact_rule_coverage',
      category: 'rule_coverage',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: {
        ...ruleCoverage,
        runMode: baseline.runMode,
        effective: ruleRoutingActive,
      },
      description: `${manifest.serviceName} 相关域名的规则覆盖分析${ruleRoutingActive ? '' : '（静态预览，当前模式不执行规则分流）'}`,
    });

    // 只有 rule 模式下，静态规则覆盖才可能描述当前策略路由。
    // global/direct 模式仍保留静态预览，但不得据此声称服务规则已生效。
    if (ruleRoutingActive && ruleCoverage.uncoveredDomains.length > 0) {
      findings.push({
        id: 'finding_uncovered_domains',
        title: `${manifest.serviceName} 相关域名缺少专用规则`,
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_rule_coverage'],
        applicability: 'conditional',
        potentialImpact: '这些域名可能命中 MATCH 兜底规则，流量走向取决于 MATCH 指向的代理组',
        description: `以下域名在运行时规则中无 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD 专用匹配: ${ruleCoverage.uncoveredDomains.join(', ')}。它们将命中 MATCH 规则或后续规则。`,
      });
    }

    // 发现：命中 DIRECT 的域名
    if (ruleRoutingActive && ruleCoverage.directDomains.length > 0) {
      findings.push({
        id: 'finding_direct_routed_domains',
        title: `${manifest.serviceName} 相关域名被 DIRECT 规则命中`,
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_rule_coverage'],
        applicability: 'conditional',
        potentialImpact: '这些域名将直连而非通过代理，在需要代理访问的服务中可能不可达',
        description: `以下域名被 DIRECT 规则命中: ${ruleCoverage.directDomains.join(', ')}。如果该服务需要代理访问，这可能导致连接失败。`,
      });
    }

    // 发现：命中 REJECT 的域名
    if (ruleRoutingActive && ruleCoverage.rejectedDomains.length > 0) {
      findings.push({
        id: 'finding_rejected_domains',
        title: `${manifest.serviceName} 相关域名被 REJECT 规则命中`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_rule_coverage'],
        applicability: 'always',
        potentialImpact: '这些域名的连接将被拒绝，服务完全不可达',
        description: `以下域名被 REJECT 规则命中: ${ruleCoverage.rejectedDomains.join(', ')}。`,
      });
    }

    if (!ruleRoutingActive && normalizedRunMode !== null) {
      const staticallyTargetedGroups = Array.from(new Set(
        ruleCoverage.details
          .map((detail) => detail.proxy)
          .filter((proxy): proxy is string => !!proxy && !['DIRECT', 'REJECT', 'REJECT-DROP'].includes(proxy.toUpperCase())),
      )).sort();
      findings.push({
        id: 'finding_service_rules_inactive_in_current_mode',
        title: `${manifest.serviceName} 专用规则当前未参与路由`,
        severity: staticallyTargetedGroups.length > 0 ? 'medium' : 'info',
        confidence: 'high',
        evidenceRefs: ['fact_baseline', 'fact_rule_coverage'],
        applicability: 'conditional',
        potentialImpact: staticallyTargetedGroups.length > 0
          ? `预期的专用策略组 ${staticallyTargetedGroups.join(', ')} 不会承载当前服务流量`
          : '新增或调整服务规则不会改变当前流量路径',
        description: `当前 mode=${baseline.runMode}，${manifest.serviceName} 的规则覆盖仅是静态预览；真实流量${normalizedRunMode === 'global' ? `由 GLOBAL${globalSelection ? ` -> ${globalSelection}` : ''} 决定` : '为 DIRECT'}。`,
      });
      limitations.push(`当前 mode=${baseline.runMode}，未覆盖/DIRECT/REJECT 规则结论只在切换到 rule 模式后适用，本轮不把它们当作当前路由缺陷。`);
    }
  }

  const staticallyTargetedGroups = ruleCoverage
    ? Array.from(new Set(
        ruleCoverage.details
          .map((detail) => detail.proxy)
          .filter((proxy): proxy is string => !!proxy && !['DIRECT', 'REJECT', 'REJECT-DROP'].includes(proxy.toUpperCase())),
      )).sort()
    : [];
  const effectivePolicyGroup = normalizedRunMode === 'global'
    ? 'GLOBAL'
    : normalizedRunMode === 'direct'
      ? 'DIRECT'
      : null;
  const selectedProxy = normalizedRunMode === 'global'
    ? globalSelection
    : normalizedRunMode === 'direct'
      ? 'DIRECT'
      : null;
  facts.push({
    id: 'fact_effective_routing',
    category: 'routing',
    source: 'mihomo_api',
    collectedAt: new Date().toISOString(),
    value: {
      runMode: baseline.runMode,
      serviceRulesApplied: ruleRoutingActive,
      staticTargetGroups: staticallyTargetedGroups,
      effectivePolicyGroup,
      selectedProxy,
      // global/direct 的路由语义可由 mode 确定；rule 模式仍需连接 chain/log
      // 才能把一次 HTTP 探针归因到具体策略组。
      probePolicyRouteVerified: normalizedRunMode === 'global'
        ? globalSelection !== null
        : normalizedRunMode === 'direct',
    },
    description: normalizedRunMode === 'global'
      ? `服务探针的有效策略由 GLOBAL${globalSelection ? ` -> ${globalSelection}` : ''} 决定`
      : normalizedRunMode === 'direct'
        ? '服务探针按 DIRECT 模式路由'
        : '服务探针可证明经过 Mihomo，但具体规则/策略组仍需连接链或日志归因',
  });

  // ========================================
  // 5. 网络探针（如果未跳过且 Controller 可达）
  // ========================================
  if (!params.skipProbes && controllerReachable) {
    const budget = createProbeBudget({
      totalBudgetMs: params.probeBudgetMs ?? 30_000,
      perItemTimeoutMs: 10_000,
      maxConcurrency: 3,
      maxResponseBytes: 1024,
      // 与网络总检使用同一组已采集的路径证据。否则服务探针会在
      // 真实 TUN 环境中被误标为 direct，并把可归因于 Mihomo 的结果
      // 无条件降级为 INCONCLUSIVE。
      mihomoProxyPort: baseline.portSummary.mixedPort ?? undefined,
      systemProxyEnabled: baseline.systemProxyEnabled ?? false,
      tunEnabled: baseline.tunSummary?.enabled ?? false,
    });

    // DNS 解析探针（对关键域名）
    const keyDomains = manifest.relatedDomains.slice(0, 4); // 限制 DNS 探针数量
    for (const domain of keyDomains) {
      if (budget.isExhausted()) break;
      const dnsProbe = await budget.executeDnsProbe(domain, `${manifest.serviceName}_${domain}_A`, 'A');
      probes.push(dnsProbe);
    }

    // 服务 HTTP 探针（按 manifest 定义的目标和成功条件）
    for (const target of manifest.targets) {
      if (budget.isExhausted()) break;
      const serviceProbe = await budget.executeServiceHttpProbe(target.url, target.label, {
        method: target.method,
        successStatusCodes: target.successCondition.statusCodes ?? [200],
        allowRedirectTo: target.successCondition.allowRedirectTo,
        timeoutMs: target.timeoutMs,
        maxResponseBytes: target.maxResponseBytes,
      });
      probes.push(serviceProbe);

      // 逐层分类失败
      classifyProbeFailure(serviceProbe, target.label, manifest.serviceName, findings);
    }

    // 探针汇总分析
    const serviceProbes = probes.filter((p) => p.id.startsWith('probe_service_'));
    const failedServiceProbes = serviceProbes.filter((p) => !p.success);

    if (serviceProbes.length > 0 && failedServiceProbes.length === serviceProbes.length) {
      // 所有服务探针失败
      const dnsFailures = failedServiceProbes.filter((p) => p.errorType === 'DNS_FAILURE');
      const tcpFailures = failedServiceProbes.filter((p) => p.errorType === 'TCP_FAILURE');
      const tlsFailures = failedServiceProbes.filter((p) => p.errorType === 'TLS_FAILURE');
      const timeouts = failedServiceProbes.filter((p) => p.errorType === 'TIMEOUT');

      let primaryLayer = 'HTTP';
      if (dnsFailures.length > 0) primaryLayer = 'DNS';
      else if (tcpFailures.length > 0) primaryLayer = 'TCP';
      else if (tlsFailures.length > 0) primaryLayer = 'TLS';
      else if (timeouts.length > 0) primaryLayer = 'timeout';

      findings.push({
        id: `finding_${manifest.serviceName}_all_probes_failed`,
        title: `${manifest.serviceName} 所有服务探针失败（${primaryLayer} 层）`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: failedServiceProbes.map((p) => p.id),
        applicability: 'always',
        potentialImpact: `${manifest.serviceName} 服务可能完全不可达`,
        description: `所有 ${serviceProbes.length} 个服务探针均失败。主要失败层: ${primaryLayer}。DNS失败=${dnsFailures.length}, TCP失败=${tcpFailures.length}, TLS失败=${tlsFailures.length}, 超时=${timeouts.length}。`,
      });
    } else if (failedServiceProbes.length > 0) {
      // 部分探针失败
      findings.push({
        id: `finding_${manifest.serviceName}_partial_probe_failure`,
        title: `${manifest.serviceName} 部分服务探针失败`,
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: failedServiceProbes.map((p) => p.id),
        applicability: 'conditional',
        potentialImpact: `${manifest.serviceName} 服务的部分端点不可达`,
        description: `${failedServiceProbes.length}/${serviceProbes.length} 个服务探针失败。失败端点: ${failedServiceProbes.map((p) => p.target).join(', ')}。`,
      });
    }

    // DNS 解析失败分析
    const dnsProbes = probes.filter((p) => p.category === 'dns');
    const failedDnsProbes = dnsProbes.filter((p) => !p.success);
    if (failedDnsProbes.length > 0) {
      findings.push({
        id: `finding_${manifest.serviceName}_dns_resolution_failure`,
        title: `${manifest.serviceName} 相关域名 DNS 解析失败`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: failedDnsProbes.map((p) => p.id),
        applicability: 'always',
        potentialImpact: '域名无法解析，服务不可达',
        description: `以下域名 DNS 解析失败: ${failedDnsProbes.map((p) => `${p.target}(${p.errorType})`).join(', ')}。可能原因: DNS 服务器不可达、域名不存在或被 DNS 污染。`,
      });
    }

    // 延迟分析
    const successfulProbes = serviceProbes.filter((p) => p.success);
    if (successfulProbes.length > 0) {
      const maxLatency = Math.max(...successfulProbes.map((p) => p.durationMs));
      if (maxLatency > 5_000) {
        findings.push({
          id: `finding_${manifest.serviceName}_high_latency`,
          title: `${manifest.serviceName} 服务探针延迟较高`,
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: successfulProbes.filter((p) => p.durationMs === maxLatency).map((p) => p.id),
          applicability: 'conditional',
          potentialImpact: '高延迟可能影响服务使用体验',
          description: `最高延迟 ${maxLatency}ms。可能由代理节点质量或线路距离导致。`,
        });
      }
    }
  } else if (!params.skipProbes && !controllerReachable) {
    limitations.push('Controller 不可达，跳过服务探针');
  }

  const httpProbes = probes.filter((probe) => probe.category === 'http');
  const clashTransportVerified = httpProbes.length > 0 && httpProbes.every((probe) =>
    probe.transportPath === 'explicit_mihomo_proxy' || probe.transportPath === 'mihomo_tun'
  );
  if (ruleRoutingActive && clashTransportVerified) {
    limitations.push('HTTP 探针已证明经过 Mihomo，但未捕获与该探针对应的实时连接 chain；具体策略组归因仍需连接链或日志证据。');
  }

  // ========================================
  // 6. 生成建议和提议动作
  // ========================================
  if (!controllerReachable) {
    recommendations.push({
      id: 'rec_check_controller',
      title: '检查 Mihomo Controller 连通性',
      expectedBenefit: '恢复 Controller 访问后可执行服务探针和规则检查',
      risk: 'none',
      applicabilityCondition: 'Controller 不可达时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.doctor 检查 Controller 状态',
      relatedFindingIds: ['finding_controller_unreachable'],
    });
  }

  if (findings.some((finding) => finding.id === 'finding_service_rules_inactive_in_current_mode')) {
    recommendations.push({
      id: 'rec_review_service_run_mode',
      title: `确认 ${manifest.serviceName} 是否应使用专用规则分流`,
      expectedBenefit: '避免把静态规则覆盖误解为当前真实服务路径',
      risk: 'none',
      applicabilityCondition: 'mode 不是 rule 且配置中存在服务规则或准备新增服务规则时',
      mayInterruptConnections: true,
      howToVerify: `确认用户意图；如需专用分流，切换到 rule 模式后重新运行 clash.optimize.${manifest.serviceName}，并用连接 chain 或日志确认实际策略组`,
      relatedFindingIds: ['finding_service_rules_inactive_in_current_mode'],
    });
  }

  // v1.0 整改 P0-4: 如果有未覆盖域名，不生成带 PROXY 占位符的 proposedAction
  // 只有从真实有效代理组中确定目标并能解释选择依据时才生成动作；否则返回需要用户选择。
  // 当前无法从运行时 API 确定用户期望的目标代理组，生成占位符会导致底层工具执行失败。
  if (findings.some((f) => f.id === 'finding_uncovered_domains')) {
    const coverageFact = facts.find((f) => f.id === 'fact_rule_coverage');
    const coverageValue = coverageFact?.value as { uncoveredDomains?: string[] } | undefined;
    const uncoveredList = coverageValue?.uncoveredDomains ?? [];
    recommendations.push({
      id: `rec_add_${manifest.serviceName}_rules`,
      title: `为 ${manifest.serviceName} 相关未覆盖域名添加专用规则`,
      expectedBenefit: '避免相关域名命中 MATCH 兜底规则，确保流量走向符合预期',
      risk: 'low',
      applicabilityCondition: '存在未覆盖的服务相关域名且用户已确认目标代理组',
      mayInterruptConnections: false,
      howToVerify: `用户通过 clash.rules.add（指定真实代理组名）添加规则后，重新运行 clash.optimize.${manifest.serviceName} 验证未覆盖域名为空`,
      relatedFindingIds: ['finding_uncovered_domains'],
    });
    // v1.0 整改 P0-4: 不生成 proposedAction，因为无法确定真实目标代理组
    // proposedAction 中的 proxy 字段不能使用 'PROXY' 等占位符，必须是真实存在的代理组名。
    // 运行时 API 虽然能列出代理组，但无法确定用户期望哪个代理组承载该服务流量。
    // 生成占位符 action 会导致底层工具 clash.rules.add 执行时引用不存在的代理组。
    limitations.push(`添加规则不生成 proposedAction：无法从运行时证据确定用户期望的目标代理组。未覆盖域名: ${uncoveredList.join(', ')}。用户应通过 clash.rules.add 手动指定真实代理组名后添加 DOMAIN-SUFFIX 规则。`);
  }

  // v1.0 整改 P0-4: 如果有无法验证覆盖的域名（RULE-SET/GEOSITE），输出限制说明
  if (ruleCoverage && ruleCoverage.unknownDomains.length > 0) {
    limitations.push(`以下域名可能被 RULE-SET/GEOSITE 规则覆盖，但无法在不解析规则集内容的情况下确认: ${ruleCoverage.unknownDomains.join(', ')}。建议用户通过 clash.optimize.rules 或运行时日志确认实际命中情况。`);
  }

  // 如果有 DIRECT 域名，建议检查规则
  if (findings.some((f) => f.id === 'finding_direct_routed_domains')) {
    recommendations.push({
      id: 'rec_review_direct_rules',
      title: `检查 ${manifest.serviceName} 相关域名的 DIRECT 规则`,
      expectedBenefit: '确保需要代理的域名不被直连',
      risk: 'none',
      applicabilityCondition: '存在被 DIRECT 规则命中的服务域名时',
      mayInterruptConnections: false,
      howToVerify: `调用 clash.optimize.rules 检查规则配置`,
      relatedFindingIds: ['finding_direct_routed_domains'],
    });
  }

  if (findings.some((f) => f.id === 'finding_rejected_domains')) {
    recommendations.push({
      id: 'rec_review_rejected_rules',
      title: `检查 ${manifest.serviceName} 相关域名的 REJECT 规则`,
      expectedBenefit: '确认拒绝规则是否符合用户意图，避免服务被意外阻断',
      risk: 'none',
      applicabilityCondition: '存在被 REJECT 规则命中的服务域名时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.rules 检查规则配置与 owner',
      relatedFindingIds: ['finding_rejected_domains'],
    });
  }

  // 如果所有探针失败，建议运行网络总检
  if (findings.some((f) => f.id.includes('all_probes_failed'))) {
    const failedProbeFindingIds = findings
      .filter((f) => f.id.includes('probe') || f.id.includes('dns_resolution_failure'))
      .map((f) => f.id);
    recommendations.push({
      id: 'rec_run_diagnose_network',
      title: '运行网络总检',
      expectedBenefit: '识别网络层面的问题（Controller、DNS、TUN、代理组等）',
      risk: 'none',
      applicabilityCondition: '服务探针全部失败时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.diagnose_network',
      relatedFindingIds: failedProbeFindingIds,
    });
  }

  // 每个 finding 都必须可追溯到一条 recommendation。对于没有安全自动
  // 动作的端点状态、部分失败或高延迟，只给出复核建议，不制造写入动作。
  const referencedFindingIds = new Set(
    recommendations.flatMap((recommendation) => recommendation.relatedFindingIds ?? []),
  );
  const unreferencedFindingIds = findings
    .map((finding) => finding.id)
    .filter((findingId) => !referencedFindingIds.has(findingId));
  if (unreferencedFindingIds.length > 0) {
    recommendations.push({
      id: `rec_review_${manifest.serviceName}_findings`,
      title: `复核 ${manifest.serviceName} 服务诊断证据`,
      expectedBenefit: '区分端点策略、临时网络波动和真实 Clash 路由问题，避免依据单次结果误改配置',
      risk: 'none',
      applicabilityCondition: '存在尚无安全自动修复路径的诊断项时',
      mayInterruptConnections: false,
      howToVerify: `保持配置不变并重新运行 clash.optimize.${manifest.serviceName}；必要时再运行 clash.optimize.diagnose_network`,
      relatedFindingIds: unreferencedFindingIds,
    });
  }

  // 如果没有发现问题
  // v1.0 整改 P1-3: 零探针时不输出 NO_CHANGE_RECOMMENDED（无法证明健康）
  if (findings.length === 0 && probes.length > 0 && clashTransportVerified) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: `${manifest.serviceName} 服务网络可达性正常`,
      risk: 'none',
      applicabilityCondition: '诊断未发现问题',
      mayInterruptConnections: false,
      howToVerify: `重新运行 clash.optimize.${manifest.serviceName}`,
      noChangeRecommended: true,
    });
  }

  // ========================================
  // 7. 添加 manifest 隐私边界限制
  // ========================================
  limitations.push(`隐私边界: ${manifest.privacyBoundary}`);
  for (const prohibited of manifest.prohibitedActions) {
    limitations.push(`禁止: ${prohibited}`);
  }
  limitations.push('登录失败、区域限制、HTTP 401/403、DRM 状态不判定为 Clash 网络故障');
  limitations.push('节点质量测试仅在只读延迟探针范围内，不切换流量');

  // ========================================
  // 8. 结果分类
  // ========================================
  // v1.0 整改 P1-3: 零探针时 fail-closed 为 INCONCLUSIVE，不返回 HEALTHY
  const zeroProbesExecuted = probes.length === 0;
  const hasUnverifiedClashTransport = httpProbes.length > 0 && !clashTransportVerified;
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (!runtimeRulesLoaded && findings.length === 0) {
    limitations.push('运行时规则读取失败：无法完成服务规则覆盖验收，结果降级为 INCONCLUSIVE');
    outcome = 'INCONCLUSIVE';
  } else if (hasUnverifiedClashTransport) {
    limitations.push('HTTP 探针未能证明经过 Mihomo；结果只能证明本机请求行为，不能归因于 Clash 路径，降级为 INCONCLUSIVE');
    outcome = 'INCONCLUSIVE';
  } else if (zeroProbesExecuted && findings.length === 0) {
    limitations.push('零探针执行：未执行任何服务探针，无法验证实际可达性，结果降级为 INCONCLUSIVE');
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
    optimizer: optimizerName,
    goal,
    scope: `${manifest.serviceName} 服务网络可达性与规则覆盖诊断`,
    baselineFingerprint: baseline,
    facts,
    probes,
    findings,
    recommendations,
    proposedActions,
    limitations,
    startedAt,
    finishedAt: new Date().toISOString(),
    outcome,
  };
}

// ========================================
// 辅助函数
// ========================================

/**
 * 分析 manifest.relatedDomains 在运行时规则中的覆盖情况。
 *
 * v1.0 整改 P0-4: 增加 unknownDomains 分类。
 *
 * 分类:
 *   - covered: 匹配 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX 且指向代理组
 *   - direct: 匹配且指向 DIRECT
 *   - rejected: 匹配且指向 REJECT
 *   - uncovered: 无专用匹配，且未遇到 RULE-SET/GEOSITE（将命中 MATCH 或后续规则）
 *   - unknown: 遇到 RULE-SET/GEOSITE 规则但无法在不解析规则集内容的情况下确认是否匹配
 */
function analyzeRuleCoverage(
  rules: MihomoRule[],
  relatedDomains: string[],
): {
  coveredDomains: string[];
  directDomains: string[];
  rejectedDomains: string[];
  uncoveredDomains: string[];
  unknownDomains: string[];
  details: Array<{ domain: string; matchedRule: string | null; proxy: string | null; status: string }>;
} | null {
  if (relatedDomains.length === 0) return null;

  const coveredDomains: string[] = [];
  const directDomains: string[] = [];
  const rejectedDomains: string[] = [];
  const uncoveredDomains: string[] = [];
  const unknownDomains: string[] = [];
  const details: Array<{ domain: string; matchedRule: string | null; proxy: string | null; status: string }> = [];

  for (const domain of relatedDomains) {
    const result = findFirstMatchingOrUnverifiableRule(rules, domain);
    if (!result) {
      uncoveredDomains.push(domain);
      details.push({ domain, matchedRule: null, proxy: null, status: 'uncovered' });
    } else if (result.unverifiable) {
      // v1.0 整改 P0-4: RULE-SET/GEOSITE 无法求值时标记 unknown，不能当成 uncovered
      unknownDomains.push(domain);
      const ruleStr = `${result.rule.type},${result.rule.payload ?? ''},${result.rule.proxy}`;
      details.push({ domain, matchedRule: ruleStr, proxy: result.rule.proxy, status: 'unknown' });
    } else {
      const ruleStr = `${result.rule.type},${result.rule.payload ?? ''},${result.rule.proxy}`;
      const proxy = result.rule.proxy.toUpperCase();
      if (proxy === 'DIRECT') {
        directDomains.push(domain);
      } else if (proxy === 'REJECT' || proxy === 'REJECT-DROP') {
        rejectedDomains.push(domain);
      } else {
        coveredDomains.push(domain);
      }
      details.push({ domain, matchedRule: ruleStr, proxy: result.rule.proxy, status: 'covered' });
    }
  }

  return { coveredDomains, directDomains, rejectedDomains, uncoveredDomains, unknownDomains, details };
}

/**
 * 查找第一个匹配指定域名的规则，或第一个无法求值的规则（RULE-SET/GEOSITE）。
 *
 * v1.0 整改 P0-4: 遇到 RULE-SET/GEOSITE 时返回 unverifiable=true，
 * 因为无法在不解析规则集内容的情况下判断域名是否被覆盖。
 * 调用方应将 unverifiable 的结果归为 unknown，而非 uncovered。
 *
 * 支持 DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-REGEX 类型（可求值）。
 * RULE-SET, GEOSITE 类型不可求值，返回 unverifiable。
 */
function findFirstMatchingOrUnverifiableRule(
  rules: MihomoRule[],
  domain: string,
): { rule: MihomoRule; unverifiable: boolean } | null {
  for (const rule of rules) {
    const type = normalizeRuleType(rule.type);
    const payload = rule.payload ?? '';

    // 可求值的规则类型
    if (type === 'DOMAIN' && payload === domain) {
      return { rule, unverifiable: false };
    }
    if (type === 'DOMAIN-SUFFIX' && (domain === payload || domain.endsWith(`.${payload}`))) {
      return { rule, unverifiable: false };
    }
    if (type === 'DOMAIN-KEYWORD' && payload.length > 0 && domain.includes(payload)) {
      return { rule, unverifiable: false };
    }
    if (type === 'DOMAIN-REGEX' && payload.length > 0) {
      try {
        const regex = new RegExp(payload);
        if (regex.test(domain)) return { rule, unverifiable: false };
      } catch {
        // 无效正则，跳过
      }
    }

    // v1.0 整改 P0-4: 不可求值的规则类型
    // RULE-SET 可能在规则集内匹配该域名，但无法在不解析的情况下判断
    // GEOSITE 同理，需要查询 GeoSite 数据库才能确认
    if (type === 'RULE-SET' || type === 'GEOSITE') {
      return { rule, unverifiable: true };
    }
  }
  return null;
}

/**
 * 根据探针失败类型生成逐层 finding。
 * Per v2.3.1 §6 v1.0-C: 不得用单个 HTTP 状态码概括全部网络状态。
 */
function classifyProbeFailure(
  probe: ServiceProbeResult,
  label: string,
  serviceName: string,
  findings: Finding[],
): void {
  if (probe.success) return;
  if (probe.errorType === 'BUDGET_EXHAUSTED') return; // 预算耗尽不分类

  const evidenceRef = [probe.id];

  if (probe.errorType === 'DNS_FAILURE') {
    findings.push({
      id: `finding_${serviceName}_${label}_dns_failure`,
      title: `${serviceName} ${label} DNS 解析失败`,
      severity: 'high',
      confidence: 'high',
      evidenceRefs: evidenceRef,
      applicability: 'always',
      potentialImpact: '域名无法解析，该端点不可达',
      description: `DNS 层失败: ${probe.errorMessage}。可能原因: DNS 服务器不可达、域名不存在或 DNS 污染。`,
    });
  } else if (probe.errorType === 'TCP_FAILURE') {
    findings.push({
      id: `finding_${serviceName}_${label}_tcp_failure`,
      title: `${serviceName} ${label} TCP 连接失败`,
      severity: 'high',
      confidence: 'high',
      evidenceRefs: evidenceRef,
      applicability: 'always',
      potentialImpact: '无法建立 TCP 连接，该端点不可达',
      description: `TCP 层失败: ${probe.errorMessage}。可能原因: 目标端口关闭、防火墙拦截或代理节点故障。`,
    });
  } else if (probe.errorType === 'TLS_FAILURE') {
    findings.push({
      id: `finding_${serviceName}_${label}_tls_failure`,
      title: `${serviceName} ${label} TLS 握手失败`,
      severity: 'high',
      confidence: 'high',
      evidenceRefs: evidenceRef,
      applicability: 'always',
      potentialImpact: 'TLS 连接无法建立，HTTPS 服务不可达',
      description: `TLS 层失败: ${probe.errorMessage}。可能原因: 证书问题、TLS 版本不兼容或中间人拦截。`,
    });
  } else if (probe.errorType === 'TIMEOUT') {
    findings.push({
      id: `finding_${serviceName}_${label}_timeout`,
      title: `${serviceName} ${label} 探针超时`,
      severity: 'medium',
      confidence: 'high',
      evidenceRefs: evidenceRef,
      applicability: 'conditional',
      potentialImpact: '端点响应缓慢或不可达',
      description: `探针超时: ${probe.errorMessage}。可能原因: 网络延迟过高、代理节点缓慢或目标服务不可达。`,
    });
  } else if (probe.errorType === 'HTTP_NOT_MATCHED') {
    // HTTP 响应收到但不匹配成功条件
    // 关键: 401/403 不判定为网络故障
    const statusCode = probe.statusCode ?? 0;
    if (statusCode === 401 || statusCode === 403) {
      // 认证/授权限制 — 不是网络故障
      findings.push({
        id: `finding_${serviceName}_${label}_auth_restricted`,
        title: `${serviceName} ${label} 返回 ${statusCode}（认证限制，非网络故障）`,
        severity: 'info',
        confidence: 'high',
        evidenceRefs: evidenceRef,
        applicability: 'always',
        potentialImpact: '无网络影响。端点可达但需要认证。',
        description: `HTTP ${statusCode} 表示端点网络可达但需要认证。这 NOT 是 Clash 网络故障。${probe.errorMessage}`,
      });
    } else if (statusCode >= 300 && statusCode < 400) {
      // 重定向 — 检查是否在允许列表
      findings.push({
        id: `finding_${serviceName}_${label}_redirect`,
        title: `${serviceName} ${label} 重定向到未授权目标`,
        severity: 'low',
        confidence: 'high',
        evidenceRefs: evidenceRef,
        applicability: 'conditional',
        potentialImpact: '重定向目标可能不可达或行为异常',
        description: `HTTP ${statusCode} 重定向到 ${probe.redirectLocation ?? 'unknown'}。重定向目标不在 manifest 允许列表中。`,
      });
    } else if (statusCode === 0) {
      findings.push({
        id: `finding_${serviceName}_${label}_no_response`,
        title: `${serviceName} ${label} 未收到 HTTP 响应`,
        severity: 'medium',
        confidence: 'medium',
        evidenceRefs: evidenceRef,
        applicability: 'conditional',
        potentialImpact: '端点可能不可达',
        description: `未收到 HTTP 响应。${probe.errorMessage}`,
      });
    } else {
      // 其他 HTTP 状态码
      findings.push({
        id: `finding_${serviceName}_${label}_http_status`,
        title: `${serviceName} ${label} 返回非预期状态码 ${statusCode}`,
        severity: 'low',
        confidence: 'high',
        evidenceRefs: evidenceRef,
        applicability: 'conditional',
        potentialImpact: '端点行为可能与预期不符',
        description: `HTTP ${statusCode}。${probe.errorMessage}`,
      });
    }
  }
}

// v1.0 整改 P0-4: generateRuleSuggestions() 已移除。
// 该函数生成带 'PROXY' 占位符的 DOMAIN-SUFFIX 规则，违反 P0-4 #4：
// "不得在 proposedAction 中保留 PROXY 或任何策略组占位符"。
// 现在改为输出 recommendation + limitation，要求用户手动指定真实代理组。
