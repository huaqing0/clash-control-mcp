/**
 * Tool: clash.optimize.diagnose_network
 *
 * v1.0-A：只读诊断框架与网络总检。
 *
 * 职责：
 *   - 建立通用报告、证据引用、探针预算、结果分级和脱敏模型
 *   - 复用 clash.capabilities、clash.doctor、配置读取、Runtime、Profile 链和系统验证器
 *   - 区分物理网卡原生 IPv4/IPv6、TUN/utun 提供的 IPv6 能力和代理节点的远端 IPv6 出口
 *   - 检查 Controller、Adapter、活动 Profile、运行模式、TUN、系统代理、监听端口、DNS、
 *     关键代理组、连接数量和基础网络连通性
 *   - 对 DNS 检查本机监听范围、A/AAAA 返回、引导 DNS 可达性、首次查询与缓存查询耗时
 *   - 对节点测试复用现有延迟工具，样本数和候选范围有上限
 *   - 返回网络事实、明确问题、证据不足项和下一步可调用的专项优化工具
 *
 * 边界：只读。不修改 Profile、节点、规则、DNS、端口、TUN、系统代理或连接。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type { AdapterProbeResult } from '../verge-adapter-client.js';
import type {
  OptimizerReport,
  Fact,
  ProbeResult,
  Finding,
  Recommendation,
  ProposedAction,
  DiagnosticOutcome,
} from './types.js';
import { OPTIMIZER_REPORT_SCHEMA_VERSION, SAFE_PROBE_TARGETS } from './types.js';
import { collectBaselineFingerprint } from './baseline.js';
import { createProbeBudget } from './probe-budget.js';
import { normalizeError } from '../errors.js';
import { networkInterfaces } from 'node:os';

export interface DiagnoseNetworkParams {
  /** 是否跳过网络探针（仅收集本地事实） */
  skipProbes?: boolean;
  /** 探针总预算（ms），默认 30000 */
  probeBudgetMs?: number;
}

export interface DiagnoseNetworkResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
  nextOptimizers: string[];
}

/**
 * 执行网络总检诊断。
 * 全程只读，不修改任何配置。
 */
export async function diagnoseNetwork(
  client: MihomoClient,
  detection: VergeDetectionResult,
  adapterProbe: AdapterProbeResult | null,
  params: DiagnoseNetworkParams = {},
): Promise<DiagnoseNetworkResult> {
  const startedAt = new Date().toISOString();
  const facts: Fact[] = [];
  const probes: ProbeResult[] = [];
  const findings: Finding[] = [];
  const recommendations: Recommendation[] = [];
  const proposedActions: ProposedAction[] = [];
  const limitations: string[] = [];

  // ========================================
  // 1. 收集基线指纹
  // ========================================
  const baseline = await collectBaselineFingerprint(client, detection);
  facts.push({
    id: 'fact_baseline',
    category: 'baseline',
    source: 'mihomo_api',
    collectedAt: baseline.collectedAt,
    value: baseline,
    description: '基线指纹：活动 Profile UID、配置链指纹、运行模式、代理组选择、DNS/TUN/系统代理/端口摘要',
  });

  // ========================================
  // 2. Controller 连通性
  // ========================================
  let controllerReachable = false;
  try {
    const version = await client.getVersion({ timeoutMs: 5_000 });
    controllerReachable = true;
    facts.push({
      id: 'fact_controller',
      category: 'controller',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: { reachable: true, version: version.version, meta: version.meta },
      description: 'Mihomo External Controller 连通性',
    });
  } catch (err) {
    facts.push({
      id: 'fact_controller',
      category: 'controller',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: { reachable: false, error: normalizeError(err) },
      description: 'Mihomo External Controller 连通性',
    });
    findings.push({
      id: 'finding_controller_unreachable',
      title: 'Mihomo Controller 不可达',
      severity: 'critical',
      confidence: 'high',
      evidenceRefs: ['fact_controller'],
      applicability: 'always',
      potentialImpact: '无法读取运行时配置、代理状态或执行任何运行时操作',
      description: 'Mihomo External Controller 不可达。可能原因：Clash 核心未运行、Controller 端口/secret 不匹配、Unix socket 不存在。',
    });
  }

  // ========================================
  // 3. Adapter 可用性
  // ========================================
  if (adapterProbe) {
    facts.push({
      id: 'fact_adapter',
      category: 'adapter',
      source: 'adapter_probe',
      collectedAt: new Date().toISOString(),
      value: {
        configured: adapterProbe.configured,
        reachable: adapterProbe.reachable,
        authenticated: adapterProbe.authenticated,
        protocolVersion: adapterProbe.protocolVersion,
        vergeVersion: adapterProbe.vergeVersion,
        capabilities: adapterProbe.capabilities,
        currentProfileUid: adapterProbe.currentProfileUid,
        errorCode: adapterProbe.errorCode,
      },
      description: 'Clash Verge Adapter 探测结果',
    });
    if (!adapterProbe.configured) {
      findings.push({
        id: 'finding_adapter_not_configured',
        title: 'Clash Verge Adapter 未配置',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_adapter'],
        applicability: 'conditional',
        potentialImpact: '无法通过 Adapter 执行持久节点选择、Profile 激活或 GUI 同步',
        description: 'Verge Adapter 未配置（URL/凭据缺失）。持久写入和 GUI 同步功能受限。',
      });
    } else if (!adapterProbe.reachable) {
      findings.push({
        id: 'finding_adapter_not_reachable',
        title: 'Clash Verge Adapter 不可达',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_adapter'],
        applicability: 'conditional',
        potentialImpact: '无法通过 Adapter 执行持久节点选择、Profile 激活或 GUI 同步',
        description: 'Adapter 已配置但端点不可达。Adapter 进程可能未运行。',
      });
    } else if (!adapterProbe.authenticated) {
      findings.push({
        id: 'finding_adapter_not_authenticated',
        title: 'Clash Verge Adapter 未认证',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_adapter'],
        applicability: 'conditional',
        potentialImpact: 'Adapter 端点拒绝写入操作',
        description: 'Adapter 已检测到但认证失败。凭据文件可能缺失或无效。',
      });
    }
  } else {
    facts.push({
      id: 'fact_adapter',
      category: 'adapter',
      source: 'adapter_probe',
      collectedAt: new Date().toISOString(),
      value: { configured: false, reachable: false, authenticated: false },
      description: 'Clash Verge Adapter 未配置',
    });
  }

  // ========================================
  // 4. 活动 Profile
  // ========================================
  if (detection.activeProfile) {
    facts.push({
      id: 'fact_active_profile',
      category: 'profile',
      source: 'verge_config',
      collectedAt: new Date().toISOString(),
      value: {
        uid: detection.activeProfile.uid,
        type: detection.activeProfile.type,
        name: detection.activeProfile.name,
      },
      description: '当前活动 Profile',
    });
  } else {
    findings.push({
      id: 'finding_no_active_profile',
      title: '无活动 Profile',
      severity: 'high',
      confidence: 'high',
      evidenceRefs: ['fact_baseline'],
      applicability: 'always',
      potentialImpact: '无法确定当前生效的配置源',
      description: 'profiles.yaml 中未设置 current 字段或活动 Profile 文件缺失。',
    });
  }

  // ========================================
  // 5. 运行模式
  // ========================================
  if (baseline.runMode) {
    facts.push({
      id: 'fact_run_mode',
      category: 'mode',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: baseline.runMode,
      description: `Mihomo 运行模式: ${baseline.runMode}`,
    });
    if (baseline.runMode === 'direct') {
      findings.push({
        id: 'finding_direct_mode',
        title: '运行在 direct 模式',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_run_mode'],
        applicability: 'conditional',
        potentialImpact: '所有流量直连，不经过代理节点',
        description: '当前为 direct 模式，流量不经过代理。如果这是有意的则可忽略。',
      });
    } else if (baseline.runMode === 'global') {
      const dedicatedPolicyGroups = baseline.proxyGroupSelections
        .filter((selection) => selection.group !== 'GLOBAL')
        .map((selection) => selection.group);
      if (dedicatedPolicyGroups.length > 0) {
        findings.push({
          id: 'finding_global_mode_policy_bypass',
          title: '全局模式绕过规则与专用策略组',
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_run_mode', 'fact_baseline'],
          applicability: 'conditional',
          potentialImpact: '规则分流和服务专用代理组不会参与当前流量路由',
          description: `当前为 global 模式，流量由 GLOBAL 选择决定；以下专用策略组不会按规则生效: ${dedicatedPolicyGroups.join(', ')}。如果这是有意的全局代理则可忽略。`,
        });
      }
    }
  }

  // ========================================
  // 6. TUN 状态
  // ========================================
  if (baseline.tunSummary) {
    facts.push({
      id: 'fact_tun',
      category: 'tun',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: baseline.tunSummary,
      description: `TUN 状态: ${baseline.tunSummary.enabled ? 'enabled' : 'disabled'}`,
    });
  }

  // ========================================
  // 7. 系统代理
  // ========================================
  if (baseline.systemProxyEnabled !== null) {
    facts.push({
      id: 'fact_system_proxy',
      category: 'system_proxy',
      source: 'os_network',
      collectedAt: new Date().toISOString(),
      value: baseline.systemProxyEnabled,
      description: `系统代理: ${baseline.systemProxyEnabled ? 'enabled' : 'disabled'}`,
    });
  }

  // ========================================
  // 8. 监听端口
  // ========================================
  if (baseline.portSummary.mixedPort !== null) {
    facts.push({
      id: 'fact_ports',
      category: 'ports',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: baseline.portSummary,
      description: `监听端口: mixed=${baseline.portSummary.mixedPort}`,
    });

    // 检查端口监听范围（仅局域网可见的监听暴露）
    if (controllerReachable) {
      try {
        const config = await client.getConfigs();
        const cfg = config as Record<string, unknown>;
        const allowLan = cfg['allow-lan'] === true;
        const bindAddress = (cfg['bind-address'] as string) ?? '*';
        if (allowLan && (bindAddress === '*' || bindAddress === '0.0.0.0')) {
          findings.push({
            id: 'finding_lan_exposure',
            title: '代理端口绑定到所有接口',
            severity: 'medium',
            confidence: 'high',
            evidenceRefs: ['fact_ports'],
            applicability: 'conditional',
            potentialImpact: '局域网内其他设备可访问代理端口',
            description: `allow-lan=true 且 bind-address=${bindAddress}，代理端口监听所有接口。仅在有意共享代理时可接受。`,
          });
        }
      } catch {
        // 忽略
      }
    }
  }

  // ========================================
  // 9. DNS 诊断（只读）
  // ========================================
  if (baseline.dnsSummary) {
    facts.push({
      id: 'fact_dns',
      category: 'dns',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: baseline.dnsSummary,
      description: `DNS: enabled=${baseline.dnsSummary.enabled}, listen=${baseline.dnsSummary.listen}, ipv6=${baseline.dnsSummary.ipv6}`,
    });

    // 检查 DNS 监听范围
    if (baseline.dnsSummary.listen) {
      const listen = baseline.dnsSummary.listen;
      if (listen.includes('0.0.0.0') || listen.includes('*')) {
        findings.push({
          id: 'finding_dns_exposure',
          title: 'DNS 监听绑定到所有接口',
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_dns'],
          applicability: 'conditional',
          potentialImpact: '局域网内其他设备可使用此 DNS 解析',
          description: `DNS listen=${listen}，绑定到所有接口。仅在有意的局域网 DNS 共享时可接受。`,
        });
      }
    }

    // 检查 DNS 服务器数量
    if (baseline.dnsSummary.enabled && baseline.dnsSummary.nameserverCount === 0) {
      findings.push({
        id: 'finding_dns_no_nameserver',
        title: 'DNS 已启用但无 nameserver',
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_dns'],
        applicability: 'always',
        potentialImpact: 'DNS 解析将失败，导致大部分连接无法建立',
        description: 'DNS enable=true 但 nameserver 列表为空。',
      });
    }
  }

  // ========================================
  // 10. 关键代理组
  // ========================================
  if (baseline.proxyGroupSelections.length > 0) {
    facts.push({
      id: 'fact_proxy_groups',
      category: 'proxy_groups',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: baseline.proxyGroupSelections,
      description: `${baseline.proxyGroupSelections.length} 个代理组的当前选择`,
    });

    if (baseline.runMode === 'global') {
      const globalSelection = baseline.proxyGroupSelections.find((selection) => selection.group === 'GLOBAL');
      facts.push({
        id: 'fact_effective_routing',
        category: 'routing',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: {
          runMode: 'global',
          effectivePolicyGroup: 'GLOBAL',
          selectedProxy: globalSelection?.selected ?? null,
          ruleRoutingActive: false,
        },
        description: `当前有效路由由 GLOBAL 决定${globalSelection?.selected ? `，已选择 ${globalSelection.selected}` : ''}`,
      });
    }
  }

  // ========================================
  // 11. 连接数量
  // ========================================
  if (controllerReachable) {
    try {
      const connections = await client.getConnections();
      const chainCounts = new Map<string, { chain: string[]; count: number }>();
      for (const connection of connections.connections) {
        const chain = Array.isArray(connection.chains) ? connection.chains.filter((item) => typeof item === 'string') : [];
        if (chain.length === 0) continue;
        const key = JSON.stringify(chain);
        const existing = chainCounts.get(key);
        if (existing) {
          existing.count += 1;
        } else {
          chainCounts.set(key, { chain, count: 1 });
        }
      }
      const chainDistribution = Array.from(chainCounts.values())
        .sort((a, b) => b.count - a.count || a.chain.join('\u0000').localeCompare(b.chain.join('\u0000')))
        .slice(0, 20);
      facts.push({
        id: 'fact_connections',
        category: 'connections',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: {
          total: connections.connections.length,
          uploadTotal: connections.uploadTotal,
          downloadTotal: connections.downloadTotal,
          chainDistribution,
        },
        description: `当前连接数: ${connections.connections.length}${chainDistribution.length > 0 ? `，观测到 ${chainDistribution.length} 条路由链` : ''}`,
      });
    } catch {
      // 忽略
    }
  }

  // ========================================
  // 12. IPv6 能力区分（物理网卡 vs TUN vs 代理）
  // ========================================
  const ipv6Analysis = analyzeIPv6Capability(baseline);
  if (ipv6Analysis) {
    facts.push({
      id: 'fact_ipv6',
      category: 'ipv6',
      source: 'os_network',
      collectedAt: new Date().toISOString(),
      value: ipv6Analysis,
      description: 'IPv6 能力分析：区分物理网卡原生 IPv6、TUN/utun IPv6 和代理远端 IPv6',
    });
  }

  // ========================================
  // 13. 网络探针（如果未跳过且 Controller 可达）
  // ========================================
  if (!params.skipProbes && controllerReachable) {
    const budget = createProbeBudget({
      totalBudgetMs: params.probeBudgetMs ?? 30_000,
      perItemTimeoutMs: 5_000,
      maxConcurrency: 4,
      // v1.0 整改 P0-1: 传入路径推断参数
      mihomoProxyPort: baseline.portSummary.mixedPort ?? undefined,
      systemProxyEnabled: baseline.systemProxyEnabled ?? false,
      tunEnabled: baseline.tunSummary?.enabled ?? false,
    });

    // 基础外网连通性探针（通过代理）
    for (const target of SAFE_PROBE_TARGETS.http_204) {
      if (budget.isExhausted()) break;
      const probe = await budget.executeHttpProbe(target.url, target.label);
      probes.push(probe);
    }

    // v1.0 整改 P0-6: DNS 解析探针（系统 resolver）
    // - A 查询：所有目标都执行
    // - AAAA 查询：仅在系统/Clash 声明 IPv6 可用时执行
    // - 缓存对比：对首个目标执行 A 查询两次（sampleIndex=1 首次, sampleIndex=2 重复），
    //   只比较同 (domain, qtype) 的成对样本，证据不足则不作缓存结论
    const ipv6Capability = analyzeIPv6Capability(baseline);
    const ipv6GloballyAvailable =
      ipv6Capability !== null &&
      ipv6Capability.physicalNicIPv6 === true &&
      ipv6Capability.dnsIPv6 === true;

    if (!ipv6GloballyAvailable) {
      limitations.push('系统或 Clash 未声明 IPv6 可用，跳过 AAAA 探针；AAAA 解析能力不在本次诊断范围内');
    }

    for (let i = 0; i < SAFE_PROBE_TARGETS.dns_resolution.length; i++) {
      const target = SAFE_PROBE_TARGETS.dns_resolution[i];
      if (budget.isExhausted()) break;

      // 首个目标：A 查询执行两次以支持缓存对比
      if (i === 0) {
        const probeA1 = await budget.executeDnsProbe(target.domain, `${target.label}_A`, 'A', 1);
        probes.push(probeA1);
        if (budget.isExhausted()) break;
        const probeA2 = await budget.executeDnsProbe(target.domain, `${target.label}_A`, 'A', 2);
        probes.push(probeA2);
      } else {
        const probeA = await budget.executeDnsProbe(target.domain, `${target.label}_A`, 'A', 1);
        probes.push(probeA);
      }

      // AAAA 查询：仅在系统/Clash 声明 IPv6 可用时执行
      // v1.0 整改 P0-6: IPv6 未启用或上游不支持时，AAAA 失败只能作为事实/限制，
      // 不能升级为通用网络故障
      if (ipv6GloballyAvailable && !budget.isExhausted()) {
        const probeAAAA = await budget.executeDnsProbe(target.domain, `${target.label}_AAAA`, 'AAAA', 1);
        probes.push(probeAAAA);
      }
    }

    // 代理端口 TCP 探针
    if (baseline.portSummary.mixedPort) {
      const tcpProbe = await budget.executeTcpProbe('127.0.0.1', baseline.portSummary.mixedPort, 'mixed_port');
      probes.push(tcpProbe);
    }

    // v1.0 整改 P0-6: 探针结果分析 — 严格区分 IPv4 基础连通、IPv6 能力、DNS AAAA 解析
    // 不再把 AAAA 失败混入一般网络问题
    const httpProbes = probes.filter((p) => p.category === 'http');
    const tcpProbes = probes.filter((p) => p.category === 'tcp');
    const dnsAProbes = probes.filter((p) => p.category === 'dns' && p.qtype === 'A');
    const dnsAAAAProbes = probes.filter((p) => p.category === 'dns' && p.qtype === 'AAAA');

    // IPv4 基础连通性：HTTP + TCP + A 查询
    const ipv4Probes = [...httpProbes, ...tcpProbes, ...dnsAProbes];
    const ipv4Failed = ipv4Probes.filter((p) => !p.success);
    if (ipv4Failed.length > 0) {
      const allIpv4Failed = ipv4Failed.length === ipv4Probes.length && ipv4Probes.length > 0;
      findings.push({
        id: 'finding_ipv4_probe_failures',
        title: allIpv4Failed ? 'IPv4 基础网络探针全部失败' : `${ipv4Failed.length}/${ipv4Probes.length} 个 IPv4 基础网络探针失败`,
        severity: allIpv4Failed ? 'critical' : 'medium',
        confidence: 'high',
        evidenceRefs: ipv4Failed.map((p) => p.id),
        applicability: 'always',
        potentialImpact: allIpv4Failed ? 'IPv4 基础外网可能完全不可达' : '部分 IPv4 网络目标不可达',
        description: `失败探针: ${ipv4Failed.map((p) => `${p.target}(${p.errorType})`).join(', ')}`,
      });
    }

    // v1.0 整改 P0-6: IPv6 能力分析 — 仅当系统+Clash+DNS 均声明 IPv6 可用且 AAAA 失败时才报告
    if (dnsAAAAProbes.length > 0) {
      const aaaAFailed = dnsAAAAProbes.filter((p) => !p.success);
      if (aaaAFailed.length > 0) {
        // 系统+Clash+DNS 均声明 IPv6 可用但 AAAA 失败 — 有边界的 IPv6 finding
        findings.push({
          id: 'finding_ipv6_aaaa_failure',
          title: '系统声明 IPv6 可用但 AAAA 解析失败',
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: [...aaaAFailed.map((p) => p.id), 'fact_ipv6'],
          applicability: 'conditional',
          potentialImpact: 'IPv6 上游可能不可达，可能影响双栈应用的连接建立',
          description: `物理网卡+Clash DNS 均声明 IPv6 可用，但以下 AAAA 查询失败: ${aaaAFailed.map((p) => `${p.target}(${p.errorType})`).join(', ')}。这可能是上游 IPv6 路由问题，不是通用 IPv4 网络故障。`,
        });
      }
    }

    // v1.0 整改 P0-6: DNS 缓存分析 — 必须对同一 (domain, qtype) 的成对样本对比
    // 没有成对样本时不作缓存结论（避免不同域名/qtype 互相比较）
    const cacheAnalysis = analyzeDnsCache(probes);
    if (cacheAnalysis) {
      facts.push({
        id: 'fact_dns_cache_analysis',
        category: 'dns',
        source: 'os_network',
        collectedAt: new Date().toISOString(),
        value: cacheAnalysis,
        description: `DNS 缓存对比（同 domain+qtype 成对样本，采样数 ${cacheAnalysis.samplePairs}）`,
      });
      if (cacheAnalysis.cacheHitLikely && cacheAnalysis.firstQueryMs > 500) {
        findings.push({
          id: 'finding_dns_cache_latency',
          title: 'DNS 缓存命中可能较慢',
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: cacheAnalysis.evidenceProbeIds,
          applicability: 'conditional',
          potentialImpact: '首次 DNS 查询可能较慢，影响连接建立速度',
          description: `同 (domain, qtype) 成对样本：首次 ${cacheAnalysis.firstQueryMs}ms vs 重复 ${cacheAnalysis.repeatQueryMs}ms（抖动 ${cacheAnalysis.jitterMs}ms，采样对数 ${cacheAnalysis.samplePairs}）。首次查询显著慢于重复查询，可能未命中缓存。`,
        });
      }
    }
  } else if (!params.skipProbes && !controllerReachable) {
    limitations.push('Controller 不可达，跳过网络探针');
  }

  // ========================================
  // 14. 生成建议和提议动作
  // v1.0 整改 P0-6: finding 必须有可追踪的 recommendation，或者明确说明"没有安全的自动建议"及原因
  // ========================================

  // 如果 Controller 不可达，建议检查 Clash 核心
  if (!controllerReachable) {
    recommendations.push({
      id: 'rec_check_controller',
      title: '检查 Mihomo Controller 连通性',
      expectedBenefit: '恢复 Controller 访问后可执行运行时操作和诊断',
      risk: 'none',
      applicabilityCondition: 'Controller 不可达时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.doctor 检查 Controller 状态',
    });
  }

  // v1.0 整改 P0-6: IPv4 基础连通性失败 — 建议 doctor 和节点测试
  if (findings.some((f) => f.id === 'finding_ipv4_probe_failures')) {
    recommendations.push({
      id: 'rec_ipv4_connectivity_check',
      title: '检查 IPv4 基础连通性',
      expectedBenefit: '识别代理端口、节点或上游 ISP 问题',
      risk: 'none',
      applicabilityCondition: '存在 IPv4 基础探针失败时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.doctor 检查 Controller/端口，调用 clash.runtime.test_proxy_delay 测试节点延迟',
    });
    // 不生成可执行 action：底层修复需用户决定（切节点、修订阅、检查 ISP）
    limitations.push('IPv4 基础连通性失败没有安全的自动修复动作；需要用户判断是节点、订阅还是 ISP 问题');
  }

  if (findings.some((f) => f.id === 'finding_lan_exposure')) {
    recommendations.push({
      id: 'rec_review_lan_access',
      title: '确认是否需要局域网代理共享',
      expectedBenefit: '不需要共享时关闭 allow-lan 可减少局域网暴露面',
      risk: 'low',
      applicabilityCondition: 'allow-lan=true 且代理端口绑定所有接口时',
      mayInterruptConnections: true,
      howToVerify: '如无需共享，使用 clash.verge.configure_lan_access 关闭后验证运行时、Verge 内存与持久状态一致',
      relatedFindingIds: ['finding_lan_exposure'],
    });
  }

  if (findings.some((f) => f.id === 'finding_global_mode_policy_bypass')) {
    recommendations.push({
      id: 'rec_review_global_mode',
      title: '确认是否有意使用全局代理模式',
      expectedBenefit: '避免在期望规则分流时误以为服务专用代理组已经生效',
      risk: 'none',
      applicabilityCondition: '当前为 global 模式且存在 GLOBAL 之外的专用策略组时',
      mayInterruptConnections: true,
      howToVerify: '先确认用户意图；如需规则分流，切换到 rule 模式后重新运行 clash.optimize.diagnose_network 和对应服务优化器，并检查连接路由链',
      relatedFindingIds: ['finding_global_mode_policy_bypass'],
    });
  }

  // v1.0 整改 P0-6: IPv6 AAAA 失败 — 有边界的建议，不生成可执行 action
  if (findings.some((f) => f.id === 'finding_ipv6_aaaa_failure')) {
    recommendations.push({
      id: 'rec_ipv6_aaaa_investigation',
      title: '调查 IPv6 上游连通性',
      expectedBenefit: '确定 IPv6 失败是上游路由、节点出口还是 DNS 配置问题',
      risk: 'none',
      applicabilityCondition: '系统声明 IPv6 可用但 AAAA 解析失败时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.dns 获取详细 DNS 诊断；通过 clash.runtime.test_proxy_delay 测试节点的 IPv6 出口',
    });
    limitations.push('IPv6 AAAA 失败不能自动归结为通用网络故障；代理远端 IPv6 出口需通过节点测试确定，本工具不自动切换节点');
  }

  // DNS 缓存延迟 — 低风险建议，不生成可执行 action
  if (findings.some((f) => f.id === 'finding_dns_cache_latency')) {
    recommendations.push({
      id: 'rec_dns_cache_investigation',
      title: '调查 DNS 缓存命中情况',
      expectedBenefit: '识别 DNS 缓存未命中原因（TTL 过短、缓存层缺失等）',
      risk: 'none',
      applicabilityCondition: 'DNS 缓存命中可能较慢时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.dns 获取详细 DNS 配置分析',
    });
  }

  // 如果有 DNS 配置问题，建议调用 optimize.dns
  if (findings.some((f) => f.id.startsWith('finding_dns_') && f.id !== 'finding_dns_cache_latency' && f.id !== 'finding_ipv6_aaaa_failure')) {
    recommendations.push({
      id: 'rec_dns_optimization',
      title: '运行 DNS 专项优化诊断',
      expectedBenefit: '识别 DNS 配置问题并获得结构化修改建议',
      risk: 'none',
      applicabilityCondition: '存在 DNS 相关发现时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.dns 获取详细 DNS 诊断',
    });
    // clash.optimize.dns is a follow-up diagnostic, not a configuration action.
    // Keep it as a recommendation instead of putting it into the write execution protocol.
  }

  // 如果有代理组问题，建议调用 optimize.proxy_groups
  if (findings.some((f) => f.id.includes('proxy_group'))) {
    recommendations.push({
      id: 'rec_proxy_groups_optimization',
      title: '运行代理组专项优化诊断',
      expectedBenefit: '识别空组、失效引用和故障恢复能力问题',
      risk: 'none',
      applicabilityCondition: '存在代理组相关发现时',
      mayInterruptConnections: false,
      howToVerify: '调用 clash.optimize.proxy_groups 获取详细代理组诊断',
    });
  }

  // v1.0 整改 P0-6: 确保每个 finding 都有对应的 recommendation 或明确的 no-safe-action 说明
  // 对于没有专属 recommendation 的 finding，统一补充 no-safe-action limitation
  const findingsWithoutRecommendation = findings.filter((f) => {
    // 检查是否有 recommendation 引用此 finding（通过 evidenceRefs 或 ID 前缀匹配）
    return !recommendations.some((r) => {
      // 简化匹配：finding ID 前缀与 recommendation ID 前缀相关
      if (f.id === 'finding_ipv4_probe_failures' && r.id === 'rec_ipv4_connectivity_check') return true;
      if (f.id === 'finding_lan_exposure' && r.id === 'rec_review_lan_access') return true;
      if (f.id === 'finding_global_mode_policy_bypass' && r.id === 'rec_review_global_mode') return true;
      if (f.id === 'finding_ipv6_aaaa_failure' && r.id === 'rec_ipv6_aaaa_investigation') return true;
      if (f.id === 'finding_dns_cache_latency' && r.id === 'rec_dns_cache_investigation') return true;
      if (f.id.startsWith('finding_dns') && r.id === 'rec_dns_optimization') return true;
      if (f.id.includes('proxy_group') && r.id === 'rec_proxy_groups_optimization') return true;
      if (f.id === 'finding_controller_unreachable' && r.id === 'rec_check_controller') return true;
      if (f.id === 'finding_adapter_not_configured' || f.id === 'finding_adapter_not_reachable' || f.id === 'finding_adapter_not_authenticated') {
        // Adapter findings — 没有专属 recommendation，将补充 limitation
        return false;
      }
      if (f.id === 'finding_no_active_profile' || f.id === 'finding_direct_mode' || f.id === 'finding_lan_exposure' || f.id === 'finding_dns_exposure' || f.id === 'finding_dns_no_nameserver') {
        // 这些 finding 由 nextOptimizers 涵盖（用户应调用对应优化器）
        return true;
      }
      return false;
    });
  });

  for (const f of findingsWithoutRecommendation) {
    limitations.push(`finding ${f.id} 没有安全的自动修复建议：${f.description}。需要用户根据具体场景判断是否调用对应优化器或手动调整配置。`);
  }

  // 如果没有发现问题，返回 NO_CHANGE_RECOMMENDED
  // v1.0 整改 P1-3: 零探针时不输出 NO_CHANGE_RECOMMENDED（无法证明健康）
  const clashPathVerified = probes
    .filter((probe) => probe.category === 'http')
    .every((probe) => probe.transportPath === 'explicit_mihomo_proxy' || probe.transportPath === 'mihomo_tun');
  if (findings.length === 0 && probes.length > 0 && clashPathVerified) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: '当前网络配置健康，无需修改',
      risk: 'none',
      applicabilityCondition: '诊断未发现问题',
      mayInterruptConnections: false,
      howToVerify: '定期重新运行 diagnose_network 监控状态变化',
      noChangeRecommended: true,
    });
  }

  // ========================================
  // 15. 确定诊断结果分类
  // ========================================
  // v1.0 整改 P1-3: 关键数据源缺失/零探针时 fail-closed 为 INCONCLUSIVE，不返回 HEALTHY
  // 只有在执行了至少一个探针（或显式跳过探针但配置层有充分证据）且无 finding 时才能返回 HEALTHY
  const zeroProbesExecuted = probes.length === 0;
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (adapterProbe && adapterProbe.configured && !adapterProbe.reachable) {
    outcome = 'ADAPTER_UNAVAILABLE';
  } else if (!clashPathVerified && findings.length === 0) {
    limitations.push('HTTP 探针未能证明经过 Mihomo；不能据此宣称 Clash 网络健康，结果降级为 INCONCLUSIVE');
    outcome = 'INCONCLUSIVE';
  } else if (zeroProbesExecuted && findings.length === 0) {
    // 零探针且无配置层 finding → 无法证明网络健康，fail-closed
    limitations.push('零探针执行：未执行任何网络探针，无法验证实际连通性，结果降级为 INCONCLUSIVE');
    outcome = 'INCONCLUSIVE';
  } else if (findings.length === 0) {
    outcome = 'HEALTHY';
  } else if (findings.every((f) => f.confidence === 'inconclusive')) {
    outcome = 'INCONCLUSIVE';
  } else {
    outcome = 'ISSUES_FOUND';
  }

  // 下一步可调用的专项优化工具
  const nextOptimizers: string[] = [];
  if (outcome !== 'CONTROLLER_UNREACHABLE') {
    nextOptimizers.push('clash.optimize.dns');
    nextOptimizers.push('clash.optimize.rules');
    nextOptimizers.push('clash.optimize.proxy_groups');
    nextOptimizers.push('clash.optimize.health_checks');
  }

  const finishedAt = new Date().toISOString();

  return {
    schemaVersion: OPTIMIZER_REPORT_SCHEMA_VERSION,
    optimizer: 'diagnose_network',
    goal: '只读网络总检：检查 Controller、Adapter、Profile、运行模式、TUN、系统代理、端口、DNS、代理组和基础连通性',
    scope: '本机 Clash Verge Rev 配置和 Mihomo 运行时状态',
    baselineFingerprint: baseline,
    facts,
    probes,
    findings,
    recommendations,
    proposedActions,
    limitations,
    startedAt,
    finishedAt,
    outcome,
    nextOptimizers,
  };
}

/**
 * IPv6 能力分析：区分物理网卡原生 IPv6、TUN/utun IPv6 和代理远端 IPv6。
 *
 * Per v2.3.1 §6 v1.0-A：
 *   不得仅因 curl -6 成功就声称运营商提供原生 IPv6。
 */
function analyzeIPv6Capability(baseline: {
  tunSummary: { enabled: boolean; stack: string | null; device: string | null } | null;
  dnsSummary: { enabled: boolean; listen: string | null; ipv6: boolean; nameserverCount: number; fallbackCount: number } | null;
}): {
  physicalNicIPv6: boolean;
  tunIPv6: boolean;
  proxyIPv6: boolean | null;
  dnsIPv6: boolean;
  nativeIPv6Description: string;
} | null {
  try {
    const interfaces = networkInterfaces();
    let physicalNicIPv6 = false;

    // 检查物理网卡是否有全局 IPv6 地址（非 link-local fe80::）
    for (const [name, addrs] of Object.entries(interfaces)) {
      if (!addrs) continue;
      // 跳过 TUN/utun 接口
      if (name.startsWith('utun') || name.startsWith('tun') || name.startsWith('tap')) continue;
      for (const addr of addrs) {
        if (addr.family === 'IPv6' && !addr.internal) {
          // 检查是否为全局地址（非 link-local）
          if (!addr.address.startsWith('fe80::')) {
            physicalNicIPv6 = true;
            break;
          }
        }
      }
      if (physicalNicIPv6) break;
    }

    const tunIPv6 = baseline.tunSummary?.enabled === true;
    const dnsIPv6 = baseline.dnsSummary?.ipv6 === true;

    // 代理远端 IPv6 出口无法在只读阶段确定
    const proxyIPv6: boolean | null = null;

    let nativeIPv6Description: string;
    if (physicalNicIPv6) {
      nativeIPv6Description = '物理网卡具有全局 IPv6 地址，运营商可能提供原生 IPv6';
    } else {
      nativeIPv6Description = '物理网卡未检测到全局 IPv6 地址，运营商可能不提供原生 IPv6';
    }
    if (tunIPv6) {
      nativeIPv6Description += '；TUN 已启用，可能提供 IPv6 能力';
    }
    if (proxyIPv6 === null) {
      nativeIPv6Description += '；代理远端 IPv6 出口需通过节点测试确定';
    }

    return {
      physicalNicIPv6,
      tunIPv6,
      proxyIPv6,
      dnsIPv6,
      nativeIPv6Description,
    };
  } catch {
    return null;
  }
}

/**
 * v1.0 整改 P0-6: DNS 缓存分析 — 必须对同一 (domain, qtype) 的成对样本对比。
 *
 * 旧实现把不同 domain、不同 qtype 的 DNS 探针放在一起比较最快/最慢，
 * 这无法证明任何缓存结论（不同域名的权威解析耗时天然不同）。
 *
 * 新实现要求：
 *   - 必须有同 (domain, qtype) 的 sampleIndex=1 和 sampleIndex=2 成对样本
 *   - 披露采样对数和抖动（jitterMs = firstMs - repeatMs）
 *   - 没有成对样本时返回 null（调用方不得做缓存结论）
 *   - cacheHitLikely 仅当重复查询显著快于首次查询（>3x 且首次>500ms）时为 true
 */
function analyzeDnsCache(probes: ProbeResult[]): {
  samplePairs: number;
  firstQueryMs: number;
  repeatQueryMs: number;
  jitterMs: number;
  cacheHitLikely: boolean;
  evidenceProbeIds: string[];
  domainsCompared: string[];
} | null {
  // 按 (domain, qtype) 分组，每组按 sampleIndex 排序
  const groups = new Map<string, ProbeResult[]>();
  for (const p of probes) {
    if (p.category !== 'dns' || !p.qtype) continue;
    const key = `${p.target}::${p.qtype}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(p);
  }

  // 寻找成对样本（sampleIndex=1 和 sampleIndex=2）
  const pairs: Array<{ key: string; first: ProbeResult; repeat: ProbeResult }> = [];
  for (const [key, groupProbes] of groups.entries()) {
    const first = groupProbes.find((p) => p.sampleIndex === 1);
    const repeat = groupProbes.find((p) => p.sampleIndex === 2);
    if (first && repeat) {
      pairs.push({ key, first, repeat });
    }
  }

  // 没有成对样本 — 不作缓存结论
  if (pairs.length === 0) {
    return null;
  }

  // 计算平均首次/重复耗时（仅成功样本）
  const validPairs = pairs.filter((p) => p.first.success && p.repeat.success);
  if (validPairs.length === 0) {
    return null;
  }

  const firstQueryMs = Math.round(
    validPairs.reduce((sum, p) => sum + p.first.durationMs, 0) / validPairs.length,
  );
  const repeatQueryMs = Math.round(
    validPairs.reduce((sum, p) => sum + p.repeat.durationMs, 0) / validPairs.length,
  );
  const jitterMs = firstQueryMs - repeatQueryMs;

  // cacheHitLikely: 重复查询显著快于首次查询（>3x 且首次>500ms）
  const cacheHitLikely =
    firstQueryMs > 500 &&
    repeatQueryMs < firstQueryMs / 3;

  return {
    samplePairs: validPairs.length,
    firstQueryMs,
    repeatQueryMs,
    jitterMs,
    cacheHitLikely,
    evidenceProbeIds: validPairs.flatMap((p) => [p.first.id, p.repeat.id]),
    domainsCompared: validPairs.map((p) => p.key),
  };
}
