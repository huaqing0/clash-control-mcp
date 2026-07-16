/**
 * Tool: clash.optimize.dns
 *
 * v1.0-B：DNS 配置结构专项优化（只读）。
 *
 * 职责：
 *   - 检查监听暴露、不可达服务器、IPv4/IPv6 能力矛盾、无效 fallback
 *   - 检查 Fake-IP 过滤、解析路径与超时
 *   - 国内外 DNS 策略只能结合真实网络证据提出，不得按地区模板强行覆盖
 *
 * v1.0 整改 P0-2:
 *   - DNS 配置同时从 /configs (reported) 和 generated config (persisted/effective) 读取
 *   - 任一关键配置源缺失或不一致时返回 INCONCLUSIVE/UNVERIFIED，不返回 HEALTHY
 *   - proposedAction 必须符合底层工具 schema（configure_dns_override 使用 patch 参数，强确认）
 *   - 不得硬编码公共 DNS 作为自动建议
 *
 * 边界：只读。不修改 DNS 配置。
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
import { getGeneratedConfig } from '../tools/audit.js';
import { createHash } from 'node:crypto';

export interface DnsOptimizerResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
}

interface DnsConfig {
  enable?: boolean;
  listen?: string;
  ipv6?: boolean;
  'use-hosts'?: boolean;
  'prefer-h3'?: boolean;
  'enhanced-mode'?: string;
  'fake-ip-range'?: string;
  'fake-ip-filter'?: string[];
  'fake-ip-filter-mode'?: string;
  nameserver?: string[];
  fallback?: string[];
  'default-nameserver'?: string[];
  'proxy-server-nameserver'?: string[];
  'nameserver-policy'?: Record<string, unknown>;
  'fallback-filter'?: Record<string, unknown>;
}

/** DNS 配置来源标识 */
type DnsConfigSource = 'mihomo_api' | 'generated_config' | 'both';

/** 带来源的 DNS 配置解析结果 */
interface DnsConfigResolution {
  /** 最终用于分析的 DNS 配置（优先 generated，回退 /configs） */
  config: DnsConfig | null;
  /** 配置来源 */
  source: DnsConfigSource;
  /** /configs 中的 DNS 配置（reported state） */
  reportedConfig: DnsConfig | null;
  /** generated config 中的 DNS 配置（persisted/effective state） */
  persistedConfig: DnsConfig | null;
  /**
   * 来源不一致说明（仅当两个来源都有 DNS 配置但关键字段不一致时填充）。
   * 单一来源缺失不算不一致，只算信息性 limitation。
   * 有不一致时调用方必须降级为 INCONCLUSIVE。
   */
  sourceInconsistencyNotes: string[];
  /**
   * 来源可用性说明（信息性，单一来源缺失时填充）。
   * 不影响 HEALTHY 判定，只作为 limitation 披露。
   */
  sourceAvailabilityNotes: string[];
}

/**
 * 执行 DNS 专项优化诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeDns(
  client: MihomoClient,
  detection: VergeDetectionResult,
): Promise<DnsOptimizerResult> {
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
      potentialImpact: '无法读取 DNS 运行时配置',
      description: `Controller 不可达: ${normalizeError(err)}`,
    });
  }

  // 3. v1.0 整改 P0-2: 读取 DNS 配置 — 同时从 /configs (reported) 和 generated config (persisted) 读取
  const dnsResolution = await resolveDnsConfig(client, detection, controllerReachable);

  // 记录配置来源事实
  facts.push({
    id: 'fact_dns_config_sources',
    category: 'dns_config',
    source: 'mihomo_api',
    collectedAt: new Date().toISOString(),
    value: {
      reportedConfigPresent: dnsResolution.reportedConfig !== null,
      persistedConfigPresent: dnsResolution.persistedConfig !== null,
      analysisSource: dnsResolution.source,
      sourceInconsistencyNotes: dnsResolution.sourceInconsistencyNotes,
      sourceAvailabilityNotes: dnsResolution.sourceAvailabilityNotes,
    },
    description: `DNS 配置来源：reported(/configs)=${dnsResolution.reportedConfig !== null}, persisted(generated)=${dnsResolution.persistedConfig !== null}, 分析使用=${dnsResolution.source}`,
  });

  // v1.0 整改 P0-2: 来源不一致时降级为 INCONCLUSIVE；单一来源缺失只作信息性 limitation
  for (const note of dnsResolution.sourceInconsistencyNotes) {
    limitations.push(note);
  }
  for (const note of dnsResolution.sourceAvailabilityNotes) {
    limitations.push(note);
  }

  const dnsConfig = dnsResolution.config;
  const criticalSourcesVerified = dnsResolution.reportedConfig !== null
    && dnsResolution.persistedConfig !== null
    && dnsResolution.sourceInconsistencyNotes.length === 0;

  if (controllerReachable && (dnsConfig === null || !criticalSourcesVerified)) {
    findings.push({
      id: 'finding_dns_source_unverified',
      title: 'DNS 运行态与持久态尚未完成双源验证',
      severity: 'info',
      confidence: 'inconclusive',
      evidenceRefs: ['fact_dns_config_sources'],
      applicability: 'conditional',
      potentialImpact: '无法证明 generated 配置与当前实际 DNS 运行态完全一致',
      description: dnsResolution.sourceInconsistencyNotes.length > 0
        ? 'DNS 的 reported 与 persisted 关键字段不一致；本轮只报告证据差异，不生成修改动作。'
        : '至少一个 DNS 配置来源缺失；需结合 generated 配置和真实解析探针补齐运行态证据。',
    });
  }

  if (dnsConfig) {
    facts.push({
      id: 'fact_dns_config',
      category: 'dns_config',
      source: dnsResolution.source === 'generated_config' ? 'verge_config' : 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: {
        enable: dnsConfig.enable,
        listen: dnsConfig.listen,
        ipv6: dnsConfig.ipv6,
        enhancedMode: dnsConfig['enhanced-mode'],
        fakeIpRange: dnsConfig['fake-ip-range'],
        fakeIpFilterMode: dnsConfig['fake-ip-filter-mode'],
        nameserverCount: dnsConfig.nameserver?.length ?? 0,
        fallbackCount: dnsConfig.fallback?.length ?? 0,
        defaultNameserverCount: dnsConfig['default-nameserver']?.length ?? 0,
        proxyServerNameserverCount: dnsConfig['proxy-server-nameserver']?.length ?? 0,
        fingerprint: createHash('sha256').update(JSON.stringify(dnsConfig)).digest('hex'),
      },
      description: `DNS 完整配置摘要（来源: ${dnsResolution.source}）`,
    });

    // 4. 检查 DNS 是否启用
    if (dnsConfig.enable !== true) {
      findings.push({
        id: 'finding_dns_disabled',
        title: 'DNS 模块未启用',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_dns_config'],
        applicability: 'conditional',
        potentialImpact: 'DNS 解析由系统处理，可能无法正确分流',
        description: 'dns.enable=false。Mihomo 内置 DNS 未启用。',
      });
    }

    // 5. 检查监听暴露
    if (dnsConfig.listen) {
      const listen = dnsConfig.listen;
      if (listen.includes('0.0.0.0') || listen.includes('*') || listen.startsWith(':')) {
        findings.push({
          id: 'finding_dns_listen_exposure',
          title: 'DNS 监听绑定到所有接口',
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_dns_config'],
          applicability: 'conditional',
          potentialImpact: '局域网内其他设备可使用此 DNS 解析',
          description: `DNS listen=${listen}，绑定到所有接口。`,
        });
      }
    }

    // 6. 检查 nameserver 为空
    if (dnsConfig.enable === true && (!dnsConfig.nameserver || dnsConfig.nameserver.length === 0)) {
      findings.push({
        id: 'finding_dns_no_nameserver',
        title: 'DNS 已启用但无 nameserver',
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_dns_config'],
        applicability: 'always',
        potentialImpact: 'DNS 解析将失败',
        description: 'dns.enable=true 但 nameserver 列表为空。',
      });
    }

    // 7. 检查 IPv4/IPv6 能力矛盾
    if (dnsConfig.ipv6 === true) {
      const hasV6Server = [
        ...(dnsConfig.nameserver ?? []),
        ...(dnsConfig.fallback ?? []),
      ].some((s) => s.includes('[') || s.includes(':')) || // [::1] or IPv6
        [
          ...(dnsConfig.nameserver ?? []),
          ...(dnsConfig.fallback ?? []),
        ].some((s) => /240[0-9a-f]/i.test(s)); // 240x:: reserved
      const hasV6Only = dnsConfig.nameserver?.every((s) => s.includes('[')) ?? false;
      if (hasV6Only && !hasV6Server) {
        // All nameservers are IPv6 but no actual AAAA resolution target
      }
      // 检查 ipv6=true 但没有 AAAA 解析能力
      const hasAaaaSupport = dnsConfig.nameserver?.some((s) =>
        s.startsWith('https://') || s.startsWith('tls://') || s.startsWith('quic://') || s.includes(':')
      ) ?? false;
      if (!hasAaaaSupport && (dnsConfig.nameserver?.length ?? 0) > 0) {
        // IPv6 enabled but nameservers may not support AAAA - this is informational
        limitations.push('ipv6=true 但 nameserver 是否支持 AAAA 解析需真实网络验证');
      }
    }

    // 8. 检查无效 fallback
    if (dnsConfig.fallback && dnsConfig.fallback.length > 0) {
      if (!dnsConfig['fallback-filter'] && !dnsConfig['default-nameserver']) {
        findings.push({
          id: 'finding_dns_fallback_no_filter',
          title: 'DNS fallback 缺少 fallback-filter',
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_dns_config'],
          applicability: 'conditional',
          potentialImpact: 'fallback 服务器可能被用于所有查询，无法有效防污染',
          description: '配置了 fallback 但无 fallback-filter 和 default-nameserver。fallback-filter 用于区分哪些域名使用 fallback。',
        });
      }
    }

    // 9. 检查 default-nameserver 缺失
    if (dnsConfig.enable === true && (!dnsConfig['default-nameserver'] || dnsConfig['default-nameserver'].length === 0)) {
      findings.push({
        id: 'finding_dns_no_default_nameserver',
        title: '缺少 default-nameserver',
        severity: 'low',
        confidence: 'medium',
        evidenceRefs: ['fact_dns_config'],
        applicability: 'conditional',
        potentialImpact: 'DoH/DoT nameserver 的引导解析可能失败',
        description: '使用 DoH/DoT nameserver 时需要 default-nameserver 进行引导解析（解析 DoH 服务器自身域名）。',
      });
    }

    // 10. 检查 Fake-IP 配置
    if (dnsConfig['enhanced-mode'] === 'fake-ip') {
      if (!dnsConfig['fake-ip-filter'] || dnsConfig['fake-ip-filter'].length === 0) {
        findings.push({
          id: 'finding_dns_no_fake_ip_filter',
          title: 'fake-ip 模式但无 fake-ip-filter',
          severity: 'low',
          confidence: 'medium',
          evidenceRefs: ['fact_dns_config'],
          applicability: 'conditional',
          potentialImpact: '某些需要真实 IP 的服务可能受影响（如 STUN、局域网设备发现）',
          description: 'enhanced-mode=fake-ip 但 fake-ip-filter 为空。建议添加 localhost、intranet、STUN 等域名到 filter。',
        });
      }
    }

    // 11. 检查 nameserver-policy 有效性
    if (dnsConfig['nameserver-policy']) {
      const policyKeys = Object.keys(dnsConfig['nameserver-policy']);
      if (policyKeys.length > 100) {
        findings.push({
          id: 'finding_dns_excessive_policy',
          title: 'nameserver-policy 条目过多',
          severity: 'info',
          confidence: 'high',
          evidenceRefs: ['fact_dns_config'],
          applicability: 'conditional',
          potentialImpact: '过多的 policy 条目可能增加 DNS 匹配开销',
          description: `nameserver-policy 有 ${policyKeys.length} 条，建议检查是否有冗余条目。`,
        });
      }
    }
  } else {
    // v1.0 整改 P0-2: 两个来源都无法读取 DNS 配置时返回 INCONCLUSIVE，不返回 HEALTHY
    limitations.push('DNS 配置在 /configs 和 generated config 中均未找到；无法判断 DNS 配置结构是否健康');
  }

  // 12. v1.0 整改 P0-2: 生成建议 — proposedAction 必须符合底层工具 schema
  if (findings.length === 0 && dnsConfig !== null && criticalSourcesVerified) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: 'DNS 配置结构健康',
      risk: 'none',
      applicabilityCondition: '无 DNS 配置问题',
      mayInterruptConnections: false,
      howToVerify: '重新运行 clash.optimize.dns',
      noChangeRecommended: true,
    });
  } else if (dnsConfig === null || !criticalSourcesVerified) {
    // v1.0 整改 P0-2: 配置源缺失时不返回 NO_CHANGE_RECOMMENDED
    recommendations.push({
      id: 'rec_verify_dns_config_source',
      title: '补齐 DNS 运行态证据',
      expectedBenefit: '区分 generated 持久配置与当前实际 DNS 解析链路，避免把 /configs 省略字段误判为配置缺失',
      risk: 'none',
      applicabilityCondition: 'DNS 任一关键配置来源缺失或不一致时',
      mayInterruptConnections: false,
      howToVerify: '先用 clash.config.get_generated(section="dns")确认持久配置，再运行 clash.optimize.diagnose_network 验证真实 A/AAAA 与 HTTP 解析链路；重载后重复两项并对比结果',
      // v1.0 整改 P1-4: 交叉引用 — 关联配置源缺失相关 finding
      relatedFindingIds: findings.map((f) => f.id),
    });
    limitations.push('Mihomo /configs 可能省略嵌套 DNS 字段；重复调用同一读取工具不会补齐证据，应结合 generated config 与真实解析探针验证。本次不生成可执行 DNS 修改动作');
  } else {
    // v1.0 整改 P0-2: proposedAction 使用正确的 patch 参数格式和强确认
    if (findings.some((f) => f.id === 'finding_dns_listen_exposure')) {
      // v1.0 整改 P1-4: 先创建 recommendation，再创建 proposedAction 引用它
      const recId = 'rec_fix_dns_listen';
      const safeListen = localhostListen(dnsConfig.listen!);
      recommendations.push({
        id: recId,
        title: '修复 DNS 监听地址暴露',
        expectedBenefit: '避免 DNS 服务暴露到非本机地址',
        risk: 'medium',
        applicabilityCondition: 'DNS 监听地址为通配符时',
        mayInterruptConnections: true,
        howToVerify: '修改后重新运行 clash.optimize.dns 确认监听地址为 127.0.0.1',
        relatedFindingIds: ['finding_dns_listen_exposure'],
      });
      proposedActions.push({
        id: 'action_fix_dns_listen',
        tool: 'clash.verge.configure_dns_override',
        // v1.0 整改 P0-2: 底层工具要求 patch 参数，不是直接 listen
        params: { patch: { listen: safeListen } },
        riskLevel: 'medium',
        // v1.0 整改 P0-2: configure_dns_override 属于强确认路径
        confirmationLevel: 'strong',
        preconditions: ['Controller 可达', '用户确认修改 DNS 监听地址', '已获取确认 nonce'],
        rollbackMethod: '调用 clash.verge.configure_dns_override 恢复原 listen 值（需新的 nonce）',
        acceptanceProbe: `DNS 监听地址变为 ${safeListen}，且 DNS 解析正常`,
        description: `仅将 DNS 监听主机收紧为本机并保留原端口：${dnsConfig.listen} -> ${safeListen}（需强确认）`,
        // v1.0 整改 P1-4: 交叉引用 — 动作引用建议
        relatedRecommendationId: recId,
      });
    }
    // v1.0 整改 P0-2: 删除硬编码公共 DNS 的 proposedAction
    // 没有真实网络/隐私/地区证据时，只说明需要用户选择或进行候选探测
    if (findings.some((f) => f.id === 'finding_dns_no_nameserver')) {
      recommendations.push({
        id: 'rec_select_nameserver',
        title: '选择合适的 nameserver',
        expectedBenefit: '恢复 DNS 解析能力',
        risk: 'none',
        applicabilityCondition: 'DNS 已启用但无 nameserver 时',
        mayInterruptConnections: false,
        howToVerify: '用户根据网络环境选择 nameserver 后，调用 clash.optimize.dns 验证',
        // v1.0 整改 P1-4: 交叉引用
        relatedFindingIds: ['finding_dns_no_nameserver'],
      });
      limitations.push('nameserver 选择需要基于真实网络/隐私/地区证据；本工具不自动生成硬编码公共 DNS 动作。用户应根据自己的网络环境和隐私需求选择合适的 nameserver（如运营商 DNS、公共 DNS、自建 DNS 等），然后通过 clash.verge.configure_dns_override（强确认）或 merge 层手动配置。');
    }
  }

  // 13. v1.0 整改 P0-2: 结果分类 — 配置源缺失或不一致时降级为 INCONCLUSIVE，不返回 HEALTHY
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (dnsConfig === null) {
    // v1.0 整改 P0-2: 两个来源都无法读取 DNS 配置时返回 INCONCLUSIVE
    outcome = 'INCONCLUSIVE';
  } else if (!criticalSourcesVerified) {
    // v1.0 整改 P0-2: 两源都有但关键字段不一致时，无论是否有 findings 都降级为 INCONCLUSIVE
    // 因为无法确定哪个源是真实生效的配置，findings 可能基于错误的源
    outcome = 'INCONCLUSIVE';
  } else if (findings.length === 0) {
    // 只有两个来源都可用、一致且无 findings 时才返回 HEALTHY
    outcome = 'HEALTHY';
  } else if (findings.every((f) => f.confidence === 'inconclusive')) {
    outcome = 'INCONCLUSIVE';
  } else {
    outcome = 'ISSUES_FOUND';
  }

  return {
    schemaVersion: OPTIMIZER_REPORT_SCHEMA_VERSION,
    optimizer: 'dns',
    goal: 'DNS 配置结构专项诊断：监听暴露、不可达服务器、IPv4/IPv6 矛盾、无效 fallback、Fake-IP 过滤、解析路径与超时',
    scope: 'Mihomo DNS 运行时配置（reported）+ generated config（persisted/effective）',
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

/** Restrict a wildcard listen address to localhost without changing its port. */
function localhostListen(listen: string): string {
  const trimmed = listen.trim();
  const bracketed = trimmed.match(/^\[(?:[0:]+)\]:(\d+)$/);
  if (bracketed) return `127.0.0.1:${bracketed[1]}`;
  const portMatch = trimmed.match(/:(\d+)$/);
  if (portMatch) return `127.0.0.1:${portMatch[1]}`;
  if (/^\d+$/.test(trimmed)) return `127.0.0.1:${trimmed}`;
  return '127.0.0.1:53';
}

/**
 * v1.0 整改 P0-2: 同时从 /configs (reported) 和 generated config (persisted) 读取 DNS 配置。
 *
 * 优先级：
 *   1. 如果两个来源都有 DNS 配置，使用 persisted（generated config）作为分析基础，
 *      因为它是 Verge 实际生效的配置。同时记录两者的不一致。
 *   2. 如果只有 /configs 有 DNS，使用 /configs。
 *   3. 如果只有 generated config 有 DNS，使用 generated config。
 *   4. 如果都没有，返回 null（调用方应返回 INCONCLUSIVE）。
 */
async function resolveDnsConfig(
  client: MihomoClient,
  detection: VergeDetectionResult,
  controllerReachable: boolean,
): Promise<DnsConfigResolution> {
  const sourceInconsistencyNotes: string[] = [];
  const sourceAvailabilityNotes: string[] = [];

  // 读取 /configs (reported state)
  let reportedConfig: DnsConfig | null = null;
  if (controllerReachable) {
    try {
      const config = await client.getConfigs();
      const cfg = config as Record<string, unknown>;
      if (cfg.dns && typeof cfg.dns === 'object') {
        reportedConfig = cfg.dns as DnsConfig;
      }
    } catch (err) {
      sourceAvailabilityNotes.push(`无法读取 /configs DNS: ${normalizeError(err)}`);
    }
  }

  // 读取 generated config (persisted/effective state)
  let persistedConfig: DnsConfig | null = null;
  try {
    const generatedResult = getGeneratedConfig(detection, 'dns');
    if ('section' in generatedResult && generatedResult.section && typeof generatedResult.section === 'object') {
      persistedConfig = generatedResult.section as DnsConfig;
    } else if ('error' in generatedResult) {
      // generated config 文件不存在或无 DNS 段 — 信息性说明，不是不一致
      sourceAvailabilityNotes.push(`generated config 无 DNS 配置: ${generatedResult.error}`);
    }
  } catch (err) {
    sourceAvailabilityNotes.push(`读取 generated config DNS 异常: ${normalizeError(err)}`);
  }

  // 决定分析使用的配置和来源
  let config: DnsConfig | null;
  let source: DnsConfigSource;

  if (persistedConfig && reportedConfig) {
    // 两个来源都有 — 使用 persisted 作为分析基础，检查一致性
    source = 'both';
    config = persistedConfig;
    // 检查关键字段一致性 — 不一致是问题，必须降级 INCONCLUSIVE
    if (persistedConfig.enable !== reportedConfig.enable) {
      sourceInconsistencyNotes.push(`DNS enable 不一致: persisted=${persistedConfig.enable}, reported=${reportedConfig.enable}`);
    }
    if (persistedConfig.listen !== reportedConfig.listen) {
      sourceInconsistencyNotes.push(`DNS listen 不一致: persisted=${persistedConfig.listen}, reported=${reportedConfig.listen}`);
    }
    const pCount = persistedConfig.nameserver?.length ?? 0;
    const rCount = reportedConfig.nameserver?.length ?? 0;
    if (pCount !== rCount) {
      sourceInconsistencyNotes.push(`DNS nameserver 数量不一致: persisted=${pCount}, reported=${rCount}`);
    }
  } else if (persistedConfig) {
    // 只有 persisted — /configs 可能不返回 dns（真实环境常见）
    source = 'generated_config';
    config = persistedConfig;
    sourceAvailabilityNotes.push('/configs 未返回 DNS 配置，仅从 generated config 读取；reported state 不可用，但 persisted 配置可分析');
  } else if (reportedConfig) {
    // 只有 reported — generated config 可能缺失或无 DNS
    source = 'mihomo_api';
    config = reportedConfig;
    sourceAvailabilityNotes.push('generated config 未找到 DNS 配置，仅从 /configs 读取；persisted state 不可用，但 reported 配置可分析');
  } else {
    // 都没有 — 调用方应返回 INCONCLUSIVE
    source = 'mihomo_api'; // 占位，config=null 时 source 不影响逻辑
    config = null;
  }

  return {
    config,
    source,
    reportedConfig,
    persistedConfig,
    sourceInconsistencyNotes,
    sourceAvailabilityNotes,
  };
}
