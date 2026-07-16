/**
 * Tool: clash.optimize.proxy_groups
 *
 * v1.0-B：代理组配置结构专项优化（只读）。
 *
 * 职责：
 *   - 检查空组、失效引用、当前选择、候选覆盖
 *   - 检查策略类型和故障恢复能力
 *   - 节点名称不得用于推断真实地理位置或质量
 *
 * 边界：只读。不修改代理组配置。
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

export interface ProxyGroupsOptimizerResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
}

const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay']);
const BUILTIN_PROXIES = new Set(['DIRECT', 'REJECT', 'PASS', 'COMPATIBLE']);

/**
 * 执行代理组专项优化诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeProxyGroups(
  client: MihomoClient,
  detection: VergeDetectionResult,
): Promise<ProxyGroupsOptimizerResult> {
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
      potentialImpact: '无法读取代理组状态',
      description: `Controller 不可达: ${normalizeError(err)}`,
    });
  }

  // 3. 读取代理和代理组
  let groups: Array<{ name: string; type: string; now?: string; all?: string[] }> = [];
  let allProxyNames = new Set<string>();
  let groupsLoaded = false;
  if (controllerReachable) {
    try {
      const proxiesResp = await client.getProxies();
      const proxies = proxiesResp.proxies;
      allProxyNames = new Set(Object.keys(proxies));
      groups = Object.values(proxies).filter((p) => GROUP_TYPES.has(p.type));
      groupsLoaded = true;

      facts.push({
        id: 'fact_proxy_groups',
        category: 'proxy_groups',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: groups.map((g) => ({
          name: g.name,
          type: g.type,
          now: g.now,
          candidateCount: g.all?.length ?? 0,
        })),
        description: `${groups.length} 个代理组`,
      });
    } catch (err) {
      limitations.push(`无法读取代理组: ${normalizeError(err)}`);
    }
  }

  // 4. 检查空组
  for (const g of groups) {
    if (!g.all || g.all.length === 0) {
      findings.push({
        id: `finding_empty_group_${g.name}`,
        title: `代理组为空: ${g.name}`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_groups'],
        applicability: 'always',
        potentialImpact: '该组无法路由流量',
        description: `代理组 ${g.name} (类型 ${g.type}) 没有候选节点。`,
      });
    }
  }

  // 5. 检查失效引用（引用不存在的代理）
  for (const g of groups) {
    if (!g.all) continue;
    const invalidRefs: string[] = [];
    for (const candidate of g.all) {
      if (!allProxyNames.has(candidate) && !BUILTIN_PROXIES.has(candidate)) {
        invalidRefs.push(candidate);
      }
    }
    if (invalidRefs.length > 0) {
      findings.push({
        id: `finding_invalid_ref_${g.name}`,
        title: `代理组引用了不存在的节点: ${g.name}`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_groups'],
        applicability: 'always',
        potentialImpact: '切换到失效节点时连接将失败',
        description: `代理组 ${g.name} 引用了 ${invalidRefs.length} 个不存在的节点: ${invalidRefs.slice(0, 5).join(', ')}${invalidRefs.length > 5 ? '...' : ''}`,
      });
    }
  }

  // 6. 检查当前选择是否在候选列表中
  for (const g of groups) {
    if (g.now && g.all && !g.all.includes(g.now)) {
      findings.push({
        id: `finding_current_not_in_candidates_${g.name}`,
        title: `当前选择不在候选列表中: ${g.name}`,
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_groups'],
        applicability: 'always',
        potentialImpact: '当前选择的节点可能已失效',
        description: `代理组 ${g.name} 当前选择 ${g.now}，但该节点不在候选列表中。`,
      });
    }
  }

  // 7. 检查故障恢复能力
  const groupNames = new Set(groups.map((group) => group.name));
  const ruleReferencedGroups = new Set<string>();
  if (controllerReachable && groupsLoaded) {
    try {
      const rulesResp = await client.getRules();
      for (const rule of rulesResp.rules ?? []) {
        if (groupNames.has(rule.proxy)) ruleReferencedGroups.add(rule.proxy);
      }
    } catch {
      limitations.push('无法读取运行时规则，代理组的重要性仅按当前运行模式判断');
    }
  }

  const normalizedRunMode = baseline.runMode?.toLowerCase() ?? null;
  const effectiveGroups = normalizedRunMode === 'global'
    ? ['GLOBAL']
    : normalizedRunMode === 'rule'
      ? Array.from(ruleReferencedGroups).sort()
      : [];
  if (groupsLoaded) {
    facts.push({
      id: 'fact_group_usage_context',
      category: 'proxy_groups',
      source: 'mihomo_api',
      collectedAt: new Date().toISOString(),
      value: {
        runMode: baseline.runMode,
        effectiveGroups,
        ruleReferencedGroups: Array.from(ruleReferencedGroups).sort(),
      },
      description: `代理组使用上下文：mode=${baseline.runMode ?? 'unknown'}，当前相关组 ${effectiveGroups.join(', ') || '无/未验证'}`,
    });
  }

  for (const g of groups) {
    if (g.type === 'Selector') {
      // Selector 没有自动故障恢复
      // 这是正常行为，不报告为问题
    } else if (g.type === 'URLTest' || g.type === 'Fallback') {
      // 这些类型有自动故障恢复
    } else if (g.type === 'LoadBalance') {
      // LoadBalance 分散流量
    }

    if (g.all?.length === 1) {
      const effectiveNow = effectiveGroups.includes(g.name);
      findings.push({
        id: `finding_single_candidate_${findingIdSuffix(g.name)}`,
        title: `代理组只有一个候选: ${g.name}`,
        severity: effectiveNow ? 'medium' : 'info',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_groups', 'fact_group_usage_context'],
        applicability: 'conditional',
        potentialImpact: '该组自身没有备用候选，当前节点失效时无法在组内切换',
        description: `代理组 ${g.name} (${g.type}) 只有一个候选 ${g.all[0]}。${effectiveNow ? '该组参与当前路由。' : '该组当前未被运行模式直接使用，但切换模式或规则命中后可能生效。'}如果唯一候选本身是自动组，其内部恢复能力需另行验证。`,
      });
    }
  }

  // 8. 检查 Selector 组的当前选择是否为无效节点
  for (const g of groups) {
    if (g.type === 'Selector' && g.now) {
      if (g.now === 'DIRECT' || g.now === 'REJECT') continue;
      const selectedProxy = allProxyNames.has(g.now);
      if (!selectedProxy) {
        findings.push({
          id: `finding_selector_invalid_current_${g.name}`,
          title: `Selector 当前选择无效: ${g.name}`,
          severity: 'high',
          confidence: 'high',
          evidenceRefs: ['fact_proxy_groups'],
          applicability: 'always',
          potentialImpact: '流量将无法正确路由',
          description: `代理组 ${g.name} (Selector) 当前选择 ${g.now}，但该节点不存在。`,
        });
      }
    }
  }

  // 9. 检查候选覆盖（多个组是否都指向同一节点）
  if (groups.length > 1) {
    const nowMap = new Map<string, string[]>();
    for (const g of groups) {
      if (g.now) {
        const existing = nowMap.get(g.now);
        if (existing) {
          existing.push(g.name);
        } else {
          nowMap.set(g.now, [g.name]);
        }
      }
    }
    // 多个组指向同一节点是正常的（如 GLOBAL 包含其他组），不报告
  }

  // 10. 检查 Relay 组的链式引用
  for (const g of groups) {
    if (g.type === 'Relay' && g.all) {
      // Relay 组的候选应该是其他代理组或节点
      // 检查链中是否有环引用（简单检查）
      if (g.all.includes(g.name)) {
        findings.push({
          id: `finding_relay_self_ref_${g.name}`,
          title: `Relay 组自引用: ${g.name}`,
          severity: 'high',
          confidence: 'high',
          evidenceRefs: ['fact_proxy_groups'],
          applicability: 'always',
          potentialImpact: '可能导致无限循环',
          description: `Relay 代理组 ${g.name} 的候选列表包含自身。`,
        });
      }
    }
  }

  // 11. 检查所有 URLTest/Fallback 组是否有候选
  for (const g of groups) {
    if ((g.type === 'URLTest' || g.type === 'Fallback') && (!g.all || g.all.length === 0)) {
      findings.push({
        id: `finding_auto_group_empty_${g.name}`,
        title: `自动选择组为空: ${g.name}`,
        severity: 'high',
        confidence: 'high',
        evidenceRefs: ['fact_proxy_groups'],
        applicability: 'always',
        potentialImpact: `${g.type} 组无法自动选择节点`,
        description: `${g.type} 代理组 ${g.name} 没有候选节点，无法执行自动故障转移。`,
      });
    }
  }

  // 12. 读取 Proxy Providers
  if (controllerReachable) {
    try {
      const providersResp = await client.getProxyProviders();
      const providers = Object.values(providersResp.providers);
      if (providers.length > 0) {
        facts.push({
          id: 'fact_proxy_providers',
          category: 'proxy_providers',
          source: 'mihomo_api',
          collectedAt: new Date().toISOString(),
          value: providers.map((p) => ({
            name: p.name,
            type: p.type,
            vehicleType: p.vehicleType,
            proxyCount: p.proxies?.length ?? 0,
          })),
          description: `${providers.length} 个 Proxy Provider`,
        });
      }
    } catch {
      // 忽略
    }
  }

  // 13. 生成建议
  // v1.0 整改 P1-3: 代理组数据源缺失时不输出 NO_CHANGE_RECOMMENDED
  for (const finding of findings.filter((item) => item.id.startsWith('finding_single_candidate_'))) {
    const suffix = finding.id.slice('finding_single_candidate_'.length);
    recommendations.push({
      id: `rec_add_failover_candidate_${suffix}`,
      title: `为单候选代理组补充可验证的备用路径`,
      expectedBenefit: '主节点不可用时保留人工切换或自动故障恢复空间',
      risk: 'medium',
      applicabilityCondition: '该组承担实际流量且用户拥有第二条已验证可用的候选路径时',
      mayInterruptConnections: false,
      howToVerify: '先分别运行 clash.runtime.test_proxy_delay 验证候选，再通过受控 Profile/代理组修改加入备用路径；修改后重新运行 clash.optimize.proxy_groups',
      relatedFindingIds: [finding.id],
    });
  }

  if (findings.length === 0 && groupsLoaded) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: '代理组配置结构健康',
      risk: 'none',
      applicabilityCondition: '无代理组配置问题',
      mayInterruptConnections: false,
      howToVerify: '重新运行 clash.optimize.proxy_groups',
      noChangeRecommended: true,
    });
  }

  limitations.push('节点名称不用于推断真实地理位置或质量，需通过延迟测试验证');

  // 14. 结果分类
  // v1.0 整改 P1-3: 关键数据源（代理组）缺失时 fail-closed 为 INCONCLUSIVE
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (!groupsLoaded) {
    // 代理组读取失败 → 无法判断结构是否健康
    limitations.push('代理组数据源缺失：无法读取 Mihomo 代理组列表，结果降级为 INCONCLUSIVE');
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
    optimizer: 'proxy_groups',
    goal: '代理组配置结构专项诊断：空组、失效引用、当前选择、候选覆盖、策略类型、故障恢复能力',
    scope: 'Mihomo 代理组和 Proxy Providers',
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

function findingIdSuffix(name: string): string {
  const normalized = name.replace(/[^A-Za-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '');
  return normalized.slice(0, 80) || 'unnamed';
}
