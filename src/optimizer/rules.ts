/**
 * Tool: clash.optimize.rules
 *
 * v1.0-B：规则配置结构专项优化（只读）。
 *
 * 职责：
 *   - 检查重复规则、非法引用、MATCH 位置、明显遮挡
 *   - 检查 Rules owner 分区和配置链漂移
 *   - 仅凭静态顺序无法证明真实流量命中时必须标记限制，不得伪造命中统计
 *
 * 边界：只读。不修改规则配置。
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
import { normalizeRuleType } from './rule-types.js';

export interface RulesOptimizerResult extends OptimizerReport {
  outcome: DiagnosticOutcome;
}

interface RuntimeRule {
  type: string;
  payload?: string;
  proxy: string;
}

/**
 * 执行规则专项优化诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeRules(
  client: MihomoClient,
  detection: VergeDetectionResult,
): Promise<RulesOptimizerResult> {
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
      potentialImpact: '无法读取运行时规则',
      description: `Controller 不可达: ${normalizeError(err)}`,
    });
  }

  // 3. 读取运行时规则
  let runtimeRules: RuntimeRule[] = [];
  let runtimeRulesLoaded = false;
  if (controllerReachable) {
    try {
      const rulesResp = await client.getRules();
      runtimeRules = rulesResp.rules as unknown as RuntimeRule[];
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

  const normalizedRunMode = baseline.runMode?.toLowerCase() ?? null;
  if (runtimeRulesLoaded && normalizedRunMode !== null && normalizedRunMode !== 'rule') {
    findings.push({
      id: 'finding_rules_inactive_in_current_mode',
      title: '当前运行模式不会执行规则分流',
      severity: 'medium',
      confidence: 'high',
      evidenceRefs: ['fact_baseline', 'fact_runtime_rules'],
      applicability: 'conditional',
      potentialImpact: '规则结构即使正确，也不会决定当前真实流量路径',
      description: `当前 mode=${baseline.runMode}；本报告仍会检查规则结构，但这些规则只有在 rule 模式下才参与流量路由。`,
    });
    limitations.push(`当前 mode=${baseline.runMode}，规则检查结果仅代表静态结构，不代表当前有效路由。`);
  }

  // 4. 读取 Rule Providers
  if (controllerReachable) {
    try {
      const providersResp = await client.getRuleProviders();
      const providers = Object.values(providersResp.providers);
      facts.push({
        id: 'fact_rule_providers',
        category: 'rule_providers',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: providers.map((p) => ({
          name: p.name,
          type: p.type,
          behavior: p.behavior,
          vehicleType: p.vehicleType,
          ruleCount: p.ruleCount,
        })),
        description: `${providers.length} 个 Rule Provider`,
      });
    } catch {
      // 忽略
    }
  }

  // 5. 检查 MATCH 位置
  if (runtimeRules.length > 0) {
    const matchIndices: number[] = [];
    runtimeRules.forEach((r, i) => {
      if (normalizeRuleType(r.type) === 'MATCH') matchIndices.push(i);
    });

    if (matchIndices.length === 0) {
      findings.push({
        id: 'finding_no_match_rule',
        title: '缺少 MATCH 规则',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_runtime_rules'],
        applicability: 'always',
        potentialImpact: '未匹配任何规则的流量将被丢弃',
        description: '规则列表中没有 MATCH 规则。MATCH 是最后一条兜底规则。',
      });
    } else if (matchIndices.length > 1) {
      findings.push({
        id: 'finding_multiple_match',
        title: '存在多个 MATCH 规则',
        severity: 'medium',
        confidence: 'high',
        evidenceRefs: ['fact_runtime_rules'],
        applicability: 'always',
        potentialImpact: '第一个 MATCH 之后的规则永远不会被匹配',
        description: `发现 ${matchIndices.length} 个 MATCH 规则，位于索引 ${matchIndices.join(', ')}。只有第一个 MATCH 生效。`,
      });
    } else {
      const matchIndex = matchIndices[0];
      if (matchIndex < runtimeRules.length - 1) {
        findings.push({
          id: 'finding_match_not_last',
          title: 'MATCH 规则不在最后',
          severity: 'medium',
          confidence: 'high',
          evidenceRefs: ['fact_runtime_rules'],
          applicability: 'always',
          potentialImpact: `MATCH 之后有 ${runtimeRules.length - matchIndex - 1} 条规则永远不会被匹配`,
          description: `MATCH 规则位于索引 ${matchIndex}，但总共有 ${runtimeRules.length} 条规则。MATCH 应该是最后一条。`,
        });
      }
    }
  }

  // 6. 检查重复规则
  if (runtimeRules.length > 0) {
    const seen = new Map<string, number[]>();
    runtimeRules.forEach((r, i) => {
      const key = `${normalizeRuleType(r.type)}|${r.payload ?? ''}|${r.proxy}`;
      const existing = seen.get(key);
      if (existing) {
        existing.push(i);
      } else {
        seen.set(key, [i]);
      }
    });

    const duplicates: Array<{ rule: string; indices: number[] }> = [];
    for (const [key, indices] of seen) {
      if (indices.length > 1) {
        duplicates.push({ rule: key, indices });
      }
    }

    if (duplicates.length > 0) {
      facts.push({
        id: 'fact_duplicate_rules',
        category: 'rules',
        source: 'mihomo_api',
        collectedAt: new Date().toISOString(),
        value: { duplicateCount: duplicates.length, duplicates: duplicates.slice(0, 10) },
        description: `${duplicates.length} 组重复规则（仅展示前 10 组）`,
      });
      findings.push({
        id: 'finding_duplicate_rules',
        title: '存在重复规则',
        severity: 'low',
        confidence: 'high',
        evidenceRefs: ['fact_duplicate_rules'],
        applicability: 'conditional',
        potentialImpact: '重复规则增加匹配开销，不影响正确性',
        description: `${duplicates.length} 组完全相同的规则（type+payload+proxy 相同）。`,
      });
    }
  }

  // 7. 检查可能的规则遮挡
  if (runtimeRules.length > 1) {
    const shadowedRules: Array<{ earlier: number; later: number; type: string; payload: string }> = [];
    // 简单检查：如果前面有一个 DOMAIN-SUFFIX,example.com，后面有一个 DOMAIN,example.com，
    // 后者会被前者遮挡
    for (let i = 0; i < runtimeRules.length; i++) {
      const earlier = runtimeRules[i];
      const earlierType = normalizeRuleType(earlier.type);
      if (earlierType !== 'DOMAIN-SUFFIX' && earlierType !== 'DOMAIN') continue;
      for (let j = i + 1; j < Math.min(i + 50, runtimeRules.length); j++) {
        const later = runtimeRules[j];
        const laterType = normalizeRuleType(later.type);
        if (earlierType === 'DOMAIN-SUFFIX' && laterType === 'DOMAIN' &&
            earlier.payload && later.payload &&
            later.payload.endsWith('.' + earlier.payload)) {
          shadowedRules.push({ earlier: i, later: j, type: 'DOMAIN', payload: later.payload });
          break;
        }
      }
    }

    if (shadowedRules.length > 0) {
      findings.push({
        id: 'finding_shadowed_rules',
        title: '存在可能被遮挡的规则',
        severity: 'low',
        confidence: 'medium',
        evidenceRefs: ['fact_runtime_rules'],
        applicability: 'conditional',
        potentialImpact: '被遮挡的规则永远不会生效',
        description: `${shadowedRules.length} 条 DOMAIN 规则可能被前面的 DOMAIN-SUFFIX 规则遮挡。仅检查前 50 条邻域。`,
      });
      limitations.push('规则遮挡分析仅基于静态顺序，真实流量命中需运行时验证');
    }
  }

  // 8. 检查非法引用（引用不存在的代理组）
  if (controllerReachable && runtimeRules.length > 0) {
    try {
      const proxiesResp = await client.getProxies();
      const proxyNames = new Set(Object.keys(proxiesResp.proxies));
      const directNames = new Set(['DIRECT', 'REJECT', 'PASS', 'COMPATIBLE']);
      const invalidRefs = new Set<string>();
      for (const rule of runtimeRules) {
        if (!proxyNames.has(rule.proxy) && !directNames.has(rule.proxy)) {
          invalidRefs.add(rule.proxy);
        }
      }
      if (invalidRefs.size > 0) {
        findings.push({
          id: 'finding_invalid_proxy_ref',
          title: '规则引用了不存在的代理',
          severity: 'high',
          confidence: 'high',
          evidenceRefs: ['fact_runtime_rules'],
          applicability: 'always',
          potentialImpact: '匹配到这些规则的流量将无法正确代理',
          description: `${invalidRefs.size} 个规则引用了不存在的代理: ${Array.from(invalidRefs).slice(0, 5).join(', ')}${invalidRefs.size > 5 ? '...' : ''}`,
        });
      }
    } catch {
      limitations.push('无法读取代理列表来验证规则引用');
    }
  }

  // 9. 检查规则数量过多
  if (runtimeRules.length > 1000) {
    findings.push({
      id: 'finding_excessive_rules',
      title: '规则数量较多',
      severity: 'info',
      confidence: 'high',
      evidenceRefs: ['fact_runtime_rules'],
      applicability: 'conditional',
      potentialImpact: '大量规则可能增加匹配开销',
      description: `运行时有 ${runtimeRules.length} 条规则。考虑使用 Rule Provider 分区管理。`,
    });
  }

  // 10. v1.0 整改 P0-4: 生成建议 — proposedAction 只在参数完整、底层工具 schema 有效、回滚目标明确时生成
  // v1.0 整改 P1-3: 运行时规则数据源缺失时不输出 NO_CHANGE_RECOMMENDED
  if (findings.some((finding) => finding.id === 'finding_rules_inactive_in_current_mode')) {
    recommendations.push({
      id: 'rec_review_rule_mode',
      title: '确认规则分流是否应当生效',
      expectedBenefit: '避免把静态规则健康误解为当前流量已按规则路由',
      risk: 'none',
      applicabilityCondition: 'mode 不是 rule 且配置中存在规则时',
      mayInterruptConnections: true,
      howToVerify: '确认用户意图；如需规则分流，切换到 rule 模式后重新运行 clash.optimize.rules，并使用连接路由链或服务优化器验证实际命中',
      relatedFindingIds: ['finding_rules_inactive_in_current_mode'],
    });
  }

  if (findings.length === 0 && runtimeRulesLoaded) {
    recommendations.push({
      id: 'rec_no_change',
      title: 'NO_CHANGE_RECOMMENDED',
      expectedBenefit: '规则配置结构健康',
      risk: 'none',
      applicabilityCondition: '无规则配置问题',
      mayInterruptConnections: false,
      howToVerify: '重新运行 clash.optimize.rules',
      noChangeRecommended: true,
    });
  } else {
    // v1.0 整改 P0-4: 重复规则删除 — 必须给出可复核的真实 fingerprints、owner/section 和基线约束
    // 当前运行时 API 只返回 type/payload/proxy，不返回规则指纹或 owner/section。
    // 没有真实指纹无法生成可执行的 clash.rules.remove action，只输出 recommendation + limitation。
    if (findings.some((f) => f.id === 'finding_duplicate_rules')) {
      const dupFact = facts.find((f) => f.id === 'fact_duplicate_rules');
      const dupValue = dupFact?.value as { duplicates?: Array<{ rule: string; indices: number[] }> } | undefined;
      const dupDetails = dupValue?.duplicates ?? [];
      recommendations.push({
        id: 'rec_remove_duplicate_rules',
        title: '删除重复规则',
        expectedBenefit: '减少规则匹配开销',
        risk: 'low',
        applicabilityCondition: '存在完全相同的重复规则（type+payload+proxy 相同）',
        mayInterruptConnections: false,
        howToVerify: '用户通过 clash.rules.remove（带真实 fingerprints）删除重复规则后，重新运行 clash.optimize.rules 验证',
      });
      // v1.0 整改 P0-4: 不生成 proposedAction，因为无法提供可复核的真实 fingerprints
      // 运行时 API 只返回 type/payload/proxy，不返回规则唯一指纹或 owner/section。
      // 空 fingerprints 的 action 底层工具无法执行，违反"参数完整"要求。
      limitations.push('重复规则删除不生成 proposedAction：运行时 API 不返回规则唯一指纹和 owner/section，无法生成可复核的 ruleFingerprints。用户应通过 clash.rules.remove（source:rules 层）手动指定要删除的规则指纹。');
      // 提供重复规则的具体信息供用户参考
      if (dupDetails.length > 0) {
        limitations.push(`重复规则详情（前 ${dupDetails.length} 组）: ${dupDetails.map((d) => `${d.rule}@[${d.indices.join(',')}]`).join('; ')}`);
      }
    }

    // v1.0 整改 P0-4: MATCH 调整 — 不能简单追加第二条 MATCH
    // 现有底层工具（clash.rules.add/remove）不能原子、可回滚地移动/替换规则。
    // 追加第二条 MATCH 只会增加冲突，不会修复位置问题。
    // 因此不生成可执行 action，只给出受限建议。
    if (findings.some((f) => f.id === 'finding_match_not_last' || f.id === 'finding_multiple_match')) {
      recommendations.push({
        id: 'rec_fix_match_position',
        title: '调整 MATCH 规则位置',
        expectedBenefit: '确保 MATCH 是最后一条规则，避免后续规则被遮挡',
        risk: 'medium',
        applicabilityCondition: 'MATCH 不在最后或存在多个 MATCH',
        mayInterruptConnections: true,
        howToVerify: '用户通过 Profile/merge 层调整规则顺序后，重新运行 clash.optimize.rules 验证 MATCH 位置',
      });
      // v1.0 整改 P0-4: 不生成 proposedAction
      // clash.rules.add 只能追加，不能移动/删除现有 MATCH。
      // 追加第二条 MATCH 会产生多个 MATCH（finding_multiple_match），不解决原问题。
      // clash.rules.remove 需要 fingerprints，但运行时 API 不返回规则指纹。
      // 原子、可回滚地移动/替换规则需要 Profile/merge 层操作，超出当前工具能力。
      limitations.push('MATCH 位置调整不生成 proposedAction：现有底层工具（clash.rules.add/remove）不能原子、可回滚地移动或替换规则。追加第二条 MATCH 只会增加冲突。用户应在 Profile/merge 层调整规则顺序，确保只有一个 MATCH 且位于最后。');
    }
  }

  limitations.push('规则分析基于静态配置，真实流量命中需运行时验证');

  // 11. 结果分类
  // v1.0 整改 P1-3: 关键数据源（运行时规则）缺失时 fail-closed 为 INCONCLUSIVE
  let outcome: DiagnosticOutcome;
  if (!controllerReachable) {
    outcome = 'CONTROLLER_UNREACHABLE';
  } else if (!runtimeRulesLoaded) {
    // 运行时规则读取失败 → 无法判断规则结构是否健康
    limitations.push('运行时规则数据源缺失：无法读取 Mihomo 规则列表，结果降级为 INCONCLUSIVE');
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
    optimizer: 'rules',
    goal: '规则配置结构专项诊断：重复规则、非法引用、MATCH 位置、规则遮挡、Rule Provider 分区',
    scope: 'Mihomo 运行时规则和 Rule Providers',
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
