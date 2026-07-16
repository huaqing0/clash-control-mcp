/**
 * v1.0-D 受控执行协议 — 定义 AI 使用 proposedActions 调用现有工具的统一执行流程。
 *
 * Per v2.3.1 §6 v1.0-D：
 *   1. 重新读取并验证 baselineFingerprint
 *   2. 向用户展示动作、风险、预计中断和回滚方式
 *   3. 按现有工具要求完成确认；不得复用旧 nonce
 *   4. 一次只执行一个可回滚动作，执行后立即运行验收探针
 *   5. 使用与修改前相同的目标、样本数和超时进行前后对比
 *   6. 结果只能归类为 IMPROVED、NO_MATERIAL_CHANGE、REGRESSED 或 INCONCLUSIVE
 *   7. 出现 DNS/Controller/Profile/TUN/系统代理/外网连通性退化时立即停止并回滚
 *   8. 全部动作结束后验证 desired/persisted/reported/GUI/observed 五态
 *
 * 安全边界：
 *   - 不增加"万能写入接口"
 *   - 每类写动作必须沿用底层工具的独立 capability gate
 *   - 不得用一个全局 optimizationWriteEnabled 一次性放开
 *   - 仅配置写入成功不得宣称优化成功
 *   - 本模块全程只读：只提供验证、对比和分类逻辑
 */

import { isDeepStrictEqual } from 'node:util';
import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type {
  BaselineFingerprint,
  DiagnosticOutcome,
  OptimizerReport,
  ProbeResult,
  ProposedAction,
} from './types.js';
import {
  areProxyGroupSelectionsEqual,
  collectBaselineFingerprint,
  isBaselineDrifted,
} from './baseline.js';

// ========================================
// 类型定义
// ========================================

/** 执行结果分类 */
export type ExecutionOutcome = 'IMPROVED' | 'NO_MATERIAL_CHANGE' | 'REGRESSED' | 'INCONCLUSIVE';

/** 基线验证结果 */
export interface BaselineVerificationResult {
  /** 基线是否匹配（未漂移） */
  matched: boolean;
  /** 漂移详情 */
  driftDetails: string[];
  /** 原始基线 */
  originalBaseline: BaselineFingerprint;
  /** 当前基线 */
  currentBaseline: BaselineFingerprint;
  /** 验证时间 */
  verifiedAt: string;
}

/** 单个探针的前后对比 */
export interface ProbeComparison {
  /** 探针稳定身份键（包含类别、目标和探针类型特有维度） */
  probeKey: string;
  /** 探针目标 */
  target: string;
  /** 探针类别 */
  category: string;
  /** 修改前是否存在 */
  beforePresent: boolean;
  /** 修改后是否存在 */
  afterPresent: boolean;
  /** 修改前是否成功（beforePresent=false 时为 false） */
  beforeSuccess: boolean;
  /** 修改后是否成功（afterPresent=false 时为 false） */
  afterSuccess: boolean;
  /** 修改前耗时（beforePresent=false 时为 0） */
  beforeDurationMs: number;
  /** 修改后耗时（afterPresent=false 时为 0） */
  afterDurationMs: number;
  /** 延迟变化（after - before，负值=更快=更好；任一缺失时为 null） */
  latencyDeltaMs: number | null;
  /** 状态变化 */
  statusChange:
    | 'newly_passing'
    | 'newly_failing'
    | 'unchanged'
    | 'faster'
    | 'slower'
    | 'both_failed'
    | 'before_only_missing'   // 修改前缺失，修改后存在
    | 'after_only_missing'    // 修改前存在，修改后缺失（关键退化风险）
    | 'both_missing';         // 两边都没有此探针（不应出现）
}

/** 集合差异信息（v1.0 整改 P0-5） */
export interface ProbeSetDifference {
  /** 修改前有但修改后缺失的探针键 */
  missingInAfter: string[];
  /** 修改后有但修改前缺失的探针键 */
  missingInBefore: string[];
  /** 两边都有的探针键 */
  commonKeys: string[];
}

/** 对比结果 */
export interface ComparisonResult {
  /** 总体结果分类 */
  outcome: ExecutionOutcome;
  /** 逐探针对比 */
  comparisons: ProbeComparison[];
  /** 集合差异（v1.0 整改 P0-5） */
  setDifference: ProbeSetDifference;
  /** 退化数量 */
  regressionCount: number;
  /** 改善数量 */
  improvementCount: number;
  /** 无变化数量 */
  unchangedCount: number;
  /** 是否检测到关键退化（DNS/Controller/Profile/TUN/系统代理/外网连通性） */
  criticalRegression: boolean;
  /** 退化详情 */
  regressionDetails: string[];
  /** 结果详情 */
  details: string;
  /** 对比时间 */
  comparedAt: string;
  /** 可比性结论（修改前后目标集合、样本数、超时或传输路径不一致时为 false） */
  comparable: boolean;
  /** 不可比原因（comparable=false 时填充） */
  incomparableReasons: string[];
}

/** 单态证据（v1.0 整改 P0-7: 必须带来源、采集时间、指纹/摘要） */
export interface StateEvidence {
  /** 是否已验证一致 */
  verified: boolean;
  /** 数据来源标识（如 'proposedAction.params', 'profile_inspect', 'mihomo_/configs', 'adapter_health', 'probe'） */
  source: string;
  /** 采集时间（ISO 8601） */
  collectedAt: string;
  /** 指纹/摘要（配置字段值的 hash 或摘要） */
  fingerprint?: string;
  /** 人类可读详情 */
  details: string;
}

/** 五态验证结果 */
export interface FiveStateVerification {
  /** desired: 预期配置（来自 proposedAction params） */
  desired: StateEvidence;
  /** persisted: 持久化文件内容（来自 profile inspect） */
  persisted: StateEvidence;
  /** reported: Mihomo 运行时配置（来自 /configs API） */
  reported: StateEvidence;
  /** GUI: Verge 内存状态（来自 Adapter，如可用） */
  gui: StateEvidence;
  /** observed: 实际网络行为（来自探针） */
  observed: StateEvidence;
  /** 总体一致性 — 只有五态全部 verified 且带有效证据时才为 true */
  allConsistent: boolean;
  /** v1.0 整改 P0-7: 明确这是 evidence summary，不是独立验证 */
  summaryType: 'evidence_summary';
  /** 缺失证据列表（allConsistent=false 时填充） */
  missingEvidence: string[];
}

/** 前置条件验证状态（v1.0 整改 P0-7: 禁止默认 true） */
export type PreconditionStatus = 'verified_met' | 'verified_not_met' | 'unverified';

/** 执行计划条目结构化校验结果（v1.0 整改 P0-7） */
export interface ActionValidation {
  /** action 引用的工具名是否在已注册工具列表中 */
  toolSchemaValid: boolean;
  /** 确认等级是否合法（'light' | 'strong'） */
  confirmationLevelValid: boolean;
  /** 是否有回滚方法 */
  rollbackMethodPresent: boolean;
  /** 是否有验收探针 */
  acceptanceProbePresent: boolean;
  /** capability gate 是否通过 */
  capabilityGate: boolean;
  /** 基线是否匹配 */
  baselineMatched: boolean;
}

/** 执行计划条目 */
export interface ExecutionPlanEntry {
  /** 对应的 proposedAction */
  action: ProposedAction;
  /** 该动作引用的工具的 capability 是否已启用 */
  capabilityEnabled: boolean;
  /** 前置条件验证状态（v1.0 整改 P0-7: 禁止默认 true，未验证时为 'unverified'） */
  preconditionsMet: PreconditionStatus;
  /** 是否可执行 */
  executable: boolean;
  /** 不可执行原因 */
  blockedReason?: string;
  /** v1.0 整改 P0-7: 结构化校验结果 */
  validation: ActionValidation;
}

/** 执行计划 */
export interface ExecutionPlan {
  /** 基线验证 */
  baselineVerification: BaselineVerificationResult;
  /** 计划条目 */
  entries: ExecutionPlanEntry[];
  /** 协议步骤说明 */
  protocol: string[];
  /** 是否可继续执行 */
  canProceed: boolean;
}

// ========================================
// 核心逻辑
// ========================================

/**
 * 步骤 1：重新读取并验证 baselineFingerprint。
 * 如果基线漂移，应重新诊断而非继续执行。
 *
 * 漂移检测覆盖所有关键字段（per v2.3.1 §6 v1.0-D）：
 *   - 活动 Profile UID、配置链指纹、运行模式、代理组选择（来自 isBaselineDrifted）
 *   - DNS/TUN/系统代理/端口摘要（v1.0-D 执行前额外检查，因为执行协议
 *     要求 DNS/Controller/Profile/TUN/系统代理退化时立即停止）
 */
export async function verifyBaseline(
  client: MihomoClient,
  detection: VergeDetectionResult,
  originalBaseline: BaselineFingerprint,
): Promise<BaselineVerificationResult> {
  const currentBaseline = await collectBaselineFingerprint(client, detection);
  const driftDetails: string[] = [];

  // 基础漂移检测（profile/mode/chain/groups）— 复用 v1.0-A/B/C 的同一函数
  const baseDrifted = isBaselineDrifted(originalBaseline, currentBaseline);

  if (baseDrifted) {
    if (originalBaseline.activeProfileUid !== currentBaseline.activeProfileUid) {
      driftDetails.push(`活动 Profile 变更: ${originalBaseline.activeProfileUid} → ${currentBaseline.activeProfileUid}`);
    }
    if (originalBaseline.configChainFingerprint !== currentBaseline.configChainFingerprint) {
      driftDetails.push(`配置链指纹变更: ${originalBaseline.configChainFingerprint} → ${currentBaseline.configChainFingerprint}`);
    }
    if (originalBaseline.runMode !== currentBaseline.runMode) {
      driftDetails.push(`运行模式变更: ${originalBaseline.runMode} → ${currentBaseline.runMode}`);
    }
    if (!areProxyGroupSelectionsEqual(
      originalBaseline.proxyGroupSelections,
      currentBaseline.proxyGroupSelections,
    )) {
      driftDetails.push('代理组选择已变更');
    }
  }

  // v1.0-D 额外检查：DNS/TUN/系统代理/端口（这些变化在执行协议中同样需要阻止继续）
  if (!isDeepStrictEqual(originalBaseline.dnsSummary, currentBaseline.dnsSummary)) {
    driftDetails.push('DNS 配置已变更');
  }
  if (!isDeepStrictEqual(originalBaseline.tunSummary, currentBaseline.tunSummary)) {
    driftDetails.push('TUN 配置已变更');
  }
  if (originalBaseline.systemProxyEnabled !== currentBaseline.systemProxyEnabled) {
    driftDetails.push(`系统代理变更: ${originalBaseline.systemProxyEnabled} → ${currentBaseline.systemProxyEnabled}`);
  }
  if (!isDeepStrictEqual(originalBaseline.portSummary, currentBaseline.portSummary)) {
    driftDetails.push('端口摘要已变更');
  }

  const drifted = baseDrifted || driftDetails.length > 0;

  return {
    matched: !drifted,
    driftDetails,
    originalBaseline,
    currentBaseline,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * 步骤 5-6：使用与修改前相同的目标、样本数和超时进行前后对比。
 * 结果只能归类为 IMPROVED、NO_MATERIAL_CHANGE、REGRESSED 或 INCONCLUSIVE。
 *
 * v1.0 整改 P0-5 关键规则：
 *   - 前后探针必须按稳定身份匹配（category + target），不能只按 target
 *   - 修改前成功而修改后缺失的关键探针必须阻止 IMPROVED
 *   - 修改前后目标集合不一致时不得做可比性结论
 *   - 修改后多出的探针必须明确分类，不能静默忽略
 *   - 只有完整可比集确有改善且无关键退化时才能返回 IMPROVED
 *   - 仅配置写入成功不得宣称优化成功
 */
export function compareProbes(
  beforeProbes: ProbeResult[],
  afterProbes: ProbeResult[],
): ComparisonResult {
  const comparisons: ProbeComparison[] = [];
  const regressionDetails: string[] = [];
  const incomparableReasons: string[] = [];

  // 同一 target 可能同时存在 A/AAAA、GET/HEAD 或不同语义标签的探针。
  // 这些维度属于身份而不是结果，必须进入稳定键，禁止 Map 静默覆盖。
  const probeKey = (p: ProbeResult): string =>
    `${p.category}::${p.target}`
    + `::label=${p.identityLabel ?? ''}`
    + `::qtype=${p.qtype ?? ''}`
    + `::method=${p.method ?? ''}`
    + `::sample=${p.sampleIndex ?? 1}`;

  const buildProbeMap = (probes: ProbeResult[], side: 'before' | 'after'): Map<string, ProbeResult> => {
    const map = new Map<string, ProbeResult>();
    for (const probe of probes) {
      const key = probeKey(probe);
      if (map.has(key)) {
        incomparableReasons.push(`${side} 存在重复探针身份: ${key}`);
        continue;
      }
      map.set(key, probe);
    }
    return map;
  };

  const beforeMap = buildProbeMap(beforeProbes, 'before');
  const afterMap = buildProbeMap(afterProbes, 'after');

  const beforeKeys = new Set(beforeMap.keys());
  const afterKeys = new Set(afterMap.keys());
  const allKeys = new Set([...beforeKeys, ...afterKeys]);
  const commonKeys = [...beforeKeys].filter((k) => afterKeys.has(k));
  const missingInAfter = [...beforeKeys].filter((k) => !afterKeys.has(k));
  const missingInBefore = [...afterKeys].filter((k) => !beforeKeys.has(k));

  const setDifference: ProbeSetDifference = {
    missingInAfter,
    missingInBefore,
    commonKeys,
  };

  // v1.0 整改 P0-5: 检查可比性
  // 修改前后目标集合不一致时不得做可比性结论
  let comparable = incomparableReasons.length === 0;
  if (missingInAfter.length > 0 || missingInBefore.length > 0) {
    // 集合不一致 — 仍可以对比共同探针，但必须标记不可比
    comparable = false;
    if (missingInAfter.length > 0) {
      incomparableReasons.push(`修改后缺失探针: ${missingInAfter.join(', ')}`);
    }
    if (missingInBefore.length > 0) {
      incomparableReasons.push(`修改后多出探针: ${missingInBefore.join(', ')}`);
    }
  }

  for (const key of allKeys) {
    const beforeProbe = beforeMap.get(key);
    const afterProbe = afterMap.get(key);
    const category = (beforeProbe ?? afterProbe)!.category;
    const target = (beforeProbe ?? afterProbe)!.target;

    if (beforeProbe && afterProbe) {
      if (beforeProbe.samples !== afterProbe.samples) {
        comparable = false;
        incomparableReasons.push(`探针 ${key} 样本数不一致: ${beforeProbe.samples} -> ${afterProbe.samples}`);
      }
      if (beforeProbe.timeoutMs !== afterProbe.timeoutMs) {
        comparable = false;
        incomparableReasons.push(`探针 ${key} 超时配置不一致`);
      }
      if (beforeProbe.transportPath !== afterProbe.transportPath) {
        comparable = false;
        incomparableReasons.push(`探针 ${key} 传输路径不一致`);
      }
      // 两边都有 — 正常对比
      const latencyDeltaMs = afterProbe.durationMs - beforeProbe.durationMs;
      let statusChange: ProbeComparison['statusChange'];

      if (!beforeProbe.success && afterProbe.success) {
        statusChange = 'newly_passing';
      } else if (beforeProbe.success && !afterProbe.success) {
        statusChange = 'newly_failing';
      } else if (!beforeProbe.success && !afterProbe.success) {
        statusChange = 'both_failed';
      } else {
        // 两者都成功 — 只有双方都包含至少 3 个样本时才比较延迟。
        // 单次 HTTP/TCP 请求很容易受 DNS/连接预热影响；真实影子验收已
        // 复现“配置未变但第二次请求更快”被误判为 IMPROVED 的假阳性。
        const latencyEvidenceSufficient = beforeProbe.samples >= 3 && afterProbe.samples >= 3;
        const significantImprovement = latencyEvidenceSufficient
          && latencyDeltaMs < -100
          && latencyDeltaMs < -(beforeProbe.durationMs * 0.2);
        const significantRegression = latencyEvidenceSufficient
          && latencyDeltaMs > 100
          && latencyDeltaMs > (beforeProbe.durationMs * 0.2);
        if (significantImprovement) {
          statusChange = 'faster';
        } else if (significantRegression) {
          statusChange = 'slower';
        } else {
          statusChange = 'unchanged';
        }
      }

      comparisons.push({
        probeKey: key,
        target,
        category,
        beforePresent: true,
        afterPresent: true,
        beforeSuccess: beforeProbe.success,
        afterSuccess: afterProbe.success,
        beforeDurationMs: beforeProbe.durationMs,
        afterDurationMs: afterProbe.durationMs,
        latencyDeltaMs,
        statusChange,
      });

      if (statusChange === 'newly_failing') {
        regressionDetails.push(`探针 ${key} 从成功变为失败`);
      } else if (statusChange === 'slower') {
        regressionDetails.push(`探针 ${key} 延迟显著增加: ${beforeProbe.durationMs}ms → ${afterProbe.durationMs}ms`);
      }
    } else if (beforeProbe && !afterProbe) {
      // v1.0 整改 P0-5: 修改前存在但修改后缺失
      // 如果修改前成功，这是关键退化（缺失探针不能当作改善）
      const statusChange: ProbeComparison['statusChange'] = 'after_only_missing';
      comparisons.push({
        probeKey: key,
        target,
        category,
        beforePresent: true,
        afterPresent: false,
        beforeSuccess: beforeProbe.success,
        afterSuccess: false,
        beforeDurationMs: beforeProbe.durationMs,
        afterDurationMs: 0,
        latencyDeltaMs: null,
        statusChange,
      });
      if (beforeProbe.success) {
        // 修改前成功但修改后缺失 — 关键退化
        regressionDetails.push(`探针 ${key} 修改前成功但修改后缺失 — 必须阻止 IMPROVED 并触发回滚`);
      } else {
        regressionDetails.push(`探针 ${key} 修改前失败且修改后缺失 — 无法证明改善`);
      }
    } else if (!beforeProbe && afterProbe) {
      // v1.0 整改 P0-5: 修改前缺失但修改后存在
      comparisons.push({
        probeKey: key,
        target,
        category,
        beforePresent: false,
        afterPresent: true,
        beforeSuccess: false,
        afterSuccess: afterProbe.success,
        beforeDurationMs: 0,
        afterDurationMs: afterProbe.durationMs,
        latencyDeltaMs: null,
        statusChange: 'before_only_missing',
      });
      // 修改后多出的探针不能单独证明改善（无修改前基线）
    }
  }

  const regressionCount = comparisons.filter((c) =>
    c.statusChange === 'newly_failing' || c.statusChange === 'slower' || c.statusChange === 'after_only_missing'
  ).length;
  const improvementCount = comparisons.filter((c) =>
    c.statusChange === 'newly_passing' || c.statusChange === 'faster'
  ).length;
  const unchangedCount = comparisons.filter((c) => c.statusChange === 'unchanged').length;

  // v1.0 整改 P0-5: 关键退化检测
  // 1. DNS/HTTP/TCP 探针 newly_failing
  // 2. 修改前成功但修改后缺失的关键探针（DNS/HTTP/TCP）
  const criticalRegression = comparisons.some((c) => {
    if (c.statusChange === 'newly_failing' &&
        (c.category === 'dns' || c.category === 'http' || c.category === 'tcp')) {
      return true;
    }
    // 修改前成功但修改后缺失的关键探针
    if (c.statusChange === 'after_only_missing' && c.beforeSuccess &&
        (c.category === 'dns' || c.category === 'http' || c.category === 'tcp')) {
      return true;
    }
    return false;
  });

  // v1.0 整改 P0-5: 结果分类
  // - 任何关键退化 → REGRESSED
  // - 集合不可比且有修改前成功但修改后缺失 → REGRESSED 或 INCONCLUSIVE
  // - 只有完整可比集确有改善且无关键退化时才能返回 IMPROVED
  let outcome: ExecutionOutcome;
  if (criticalRegression) {
    outcome = 'REGRESSED';
  } else if (comparisons.length === 0) {
    outcome = 'INCONCLUSIVE';
  } else if (!comparable) {
    // 不可比集合不能证明改善或整体退化；关键退化已在上方优先归类。
    outcome = 'INCONCLUSIVE';
  } else if (comparisons.every((c) => c.statusChange === 'both_failed')) {
    outcome = 'INCONCLUSIVE';
  } else if (regressionCount > improvementCount) {
    outcome = 'REGRESSED';
  } else if (improvementCount > 0 && regressionCount === 0) {
    outcome = 'IMPROVED';
  } else if (improvementCount > 0 && regressionCount > 0) {
    // 混合结果 — 有关键退化已在上面处理，这里是非关键混合
    outcome = 'NO_MATERIAL_CHANGE';
  } else {
    outcome = 'NO_MATERIAL_CHANGE';
  }

  const details = buildComparisonDetails(comparisons, outcome, setDifference, comparable, incomparableReasons);

  return {
    outcome,
    comparisons,
    setDifference,
    regressionCount,
    improvementCount,
    unchangedCount,
    criticalRegression,
    regressionDetails,
    details,
    comparedAt: new Date().toISOString(),
    comparable,
    incomparableReasons,
  };
}

/**
 * 步骤 8：五态验证框架（v1.0 整改 P0-7: 必须带来源、采集时间、指纹/摘要和实际证据）。
 *
 * desired: 预期配置（来自 proposedAction params）
 * persisted: 持久化文件内容（来自 profile inspect）
 * reported: Mihomo 运行时配置（来自 /configs API）
 * GUI: Verge 内存状态（来自 Adapter，如可用）
 * observed: 实际网络行为（来自探针）
 *
 * v1.0 整改 P0-7 #4:
 *   - 五态结果必须带来源、采集时间、指纹/摘要和实际证据
 *   - 若该函数只做汇总，应明确命名为 evidence summary
 *   - 任何缺失证据都不能得到 allConsistent=true
 *
 * 注意：本函数只提供验证框架。实际的状态读取由调用方完成，
 * 因为不同动作（DNS/规则/代理组）需要检查不同的配置字段。
 * 调用方必须提供结构化证据，不能只提供布尔值。
 */
export function buildFiveStateVerification(opts: {
  desired: StateEvidence;
  persisted: StateEvidence;
  reported: StateEvidence;
  gui: StateEvidence;
  observed: StateEvidence;
}): FiveStateVerification {
  const states: Array<{ name: string; evidence: StateEvidence }> = [
    { name: 'desired', evidence: opts.desired },
    { name: 'persisted', evidence: opts.persisted },
    { name: 'reported', evidence: opts.reported },
    { name: 'gui', evidence: opts.gui },
    { name: 'observed', evidence: opts.observed },
  ];

  // v1.0 整改 P0-7: 任何缺失证据都不能得到 allConsistent=true
  // 缺失证据 = 未验证、无来源、无采集时间、无指纹或状态彼此不一致。
  const missingEvidence: string[] = [];
  const timestamps: number[] = [];
  for (const state of states) {
    if (!state.evidence.verified) {
      missingEvidence.push(`${state.name}: verified=false`);
    }
    if (!state.evidence.source || state.evidence.source.trim() === '') {
      missingEvidence.push(`${state.name}: 缺少来源标识`);
    }
    if (!state.evidence.collectedAt || state.evidence.collectedAt.trim() === '') {
      missingEvidence.push(`${state.name}: 缺少采集时间`);
    } else {
      const timestamp = Date.parse(state.evidence.collectedAt);
      if (!Number.isFinite(timestamp)) {
        missingEvidence.push(`${state.name}: 采集时间无效`);
      } else {
        timestamps.push(timestamp);
      }
    }
    if (!state.evidence.fingerprint || state.evidence.fingerprint.trim() === '') {
      missingEvidence.push(`${state.name}: 缺少状态指纹`);
    }
    if (!state.evidence.details || state.evidence.details.trim() === '') {
      missingEvidence.push(`${state.name}: 缺少证据摘要`);
    }
  }

  const fingerprints = new Set(states.map((state) => state.evidence.fingerprint).filter(Boolean));
  if (fingerprints.size > 1) {
    missingEvidence.push('五态指纹不一致');
  }
  if (timestamps.length === states.length) {
    const evidenceSkewMs = Math.max(...timestamps) - Math.min(...timestamps);
    if (evidenceSkewMs > 5 * 60_000) {
      missingEvidence.push(`五态证据采集时间跨度过大: ${evidenceSkewMs}ms`);
    }
  }

  const allConsistent = missingEvidence.length === 0;

  return {
    desired: opts.desired,
    persisted: opts.persisted,
    reported: opts.reported,
    gui: opts.gui,
    observed: opts.observed,
    allConsistent,
    summaryType: 'evidence_summary',
    missingEvidence,
  };
}

/**
 * 已注册的底层工具列表（v1.0 整改 P0-7: 用于 action schema 校验）。
 * 只有这些工具可以被 proposedAction 引用。
 */
type ActionSchema = {
  confirmationLevel: 'light' | 'strong';
  validateParams: (params: Record<string, unknown>) => boolean;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const isNonEmptyString = (value: unknown): value is string =>
  typeof value === 'string' && value.trim().length > 0;
const isBooleanValue = (params: Record<string, unknown>): boolean => typeof params.value === 'boolean';
const isPatch = (params: Record<string, unknown>): boolean => isRecord(params.patch) && Object.keys(params.patch).length > 0;
const isSection = (value: unknown): boolean => value === 'prepend' || value === 'append' || value === 'delete';
const stringsBetweenOneAndHundred = (value: unknown): boolean =>
  Array.isArray(value) && value.length > 0 && value.length <= 100 && value.every(isNonEmptyString);

const ACTION_SCHEMAS: Record<string, ActionSchema> = {
  'clash.rules.add': {
    confirmationLevel: 'light',
    validateParams: (params) => isSection(params.section) && stringsBetweenOneAndHundred(params.rules),
  },
  'clash.rules.remove': {
    confirmationLevel: 'light',
    validateParams: (params) => isSection(params.section) && stringsBetweenOneAndHundred(params.ruleFingerprints),
  },
  'clash.merge.update': { confirmationLevel: 'light', validateParams: isPatch },
  'clash.override.update': { confirmationLevel: 'light', validateParams: isPatch },
  'clash.profiles.update_metadata': {
    confirmationLevel: 'light',
    validateParams: (params) => isNonEmptyString(params.uid) && isPatch(params),
  },
  'clash.profiles.refresh': {
    confirmationLevel: 'light',
    validateParams: (params) => isNonEmptyString(params.uid),
  },
  'clash.profiles.activate': {
    confirmationLevel: 'strong',
    validateParams: (params) => isNonEmptyString(params.uid),
  },
  'clash.verge.configure_dns_override': { confirmationLevel: 'strong', validateParams: isPatch },
  'clash.verge.configure_tun': { confirmationLevel: 'strong', validateParams: isPatch },
  'clash.verge.configure_ports': {
    confirmationLevel: 'strong',
    validateParams: (params) => Number.isInteger(params.value) && Number(params.value) >= 0 && Number(params.value) <= 65_535,
  },
  'clash.verge.configure_lan_access': { confirmationLevel: 'strong', validateParams: isBooleanValue },
  'clash.verge.set_unified_delay': { confirmationLevel: 'light', validateParams: isBooleanValue },
  'clash.verge.set_log_level': {
    confirmationLevel: 'light',
    validateParams: (params) => ['debug', 'info', 'warning', 'error', 'silent'].includes(String(params.value)),
  },
  'clash.verge.set_ipv6': { confirmationLevel: 'light', validateParams: isBooleanValue },
  'clash.verge.set_auto_close_connection': { confirmationLevel: 'light', validateParams: isBooleanValue },
};

/**
 * 构建执行计划：验证基线并检查每个 proposedAction 的可执行性。
 *
 * v1.0 整改 P0-7:
 *   - 未验证的前置条件必须是 UNKNOWN/UNVERIFIED 并使 action 不可执行，禁止默认 true
 *   - execution plan 必须对 action schema、确认等级、capability、基线、回滚方法、验收探针逐项结构化校验
 *   - capability 映射必须与底层工具真实 owner 和写入路径一致
 *
 * Per v2.3.1 §6 v1.0-D：
 *   - 每类写动作必须沿用底层工具的独立 capability gate
 *   - 不得用一个全局 optimizationWriteEnabled 一次性放开
 *
 * @param preconditionVerifier 可选的前置条件验证器。
 *   如果未提供，所有前置条件默认为 'unverified'，action 不可执行。
 *   调用方可以在实际执行前提供验证器来确认前置条件。
 */
export function buildExecutionPlan(
  baselineVerification: BaselineVerificationResult,
  actions: ProposedAction[],
  capabilityChecker: (toolName: string) => boolean,
  preconditionVerifier?: (action: ProposedAction) => PreconditionStatus,
): ExecutionPlan {
  const entries: ExecutionPlanEntry[] = actions.map((action) => {
    const capabilityEnabled = capabilityChecker(action.tool);
    const actionSchema = ACTION_SCHEMAS[action.tool];

    // v1.0 整改 P0-7 #1: 未验证的前置条件必须是 UNKNOWN/UNVERIFIED，禁止默认 true
    // 如果调用方未提供前置条件验证器，则前置条件状态为 'unverified'，使 action 不可执行。
    // 实际前置条件验证由 AI 在执行时通过底层工具完成。
    const preconditionsMet: PreconditionStatus = preconditionVerifier
      ? preconditionVerifier(action)
      : 'unverified';

    // v1.0 整改 P0-7 #2: 结构化校验
    const validation: ActionValidation = {
      toolSchemaValid: !!actionSchema && actionSchema.validateParams(action.params),
      confirmationLevelValid: !!actionSchema && action.confirmationLevel === actionSchema.confirmationLevel,
      rollbackMethodPresent: !!action.rollbackMethod && action.rollbackMethod.trim().length > 0,
      acceptanceProbePresent: !!action.acceptanceProbe && action.acceptanceProbe.trim().length > 0,
      capabilityGate: capabilityEnabled,
      baselineMatched: baselineVerification.matched,
    };

    // v1.0 整改 P0-7: 可执行条件 — 所有校验项必须通过，且前置条件必须是 verified_met
    let executable = false;
    let blockedReason: string | undefined;

    if (!baselineVerification.matched) {
      executable = false;
      blockedReason = '基线已漂移，需重新诊断';
    } else if (!validation.toolSchemaValid) {
      executable = false;
      blockedReason = actionSchema
        ? `proposedAction.params 不符合工具 ${action.tool} 的底层 schema`
        : `工具 ${action.tool} 不在已注册工具列表中`;
    } else if (!validation.confirmationLevelValid) {
      executable = false;
      blockedReason = `确认等级 ${action.confirmationLevel} 与底层工具要求不一致`;
    } else if (!validation.rollbackMethodPresent) {
      executable = false;
      blockedReason = '缺少回滚方法';
    } else if (!validation.acceptanceProbePresent) {
      executable = false;
      blockedReason = '缺少验收探针';
    } else if (!capabilityEnabled) {
      executable = false;
      blockedReason = `工具 ${action.tool} 的 capability 未启用`;
    } else if (preconditionsMet === 'unverified') {
      // v1.0 整改 P0-7 #1: 未验证的前置条件使 action 不可执行
      executable = false;
      blockedReason = '前置条件状态为 unverified（需在执行前由 AI 验证）';
    } else if (preconditionsMet === 'verified_not_met') {
      executable = false;
      blockedReason = '前置条件已验证未满足';
    } else {
      // preconditionsMet === 'verified_met'
      executable = true;
    }

    return { action, capabilityEnabled, preconditionsMet, executable, blockedReason, validation };
  });

  const canProceed = baselineVerification.matched && entries.some((e) => e.executable);

  const protocol = [
    '1. 重新读取并验证 baselineFingerprint',
    '2. 向用户展示动作、风险、预计中断和回滚方式',
    '3. 按现有工具要求完成轻确认或强确认；不得复用旧 nonce',
    '4. 一次只执行一个可回滚动作，执行后立即运行该动作的验收探针',
    '5. 使用与修改前相同的目标、样本数和超时进行前后对比',
    '6. 结果归类为 IMPROVED、NO_MATERIAL_CHANGE、REGRESSED 或 INCONCLUSIVE',
    '7. 出现 DNS/Controller/Profile/TUN/系统代理/外网连通性退化时立即停止并回滚',
    '8. 全部动作结束后验证 desired/persisted/reported/GUI/observed 五态',
  ];

  return {
    baselineVerification,
    entries,
    protocol,
    canProceed,
  };
}

// ========================================
// 辅助函数
// ========================================

function buildComparisonDetails(
  comparisons: ProbeComparison[],
  outcome: ExecutionOutcome,
  setDifference: ProbeSetDifference,
  comparable: boolean,
  incomparableReasons: string[],
): string {
  const parts: string[] = [];
  parts.push(`结果分类: ${outcome}`);

  // v1.0 整改 P0-5: 可比性结论必须在 details 中显式说明
  if (!comparable) {
    parts.push(`可比性: 不可比`);
    for (const reason of incomparableReasons) {
      parts.push(`不可比原因: ${reason}`);
    }
    if (setDifference.missingInAfter.length > 0) {
      parts.push(`修改后缺失探针键: ${setDifference.missingInAfter.join(', ')}`);
    }
    if (setDifference.missingInBefore.length > 0) {
      parts.push(`修改后新增探针键: ${setDifference.missingInBefore.join(', ')}`);
    }
    parts.push(`共同探针数: ${setDifference.commonKeys.length}`);
  } else {
    parts.push(`可比性: 可比（${setDifference.commonKeys.length} 个共同探针）`);
  }

  const newlyPassing = comparisons.filter((c) => c.statusChange === 'newly_passing');
  const newlyFailing = comparisons.filter((c) => c.statusChange === 'newly_failing');
  const faster = comparisons.filter((c) => c.statusChange === 'faster');
  const slower = comparisons.filter((c) => c.statusChange === 'slower');
  const unchanged = comparisons.filter((c) => c.statusChange === 'unchanged');
  const bothFailed = comparisons.filter((c) => c.statusChange === 'both_failed');
  const afterOnlyMissing = comparisons.filter((c) => c.statusChange === 'after_only_missing');
  const beforeOnlyMissing = comparisons.filter((c) => c.statusChange === 'before_only_missing');

  if (newlyPassing.length > 0) {
    parts.push(`新通过: ${newlyPassing.map((c) => c.target).join(', ')}`);
  }
  if (newlyFailing.length > 0) {
    parts.push(`新失败: ${newlyFailing.map((c) => c.target).join(', ')}`);
  }
  if (faster.length > 0) {
    parts.push(`延迟改善: ${faster.map((c) => `${c.target}(${c.latencyDeltaMs}ms)`).join(', ')}`);
  }
  if (slower.length > 0) {
    parts.push(`延迟退化: ${slower.map((c) => `${c.target}(+${c.latencyDeltaMs}ms)`).join(', ')}`);
  }
  if (unchanged.length > 0) {
    parts.push(`无变化: ${unchanged.length} 个探针`);
  }
  if (bothFailed.length > 0) {
    parts.push(`前后均失败: ${bothFailed.map((c) => c.target).join(', ')}`);
  }
  // v1.0 整改 P0-5: 修改前存在但修改后缺失的探针必须显式列出
  if (afterOnlyMissing.length > 0) {
    parts.push(`修改后缺失（关键风险）: ${afterOnlyMissing.map((c) => c.target).join(', ')}`);
  }
  if (beforeOnlyMissing.length > 0) {
    parts.push(`修改后新增（无基线，不能单独证明改善）: ${beforeOnlyMissing.map((c) => c.target).join(', ')}`);
  }

  return parts.join('; ');
}

// ========================================
// v1.0 整改 P1-4: 报告 ID 交叉引用验证
// ========================================

/** 交叉引用验证结果 */
export interface CrossReferenceValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

/**
 * v1.0 整改 P1-4: 验证报告中 facts/findings/recommendations/proposedActions 的 ID 交叉引用。
 *
 * 规则：
 *   1. 每条 finding 的 evidenceRefs 必须引用已存在的 fact.id 或 probe.id
 *   2. 每条 recommendation（noChangeRecommended 除外）应通过 relatedFindingIds 引用已存在的 finding
 *   3. 每条 proposedAction 应通过 relatedRecommendationId 引用已存在的 recommendation
 *   4. 每条 finding 应至少有一条 recommendation 引用它（否则 warning：有问题无处理说明）
 */
export function validateReportCrossReferences(report: {
  facts: Array<{ id: string }>;
  probes: Array<{ id: string }>;
  findings: Array<{ id: string; evidenceRefs: string[] }>;
  recommendations: Array<{ id: string; noChangeRecommended?: boolean; relatedFindingIds?: string[] }>;
  proposedActions: Array<{ id: string; relatedRecommendationId?: string }>;
}): CrossReferenceValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const factIds = new Set(report.facts.map((f) => f.id));
  const probeIds = new Set(report.probes.map((p) => p.id));
  const findingIds = new Set(report.findings.map((f) => f.id));
  const recommendationIds = new Set(report.recommendations.map((r) => r.id));

  // 1. 验证 finding.evidenceRefs
  for (const finding of report.findings) {
    if (!finding.evidenceRefs || finding.evidenceRefs.length === 0) {
      errors.push(`finding ${finding.id} 没有 evidenceRefs（必须引用至少一个 fact 或 probe）`);
      continue;
    }
    for (const ref of finding.evidenceRefs) {
      if (!factIds.has(ref) && !probeIds.has(ref)) {
        errors.push(`finding ${finding.id} 的 evidenceRef "${ref}" 不指向任何已存在的 fact 或 probe`);
      }
    }
  }

  // 2. 验证 recommendation.relatedFindingIds（noChangeRecommended 除外）
  for (const rec of report.recommendations) {
    if (rec.noChangeRecommended) continue;
    if (!rec.relatedFindingIds || rec.relatedFindingIds.length === 0) {
      warnings.push(`recommendation ${rec.id} 没有 relatedFindingIds（建议引用它所处理的 finding）`);
      continue;
    }
    for (const ref of rec.relatedFindingIds) {
      if (!findingIds.has(ref)) {
        errors.push(`recommendation ${rec.id} 的 relatedFindingId "${ref}" 不指向任何已存在的 finding`);
      }
    }
  }

  // 3. 验证 proposedAction.relatedRecommendationId
  for (const action of report.proposedActions) {
    if (!action.relatedRecommendationId) {
      warnings.push(`proposedAction ${action.id} 没有 relatedRecommendationId（建议引用它所实现的 recommendation）`);
      continue;
    }
    if (!recommendationIds.has(action.relatedRecommendationId)) {
      errors.push(`proposedAction ${action.id} 的 relatedRecommendationId "${action.relatedRecommendationId}" 不指向任何已存在的 recommendation`);
    }
  }

  // 4. 检查未被任何 recommendation 引用的 finding
  const referencedFindings = new Set<string>();
  for (const rec of report.recommendations) {
    if (rec.relatedFindingIds) {
      for (const ref of rec.relatedFindingIds) {
        referencedFindings.add(ref);
      }
    }
  }
  for (const finding of report.findings) {
    if (!referencedFindings.has(finding.id)) {
      warnings.push(`finding ${finding.id} 没有被任何 recommendation 引用（需在 limitations 中说明无安全自动建议）`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

/** Apply cross-reference validation to a production optimizer report. */
export function enforceReportCrossReferences<T extends OptimizerReport & { outcome: DiagnosticOutcome }>(report: T): T {
  const validation = validateReportCrossReferences(report);
  if (validation.errors.length > 0) {
    report.limitations.push(
      ...validation.errors.map((error) => `报告交叉引用错误: ${error}`),
    );
    report.outcome = 'INCONCLUSIVE';
  }
  if (validation.warnings.length > 0) {
    report.limitations.push(
      `报告交叉引用警告 ${validation.warnings.length} 项: ${validation.warnings.join('; ')}`,
    );
  }
  return report;
}
