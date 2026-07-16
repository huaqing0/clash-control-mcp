/**
 * v1.0 通用证据模型 — 所有 clash.optimize.* 工具共享的报告结构。
 *
 * Per v2.3.1 §6 v1.0 通用证据模型：
 *   - facts 只能包含已验证的事实，记录来源与采集时间
 *   - probes 必须记录测试目标类别、成功/失败、耗时、样本数和错误类型；敏感数据脱敏
 *   - findings 必须区分事实、推断和建议，至少包含 severity/confidence/evidenceRefs/applicability/potentialImpact
 *   - recommendations 必须说明预期收益、风险、适用条件、是否可能中断连接及如何验证
 *   - proposedActions 只引用现有底层工具及规范化参数，不直接执行
 *   - baselineFingerprint 至少绑定活动 Profile UID、配置链指纹、运行模式、关键代理组选择、
 *     DNS/TUN/系统代理/端口摘要和采集时间
 */

/** 报告 schema 版本 */
export const OPTIMIZER_REPORT_SCHEMA_VERSION = '1.0.0' as const;

/** 优化器名称 */
export type OptimizerName =
  | 'diagnose_network'
  | 'dns'
  | 'rules'
  | 'proxy_groups'
  | 'health_checks'
  | 'openai'
  | 'github'
  | 'youtube'
  | 'streaming';

/** 事实来源类别 */
export type FactSource =
  | 'mihomo_api'
  | 'verge_config'
  | 'profile_chain'
  | 'system_verifier'
  | 'os_network'
  | 'adapter_probe'
  | 'capabilities';

/** 事实：已从本机配置、Mihomo、Verge Adapter 或系统验证器读取的已验证数据 */
export interface Fact {
  id: string;
  category: string;
  source: FactSource;
  collectedAt: string; // ISO 8601
  value: unknown;
  description: string;
}

/** 探针结果 */
export interface ProbeResult {
  id: string;
  target: string;
  category: 'http' | 'dns' | 'tcp' | 'icmp' | 'tls';
  success: boolean;
  durationMs: number;
  samples: number;
  // v1.0 整改 P1-2: errorType 必须是互斥且稳定的枚举值，不使用模糊兜底
  errorType?: ProbeErrorType;
  errorMessage?: string;
  // 脱敏后的结果摘要
  resultSummary?: string;
  // v1.0 整改 P0-6: DNS 探针必须记录 qtype 以便按 (domain, qtype) 分组进行缓存分析
  // 非 DNS 探针为 undefined
  qtype?: 'A' | 'AAAA';
  // v1.0 整改 P0-6: 探针采样序号（同一 domain+qtype 的第几次查询），用于缓存对比
  // 默认为 1（单次查询）；缓存对比需要 sampleIndex=1 和 sampleIndex=2 的成对样本
  sampleIndex?: number;
  /** Stable caller-assigned label used to distinguish probes that share a target. */
  identityLabel?: string;
  /** HTTP method when the probe is HTTP based. */
  method?: 'GET' | 'HEAD';
  /** Effective per-item timeout used by the probe. */
  timeoutMs?: number;
  /** Evidence for the network path used by the probe. */
  transportPath?: ProbeTransportPath;
}

export type ProbeTransportPath =
  | 'explicit_mihomo_proxy'
  | 'system_proxy'
  | 'mihomo_tun'
  | 'direct'
  | 'unknown';

/**
 * v1.0 整改 P1-2: 探针错误类型 — 必须互斥且稳定，不使用模糊兜底掩盖真实层级。
 *
 * 每个探针失败必须归类到以下类型之一，不允许使用 'REQUEST_ERROR'、'HTTP_ERROR'、
 * 'CONNECT_ERROR'、'RESPONSE_ERROR' 等模糊类型：
 *   - BUDGET_EXHAUSTED: 总预算耗尽
 *   - CANCELLED: 探针被取消（与预算耗尽不同）
 *   - TIMEOUT: 单项超时
 *   - DNS_FAILURE: DNS 解析失败
 *   - TCP_FAILURE: TCP 连接失败（ECONNREFUSED, ECONNRESET 等）
 *   - TLS_FAILURE: TLS 握手失败（证书问题、SSL 错误等）
 *   - HTTP_NOT_MATCHED: 收到 HTTP 响应但不匹配成功条件
 */
export type ProbeErrorType =
  | 'BUDGET_EXHAUSTED'
  | 'CANCELLED'
  | 'TIMEOUT'
  | 'DNS_FAILURE'
  | 'TCP_FAILURE'
  | 'TLS_FAILURE'
  | 'HTTP_NOT_MATCHED';

/** 严重级别 */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** 置信度 */
export type Confidence = 'high' | 'medium' | 'low' | 'inconclusive';

/** 适用性 */
export type Applicability = 'always' | 'conditional' | 'not_applicable';

/** 发现：区分事实、推断和建议 */
export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  evidenceRefs: string[]; // 引用 fact.id 和 probe.id
  applicability: Applicability;
  potentialImpact: string;
  description: string;
}

/** 建议 */
export interface Recommendation {
  id: string;
  title: string;
  expectedBenefit: string;
  risk: string;
  applicabilityCondition: string;
  mayInterruptConnections: boolean;
  howToVerify: string;
  // 没有可证明问题时为 NO_CHANGE_RECOMMENDED
  noChangeRecommended?: boolean;
  // v1.0 整改 P1-4: 关联的 finding ID 列表（noChangeRecommended 时可省略）
  relatedFindingIds?: string[];
}

/** 确认等级 */
export type ConfirmationLevel = 'none' | 'light' | 'strong';

/** 风险级别 */
export type RiskLevel = 'none' | 'low' | 'medium' | 'high';

/** 提议动作：引用现有底层工具 */
export interface ProposedAction {
  id: string;
  tool: string; // 例如 "clash.verge.configure_dns_override"
  params: Record<string, unknown>;
  riskLevel: RiskLevel;
  confirmationLevel: ConfirmationLevel;
  preconditions: string[];
  rollbackMethod: string;
  acceptanceProbe: string; // 验收探针描述
  description: string;
  // v1.0 整改 P1-4: 关联的 recommendation ID（动作必须引用已有建议）
  relatedRecommendationId?: string;
}

/** 基线指纹 */
export interface BaselineFingerprint {
  activeProfileUid: string | null;
  configChainFingerprint: string | null;
  runMode: string | null;
  proxyGroupSelections: Array<{ group: string; selected: string }>;
  dnsSummary: {
    enabled: boolean;
    listen: string | null;
    ipv6: boolean;
    nameserverCount: number;
    fallbackCount: number;
  } | null;
  tunSummary: {
    enabled: boolean;
    stack: string | null;
    device: string | null;
  } | null;
  systemProxyEnabled: boolean | null;
  portSummary: {
    mixedPort: number | null;
    socksPort: number | null;
    redirPort: number | null;
  };
  collectedAt: string; // ISO 8601
}

/** 通用优化报告 */
export interface OptimizerReport {
  schemaVersion: typeof OPTIMIZER_REPORT_SCHEMA_VERSION;
  optimizer: OptimizerName;
  goal: string;
  scope: string;
  baselineFingerprint: BaselineFingerprint;
  facts: Fact[];
  probes: ProbeResult[];
  findings: Finding[];
  recommendations: Recommendation[];
  proposedActions: ProposedAction[];
  limitations: string[];
  startedAt: string; // ISO 8601
  finishedAt: string; // ISO 8601
}

/** 探针预算配置 */
export interface ProbeBudget {
  totalBudgetMs: number;
  perItemTimeoutMs: number;
  maxConcurrency: number;
  maxResponseBytes: number;
  remainingMs: number;
  probesExecuted: number;
  cancelled: boolean;
}

/** 预定义安全探针目标（禁止任意 URL 探测） */
export const SAFE_PROBE_TARGETS = {
  http_204: [
    { url: 'https://www.gstatic.com/generate_204', label: 'google_204' },
    { url: 'https://cp.cloudflare.com/generate_204', label: 'cloudflare_204' },
  ],
  // DNS 解析测试目标（仅域名，不含敏感信息）
  dns_resolution: [
    { domain: 'www.gstatic.com', label: 'google_dns' },
    { domain: 'cp.cloudflare.com', label: 'cloudflare_dns' },
  ],
} as const;

/** 诊断结果分类 */
export type DiagnosticOutcome =
  | 'HEALTHY'
  | 'ISSUES_FOUND'
  | 'INCONCLUSIVE'
  | 'CONTROLLER_UNREACHABLE'
  | 'ADAPTER_UNAVAILABLE'
  | 'PROBE_BUDGET_EXHAUSTED'
  | 'CANCELLED';
