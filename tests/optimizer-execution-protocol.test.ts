/**
 * Tests for v1.0-D: execution-protocol.ts
 *
 * 测试覆盖（per v2.3.1 §6 v1.0-D 验收标准 line 804）：
 *   - 一个实际改善场景 (IMPROVED)
 *   - 一个无明显变化场景 (NO_MATERIAL_CHANGE)
 *   - 一个退化自动回滚场景 (REGRESSED + criticalRegression)
 *   - 一个基线漂移拒绝场景 (verifyBaseline matched=false → buildExecutionPlan canProceed=false)
 *   - INCONCLUSIVE 场景
 *   - 五态验证框架
 *   - 执行计划 capability gate 独立检查（不得用全局 flag 一次性放开）
 *   - 显著改善/退化阈值（>20% 且 >100ms）
 *   - 关键退化检测（DNS/HTTP/TCP newly_failing）
 *   - 仅配置写入成功不得宣称优化成功
 */

// Mock node:child_process BEFORE importing modules that depend on it.
// This ensures detectSystemProxy() in baseline.ts returns a consistent value
// regardless of the test machine's actual system proxy state.
vi.mock('node:child_process', () => ({
  execFileSync: vi.fn(() => 'Enabled: No'),
  execSync: vi.fn(() => ''),
}));

import { describe, it, expect, vi } from 'vitest';
import {
  verifyBaseline,
  compareProbes,
  buildFiveStateVerification,
  buildExecutionPlan,
} from '../src/optimizer/execution-protocol.js';
import type { BaselineFingerprint, ProbeResult, ProposedAction } from '../src/optimizer/types.js';
import type { StateEvidence } from '../src/optimizer/execution-protocol.js';
import type { MihomoClient } from '../src/mihomo-client.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

// --- Helpers ---

/**
 * Creates a baseline that matches what collectBaselineFingerprint returns
 * when called with createMockClient({}) and createMockDetection().
 *
 * Key: configChainFingerprint=null (inspectChain fails on /tmp/test),
 *      dnsSummary=null (no dns key in mock config by default),
 *      tunSummary={enabled:false,...} (default when no tun key),
 *      systemProxyEnabled=false (mocked execFileSync returns 'Enabled: No').
 */
function createMatchingBaseline(): BaselineFingerprint {
  return {
    activeProfileUid: 'profile-uid-1234',
    configChainFingerprint: null,
    runMode: 'rule',
    proxyGroupSelections: [
      { group: 'GLOBAL', selected: 'Node-A' },
      { group: 'Auto', selected: 'Node-B' },
    ],
    dnsSummary: null,
    tunSummary: { enabled: false, stack: null, device: null },
    systemProxyEnabled: false,
    portSummary: { mixedPort: 7890, socksPort: null, redirPort: null },
    collectedAt: '2026-07-13T00:00:00.000Z',
  };
}

function createProbe(opts: Partial<ProbeResult>): ProbeResult {
  return {
    id: opts.id ?? 'probe-1',
    target: opts.target ?? 'https://example.com',
    category: opts.category ?? 'http',
    success: opts.success ?? true,
    durationMs: opts.durationMs ?? 100,
    samples: opts.samples ?? 1,
    errorType: opts.errorType,
    errorMessage: opts.errorMessage,
    resultSummary: opts.resultSummary,
    qtype: opts.qtype,
    sampleIndex: opts.sampleIndex,
    identityLabel: opts.identityLabel,
    method: opts.method,
    timeoutMs: opts.timeoutMs,
    transportPath: opts.transportPath,
  };
}

function defaultParamsForTool(tool: string): Record<string, unknown> {
  switch (tool) {
    case 'clash.rules.add': return { section: 'prepend', rules: ['DOMAIN-SUFFIX,example.com,Proxy'] };
    case 'clash.rules.remove': return { section: 'prepend', ruleFingerprints: ['fingerprint-1'] };
    case 'clash.merge.update':
    case 'clash.override.update': return { patch: { rules: [] } };
    case 'clash.profiles.update_metadata': return { uid: 'profile-1', patch: { name: 'Profile' } };
    case 'clash.profiles.refresh':
    case 'clash.profiles.activate': return { uid: 'profile-1' };
    case 'clash.verge.configure_dns_override': return { patch: { listen: '127.0.0.1:53' } };
    case 'clash.verge.configure_tun': return { patch: { enable: true } };
    case 'clash.verge.configure_ports': return { value: 7890 };
    case 'clash.verge.configure_lan_access':
    case 'clash.verge.set_unified_delay':
    case 'clash.verge.set_ipv6':
    case 'clash.verge.set_auto_close_connection': return { value: true };
    case 'clash.verge.set_log_level': return { value: 'info' };
    default: return {};
  }
}

function createAction(opts: Partial<ProposedAction> = {}): ProposedAction {
  const tool = opts.tool ?? 'clash.rules.add';
  return {
    id: opts.id ?? 'action-1',
    tool,
    params: opts.params ?? defaultParamsForTool(tool),
    riskLevel: opts.riskLevel ?? 'low',
    confirmationLevel: opts.confirmationLevel ?? 'light',
    preconditions: opts.preconditions ?? ['Controller 可达'],
    rollbackMethod: opts.rollbackMethod ?? 'clash.rules.remove',
    acceptanceProbe: opts.acceptanceProbe ?? 'https://example.com',
    description: opts.description ?? 'Add domain rule',
  };
}

// v1.0 整改 P0-7: StateEvidence helper
function createEvidence(opts: Partial<StateEvidence> = {}): StateEvidence {
  return {
    verified: opts.verified ?? true,
    source: opts.source ?? 'test_source',
    collectedAt: opts.collectedAt ?? '2026-07-13T00:00:00.000Z',
    fingerprint: opts.fingerprint ?? 'test_fingerprint',
    details: opts.details ?? 'ok',
  };
}

function createMockClient(opts: {
  reachable?: boolean;
  mode?: string;
  mixedPort?: number;
  dnsEnabled?: boolean;
  dnsListen?: string;
  tunEnabled?: boolean;
  proxyGroups?: Array<{ name: string; type: string; now?: string }>;
}): MihomoClient {
  const reachable = opts.reachable ?? true;
  const config: Record<string, unknown> = {
    mode: opts.mode ?? 'rule',
    'mixed-port': opts.mixedPort ?? 7890,
  };
  if (opts.dnsEnabled !== undefined) {
    config.dns = {
      enable: opts.dnsEnabled,
      listen: opts.dnsListen ?? '127.0.0.1:1053',
      ipv6: false,
      nameserver: ['https://223.5.5.5/dns-query'],
      fallback: [],
    };
  }
  if (opts.tunEnabled !== undefined) {
    config.tun = { enable: opts.tunEnabled, stack: 'system', device: 'utun8' };
  }
  const proxies: Record<string, { name: string; type: string; now?: string }> = {};
  for (const g of opts.proxyGroups ?? [
    { name: 'GLOBAL', type: 'Selector', now: 'Node-A' },
    { name: 'Auto', type: 'URLTest', now: 'Node-B' },
  ]) {
    proxies[g.name] = g;
  }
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
      return { proxies } as never;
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
    profilesYaml: {
      current: 'profile-uid-1234',
      items: [{ uid: 'profile-uid-1234', type: 'remote', name: 'Test', file: 'test.yaml' }],
    },
    activeProfile: { uid: 'profile-uid-1234', type: 'remote', name: 'Test', file: 'test.yaml' },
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
// verifyBaseline tests
// =====================

describe('v1.0-D: verifyBaseline', () => {
  it('returns matched=true when baseline is unchanged', async () => {
    const original = createMatchingBaseline();
    const client = createMockClient({});
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(true);
    expect(result.driftDetails).toHaveLength(0);
    expect(result.verifiedAt).toBeTruthy();
  });

  it('ignores object key order and proxy-group order when values are unchanged', async () => {
    const original = createMatchingBaseline();
    original.proxyGroupSelections = [
      { group: 'Auto', selected: 'Node-B' },
      { group: 'GLOBAL', selected: 'Node-A' },
    ];
    original.dnsSummary = {
      fallbackCount: 0,
      nameserverCount: 1,
      ipv6: false,
      listen: '127.0.0.1:1053',
      enabled: true,
    };
    original.tunSummary = {
      device: 'utun8',
      stack: 'system',
      enabled: true,
    };
    original.portSummary = {
      redirPort: null,
      socksPort: null,
      mixedPort: 7890,
    };

    const client = createMockClient({ dnsEnabled: true, tunEnabled: true });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(true);
    expect(result.driftDetails).toHaveLength(0);
  });

  it('returns matched=false when active Profile UID changed (baseline drift)', async () => {
    const original = createMatchingBaseline();
    original.activeProfileUid = 'old-profile';
    const client = createMockClient({});
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('活动 Profile 变更'))).toBe(true);
    expect(result.driftDetails.some((d) => d.includes('old-profile'))).toBe(true);
  });

  it('does not report proxy-group drift when only group order changed', async () => {
    const original = createMatchingBaseline();
    original.activeProfileUid = 'old-profile';
    original.proxyGroupSelections.reverse();

    const client = createMockClient({});
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('活动 Profile 变更'))).toBe(true);
    expect(result.driftDetails.some((d) => d.includes('代理组选择已变更'))).toBe(false);
  });

  it('returns matched=false when run mode changed', async () => {
    const original = createMatchingBaseline();
    original.runMode = 'global';
    const client = createMockClient({ mode: 'rule' });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('运行模式变更'))).toBe(true);
  });

  it('returns matched=false when DNS config changed (v1.0-D extra check)', async () => {
    const original = createMatchingBaseline();
    // Original has dnsSummary=null; current will have DNS enabled
    const client = createMockClient({ dnsEnabled: true, dnsListen: '0.0.0.0:1053' });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('DNS 配置已变更'))).toBe(true);
  });

  it('returns matched=false when TUN config changed (v1.0-D extra check)', async () => {
    const original = createMatchingBaseline();
    // Original has tunSummary={enabled:false}; current will have TUN enabled
    const client = createMockClient({ tunEnabled: true });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('TUN 配置已变更'))).toBe(true);
  });

  it('returns matched=false when port summary changed (v1.0-D extra check)', async () => {
    const original = createMatchingBaseline();
    const client = createMockClient({ mixedPort: 7891 });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('端口摘要已变更'))).toBe(true);
  });

  it('returns matched=false when proxy group selections changed', async () => {
    const original = createMatchingBaseline();
    original.proxyGroupSelections = [{ group: 'GLOBAL', selected: 'Node-A' }];
    const client = createMockClient({
      proxyGroups: [{ name: 'GLOBAL', type: 'Selector', now: 'Node-C' }],
    });
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.matched).toBe(false);
    expect(result.driftDetails.some((d) => d.includes('代理组选择已变更'))).toBe(true);
  });

  it('preserves original and current baselines in result', async () => {
    const original = createMatchingBaseline();
    const client = createMockClient({});
    const detection = createMockDetection();
    const result = await verifyBaseline(client, detection, original);

    expect(result.originalBaseline).toBe(original);
    expect(result.currentBaseline).toBeDefined();
    expect(result.currentBaseline.activeProfileUid).toBe('profile-uid-1234');
  });
});

// =====================
// compareProbes tests
// =====================

describe('v1.0-D: compareProbes', () => {
  it('classifies as IMPROVED when a probe goes from failing to passing', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://example.com', category: 'http', success: false, durationMs: 5000 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://example.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('IMPROVED');
    expect(result.improvementCount).toBe(1);
    expect(result.regressionCount).toBe(0);
    expect(result.comparisons[0].statusChange).toBe('newly_passing');
  });

  it('classifies as NO_MATERIAL_CHANGE when probes are unchanged', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
      createProbe({ id: 'p2', target: 'dns:test.com', category: 'dns', success: true, durationMs: 10 }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'https://a.com', category: 'http', success: true, durationMs: 210 }),
      createProbe({ id: 'p4', target: 'dns:test.com', category: 'dns', success: true, durationMs: 12 }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('NO_MATERIAL_CHANGE');
    expect(result.unchangedCount).toBe(2);
    expect(result.improvementCount).toBe(0);
    expect(result.regressionCount).toBe(0);
    expect(result.criticalRegression).toBe(false);
  });

  it('classifies as REGRESSED when an HTTP probe goes from passing to failing (critical regression)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://example.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://example.com', category: 'http', success: false, durationMs: 5000, errorType: 'ECONNREFUSED' }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('REGRESSED');
    expect(result.regressionCount).toBe(1);
    expect(result.criticalRegression).toBe(true);
    expect(result.comparisons[0].statusChange).toBe('newly_failing');
    expect(result.regressionDetails.some((d) => d.includes('从成功变为失败'))).toBe(true);
  });

  it('classifies as REGRESSED when a DNS probe goes from passing to failing (critical regression)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'dns:example.com', category: 'dns', success: true, durationMs: 10 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'dns:example.com', category: 'dns', success: false, durationMs: 5000, errorType: 'ENOTFOUND' }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('REGRESSED');
    expect(result.criticalRegression).toBe(true);
  });

  it('classifies as REGRESSED when a TCP probe goes from passing to failing (critical regression)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'tcp:example.com:443', category: 'tcp', success: true, durationMs: 50 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'tcp:example.com:443', category: 'tcp', success: false, durationMs: 5000, errorType: 'ECONNREFUSED' }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('REGRESSED');
    expect(result.criticalRegression).toBe(true);
  });

  it('classifies as INCONCLUSIVE when all probes fail both before and after', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.comparisons[0].statusChange).toBe('both_failed');
  });

  it('classifies as INCONCLUSIVE when no probes are provided', () => {
    const result = compareProbes([], []);

    expect(result.outcome).toBe('INCONCLUSIVE');
    expect(result.comparisons).toHaveLength(0);
  });

  it('v1.0 整改 P0-5: classifies as REGRESSED with criticalRegression when before HTTP success and after probe is missing', () => {
    // Real-world P0-5 scenario: before HTTP success, after only submitted DNS success, missing HTTP probe.
    // Old implementation misclassified the missing HTTP as both_failed and returned IMPROVED.
    // New implementation must:
    //   - Mark the missing probe as after_only_missing
    //   - Set criticalRegression=true (HTTP is a critical category)
    //   - Return REGRESSED (or fail-closed INCONCLUSIVE), never IMPROVED
    const before = [
      createProbe({ id: 'p1', target: 'https://missing.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after: ProbeResult[] = [];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('REGRESSED');
    expect(result.criticalRegression).toBe(true);
    expect(result.comparisons[0].statusChange).toBe('after_only_missing');
    expect(result.comparisons[0].beforePresent).toBe(true);
    expect(result.comparisons[0].afterPresent).toBe(false);
    expect(result.comparisons[0].beforeSuccess).toBe(true);
    expect(result.regressionDetails.some((d) => d.includes('修改前成功但修改后缺失'))).toBe(true);
    // 必须报告集合差异
    expect(result.setDifference.missingInAfter.some((key) => key.startsWith('http::https://missing.com::'))).toBe(true);
    expect(result.comparable).toBe(false);
    expect(result.incomparableReasons.length).toBeGreaterThan(0);
  });

  it('v1.0 整改 P0-5: same target A and AAAA queries keep independent identities', () => {
    const before = [
      createProbe({ id: 'p1', target: 'example.com', category: 'dns', success: true, durationMs: 50, qtype: 'A' }),
      createProbe({ id: 'p2', target: 'example.com', category: 'dns', success: false, durationMs: 5000, qtype: 'AAAA' }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'example.com', category: 'dns', success: false, durationMs: 5000, qtype: 'A' }),
      createProbe({ id: 'p4', target: 'example.com', category: 'dns', success: true, durationMs: 50, qtype: 'AAAA' }),
    ];
    const result = compareProbes(before, after);

    // A: success → fail = newly_failing (critical regression for dns category)
    // AAAA: fail → success = newly_passing
    // Mixed result with critical regression → REGRESSED
    expect(result.outcome).toBe('REGRESSED');
    expect(result.criticalRegression).toBe(true);
    expect(result.comparisons).toHaveLength(2);
    const aComparison = result.comparisons.find((c) => c.probeKey.includes('qtype=A::'));
    const aaaaComparison = result.comparisons.find((c) => c.probeKey.includes('qtype=AAAA::'));
    expect(aComparison?.statusChange).toBe('newly_failing');
    expect(aaaaComparison?.statusChange).toBe('newly_passing');
  });

  it('returns INCONCLUSIVE when a common probe improves but the probe sets differ', () => {
    const before = [
      createProbe({ target: 'https://example.com', category: 'http', success: true, durationMs: 500, samples: 3 }),
    ];
    const after = [
      createProbe({ target: 'https://example.com', category: 'http', success: true, durationMs: 100, samples: 3 }),
      createProbe({ target: 'https://extra.example.com', category: 'http', success: true, durationMs: 100 }),
    ];

    const result = compareProbes(before, after);

    expect(result.comparable).toBe(false);
    expect(result.improvementCount).toBe(1);
    expect(result.outcome).toBe('INCONCLUSIVE');
  });

  it('v1.0 整改 P0-5: after-only missing non-critical probe blocks IMPROVED (returns INCONCLUSIVE)', () => {
    // When a non-critical probe (e.g., icmp) was successful before but is missing after,
    // IMPROVED must be blocked. The outcome should be INCONCLUSIVE (fail-closed).
    const before = [
      createProbe({ id: 'p1', target: '8.8.8.8', category: 'icmp', success: true, durationMs: 30 }),
      createProbe({ id: 'p2', target: 'https://example.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'https://example.com', category: 'http', success: true, durationMs: 100 }),
    ];
    const result = compareProbes(before, after);

    // HTTP improved but ICMP is missing — cannot conclude IMPROVED
    expect(result.outcome).not.toBe('IMPROVED');
    expect(result.comparable).toBe(false);
    expect(result.setDifference.missingInAfter.some((key) => key.startsWith('icmp::8.8.8.8::'))).toBe(true);
    // criticalRegression is false because icmp is not in the critical categories (dns/http/tcp)
    expect(result.criticalRegression).toBe(false);
    // Outcome should be INCONCLUSIVE (fail-closed when set is incomparable and has missing success)
    expect(result.outcome).toBe('INCONCLUSIVE');
  });

  it('v1.0 整改 P0-5: reports structured set difference when after has extra probes not in before', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://example.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://example.com', category: 'http', success: true, durationMs: 100 }),
      createProbe({ id: 'p3', target: 'https://new-target.com', category: 'http', success: true, durationMs: 150 }),
    ];
    const result = compareProbes(before, after);

    expect(result.setDifference.missingInBefore.some((key) => key.startsWith('http::https://new-target.com::'))).toBe(true);
    expect(result.setDifference.missingInAfter).toHaveLength(0);
    expect(result.comparable).toBe(false);
    // The new probe cannot alone prove improvement (no before baseline)
    expect(result.outcome).not.toBe('IMPROVED');
  });

  it('classifies as IMPROVED when latency significantly decreases (>20% AND >100ms)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://slow.com', category: 'http', success: true, durationMs: 500, samples: 3 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://slow.com', category: 'http', success: true, durationMs: 200, samples: 3 }),
    ];
    const result = compareProbes(before, after);

    // 500 → 200: delta=-300ms, 300 > 100, 300 > 500*0.2=100 → significant improvement
    expect(result.outcome).toBe('IMPROVED');
    expect(result.comparisons[0].statusChange).toBe('faster');
    expect(result.improvementCount).toBe(1);
  });

  it('classifies as REGRESSED when latency significantly increases (>20% AND >100ms)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://fast.com', category: 'http', success: true, durationMs: 200, samples: 3 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://fast.com', category: 'http', success: true, durationMs: 500, samples: 3 }),
    ];
    const result = compareProbes(before, after);

    // 200 → 500: delta=+300ms, 300 > 100, 300 > 200*0.2=40 → significant regression
    expect(result.outcome).toBe('REGRESSED');
    expect(result.comparisons[0].statusChange).toBe('slower');
    expect(result.regressionCount).toBe(1);
    // Latency regression is NOT critical regression (only newly_failing is critical)
    expect(result.criticalRegression).toBe(false);
  });

  it('does not claim latency improvement from a single warm-cache sample', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://warm-cache.example', category: 'http', success: true, durationMs: 580, samples: 1 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://warm-cache.example', category: 'http', success: true, durationMs: 240, samples: 1 }),
    ];

    const result = compareProbes(before, after);

    expect(result.comparisons[0].statusChange).toBe('unchanged');
    expect(result.outcome).toBe('NO_MATERIAL_CHANGE');
    expect(result.improvementCount).toBe(0);
  });

  it('does NOT classify as faster when improvement is not significant (<=100ms)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://a.com', category: 'http', success: true, durationMs: 150 }),
    ];
    const result = compareProbes(before, after);

    // 200 → 150: delta=-50ms, 50 < 100 → not significant → unchanged
    expect(result.comparisons[0].statusChange).toBe('unchanged');
    expect(result.outcome).toBe('NO_MATERIAL_CHANGE');
  });

  it('does NOT classify as slower when regression is not significant (<=100ms)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: true, durationMs: 150 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const result = compareProbes(before, after);

    // 150 → 200: delta=+50ms, 50 < 100 → not significant → unchanged
    expect(result.comparisons[0].statusChange).toBe('unchanged');
    expect(result.outcome).toBe('NO_MATERIAL_CHANGE');
  });

  it('mixed results: improvement outweighs regression', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
      createProbe({ id: 'p2', target: 'https://b.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
      createProbe({ id: 'p4', target: 'https://b.com', category: 'http', success: true, durationMs: 220 }),
    ];
    const result = compareProbes(before, after);

    // a.com: newly_passing (improvement)
    // b.com: unchanged (200→220, not significant)
    expect(result.improvementCount).toBe(1);
    expect(result.regressionCount).toBe(0);
    expect(result.outcome).toBe('IMPROVED');
  });

  it('mixed results: regression outweighs improvement (critical regression wins)', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
      createProbe({ id: 'p2', target: 'https://b.com', category: 'http', success: false, durationMs: 5000 }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
      createProbe({ id: 'p4', target: 'https://b.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const result = compareProbes(before, after);

    // a.com: newly_failing (regression, critical)
    // b.com: newly_passing (improvement)
    expect(result.criticalRegression).toBe(true);
    expect(result.outcome).toBe('REGRESSED');
  });

  it('includes details string with summary', () => {
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
    ];
    const after = [
      createProbe({ id: 'p2', target: 'https://a.com', category: 'http', success: true, durationMs: 200 }),
    ];
    const result = compareProbes(before, after);

    expect(result.details).toContain('IMPROVED');
    expect(result.details).toContain('新通过');
    expect(result.comparedAt).toBeTruthy();
  });

  it('does not claim optimization success from config write alone (both_failed → INCONCLUSIVE)', () => {
    // Per v2.3.1 §6 v1.0-D: 仅配置写入成功不得宣称优化成功
    // If probes fail both before and after, even if config was written successfully,
    // the outcome must be INCONCLUSIVE, not IMPROVED.
    const before = [
      createProbe({ id: 'p1', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
      createProbe({ id: 'p2', target: 'dns:a.com', category: 'dns', success: false, durationMs: 5000 }),
    ];
    const after = [
      createProbe({ id: 'p3', target: 'https://a.com', category: 'http', success: false, durationMs: 5000 }),
      createProbe({ id: 'p4', target: 'dns:a.com', category: 'dns', success: false, durationMs: 5000 }),
    ];
    const result = compareProbes(before, after);

    expect(result.outcome).toBe('INCONCLUSIVE');
  });
});

// =====================
// buildFiveStateVerification tests
// =====================

describe('v1.0-D: buildFiveStateVerification', () => {
  it('returns allConsistent=true when all five states are verified with evidence', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true, source: 'proposedAction.params', details: 'params match expected' }),
      persisted: createEvidence({ verified: true, source: 'profile_inspect', details: 'file written correctly' }),
      reported: createEvidence({ verified: true, source: 'mihomo_/configs', details: 'Mihomo /configs reports correct value' }),
      gui: createEvidence({ verified: true, source: 'adapter_health', details: 'Adapter confirms GUI state' }),
      observed: createEvidence({ verified: true, source: 'probe', details: 'probe confirms behavior' }),
    });

    expect(result.desired.verified).toBe(true);
    expect(result.persisted.verified).toBe(true);
    expect(result.reported.verified).toBe(true);
    expect(result.gui.verified).toBe(true);
    expect(result.observed.verified).toBe(true);
    expect(result.allConsistent).toBe(true);
    expect(result.summaryType).toBe('evidence_summary');
    expect(result.missingEvidence).toHaveLength(0);
  });

  it('returns allConsistent=false when any state is not verified', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true }),
      persisted: createEvidence({ verified: true }),
      reported: createEvidence({ verified: false, details: 'Mihomo /configs does not reflect the change' }),
      gui: createEvidence({ verified: true }),
      observed: createEvidence({ verified: true }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.reported.verified).toBe(false);
    expect(result.reported.details).toContain('does not reflect');
    expect(result.missingEvidence.some((m) => m.includes('reported: verified=false'))).toBe(true);
  });

  it('returns allConsistent=false when GUI state is not verified', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true }),
      persisted: createEvidence({ verified: true }),
      reported: createEvidence({ verified: true }),
      gui: createEvidence({ verified: false, details: 'Adapter not available' }),
      observed: createEvidence({ verified: true }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.gui.verified).toBe(false);
  });

  it('returns allConsistent=false when observed behavior is not verified', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true }),
      persisted: createEvidence({ verified: true }),
      reported: createEvidence({ verified: true }),
      gui: createEvidence({ verified: true }),
      observed: createEvidence({ verified: false, details: 'probe failed after change' }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.observed.verified).toBe(false);
  });

  it('preserves details for each state', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true, details: 'desired-detail' }),
      persisted: createEvidence({ verified: true, details: 'persisted-detail' }),
      reported: createEvidence({ verified: true, details: 'reported-detail' }),
      gui: createEvidence({ verified: true, details: 'gui-detail' }),
      observed: createEvidence({ verified: true, details: 'observed-detail' }),
    });

    expect(result.desired.details).toBe('desired-detail');
    expect(result.persisted.details).toBe('persisted-detail');
    expect(result.reported.details).toBe('reported-detail');
    expect(result.gui.details).toBe('gui-detail');
    expect(result.observed.details).toBe('observed-detail');
  });

  // v1.0 整改 P0-7 回归测试: 缺失证据时 allConsistent=false
  it('P0-7: returns allConsistent=false when source is missing', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true, source: '' }),
      persisted: createEvidence({ verified: true }),
      reported: createEvidence({ verified: true }),
      gui: createEvidence({ verified: true }),
      observed: createEvidence({ verified: true }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.missingEvidence.some((m) => m.includes('desired: 缺少来源标识'))).toBe(true);
  });

  it('P0-7: returns allConsistent=false when collectedAt is missing', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ verified: true, collectedAt: '' }),
      persisted: createEvidence({ verified: true }),
      reported: createEvidence({ verified: true }),
      gui: createEvidence({ verified: true }),
      observed: createEvidence({ verified: true }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.missingEvidence.some((m) => m.includes('desired: 缺少采集时间'))).toBe(true);
  });

  it('returns allConsistent=false when state fingerprints disagree', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ fingerprint: 'desired' }),
      persisted: createEvidence({ fingerprint: 'persisted' }),
      reported: createEvidence({ fingerprint: 'reported' }),
      gui: createEvidence({ fingerprint: 'gui' }),
      observed: createEvidence({ fingerprint: 'observed' }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.missingEvidence).toContain('五态指纹不一致');
  });

  it('returns allConsistent=false for a missing fingerprint or stale evidence set', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence({ fingerprint: '', collectedAt: '2026-07-13T00:00:00.000Z' }),
      persisted: createEvidence({ collectedAt: '2026-07-13T00:10:00.000Z' }),
      reported: createEvidence({ collectedAt: '2026-07-13T00:10:00.000Z' }),
      gui: createEvidence({ collectedAt: '2026-07-13T00:10:00.000Z' }),
      observed: createEvidence({ collectedAt: '2026-07-13T00:10:00.000Z' }),
    });

    expect(result.allConsistent).toBe(false);
    expect(result.missingEvidence.some((item) => item.includes('缺少状态指纹'))).toBe(true);
    expect(result.missingEvidence.some((item) => item.includes('采集时间跨度过大'))).toBe(true);
  });

  it('P0-7: summaryType is evidence_summary', () => {
    const result = buildFiveStateVerification({
      desired: createEvidence(),
      persisted: createEvidence(),
      reported: createEvidence(),
      gui: createEvidence(),
      observed: createEvidence(),
    });

    expect(result.summaryType).toBe('evidence_summary');
  });
});

// =====================
// buildExecutionPlan tests
// =====================

describe('v1.0-D: buildExecutionPlan', () => {
  it('blocks all actions when baseline has drifted (baseline drift rejection scenario)', () => {
    const baselineVerification = {
      matched: false,
      driftDetails: ['活动 Profile 变更: old → new'],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction()];
    const plan = buildExecutionPlan(baselineVerification, actions, () => true);

    expect(plan.canProceed).toBe(false);
    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('基线已漂移');
  });

  // v1.0 整改 P0-7 #1: 没有前置条件证据时 executable=false
  it('P0-7: marks action NOT executable when preconditions are unverified (no verifier)', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.rules.add' })];
    // 不提供 preconditionVerifier — 前置条件默认为 'unverified'
    const plan = buildExecutionPlan(baselineVerification, actions, (tool) => tool === 'clash.rules.add');

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].preconditionsMet).toBe('unverified');
    expect(plan.entries[0].blockedReason).toContain('unverified');
    expect(plan.canProceed).toBe(false);
  });

  it('marks action executable when capability is enabled, baseline matches, and preconditions are verified_met', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.rules.add' })];
    // v1.0 整改 P0-7: 提供 preconditionVerifier 返回 'verified_met'
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      (tool) => tool === 'clash.rules.add',
      () => 'verified_met',
    );

    expect(plan.canProceed).toBe(true);
    expect(plan.entries[0].executable).toBe(true);
    expect(plan.entries[0].capabilityEnabled).toBe(true);
    expect(plan.entries[0].preconditionsMet).toBe('verified_met');
    expect(plan.entries[0].blockedReason).toBeUndefined();
  });

  it('blocks action when capability is NOT enabled (independent capability gate)', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.rules.add' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => false,
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].capabilityEnabled).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('capability 未启用');
  });

  it('checks each action against its own capability gate independently', () => {
    // Per v2.3.1 §6 v1.0-D line 806: 不得用一个全局 optimizationWriteEnabled 一次性放开
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [
      createAction({ id: 'a1', tool: 'clash.rules.add' }),
      createAction({ id: 'a2', tool: 'clash.merge.update' }),
      createAction({ id: 'a3', tool: 'clash.override.update' }),
    ];
    // Only rules.add is enabled; merge.update and override.update are NOT
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      (tool) => tool === 'clash.rules.add',
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(true);  // rules.add enabled + verified
    expect(plan.entries[1].executable).toBe(false); // merge.update not enabled
    expect(plan.entries[2].executable).toBe(false); // override.update not enabled
    expect(plan.canProceed).toBe(true); // at least one action can proceed
  });

  it('sets canProceed=false when no actions are executable', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.rules.add' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => false,
      () => 'verified_met',
    );

    expect(plan.canProceed).toBe(false);
  });

  it('includes protocol steps in the plan', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const plan = buildExecutionPlan(baselineVerification, [createAction()], () => true);

    expect(plan.protocol).toHaveLength(8);
    expect(plan.protocol[0]).toContain('baselineFingerprint');
    expect(plan.protocol[2]).toContain('nonce');
    expect(plan.protocol[5]).toContain('IMPROVED');
    expect(plan.protocol[7]).toContain('五态');
  });

  it('handles empty actions list', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const plan = buildExecutionPlan(baselineVerification, [], () => true);

    expect(plan.entries).toHaveLength(0);
    // canProceed requires at least one executable entry
    expect(plan.canProceed).toBe(false);
  });

  // v1.0 整改 P0-7 回归测试: 结构化校验
  it('P0-7: rejects action with unknown tool name', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.nonexistent.tool' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => true,
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].validation.toolSchemaValid).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('不在已注册工具列表中');
  });

  it('P0-7: rejects a registered tool when params do not match its schema', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const action = createAction({ tool: 'clash.rules.add', params: { totallyWrong: true } });
    const plan = buildExecutionPlan(baselineVerification, [action], () => true, () => 'verified_met');

    expect(plan.canProceed).toBe(false);
    expect(plan.entries[0].validation.toolSchemaValid).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('不符合工具 clash.rules.add');
  });

  it('P0-7: rejects action with invalid confirmation level', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ confirmationLevel: 'invalid' as 'light' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => true,
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].validation.confirmationLevelValid).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('确认等级');
  });

  it('P0-7: rejects action missing rollback method', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ rollbackMethod: '' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => true,
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].validation.rollbackMethodPresent).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('回滚方法');
  });

  it('P0-7: rejects action missing acceptance probe', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ acceptanceProbe: '' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      () => true,
      () => 'verified_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].validation.acceptanceProbePresent).toBe(false);
    expect(plan.entries[0].blockedReason).toContain('验收探针');
  });

  it('P0-7: rejects action when preconditions are verified_not_met', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const actions = [createAction({ tool: 'clash.rules.add' })];
    const plan = buildExecutionPlan(
      baselineVerification,
      actions,
      (tool) => tool === 'clash.rules.add',
      () => 'verified_not_met',
    );

    expect(plan.entries[0].executable).toBe(false);
    expect(plan.entries[0].preconditionsMet).toBe('verified_not_met');
    expect(plan.entries[0].blockedReason).toContain('前置条件已验证未满足');
  });

  it('P0-7: validation struct is populated for every entry', () => {
    const baselineVerification = {
      matched: true,
      driftDetails: [],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T00:00:00.000Z',
    };
    const plan = buildExecutionPlan(baselineVerification, [createAction()], () => true);

    expect(plan.entries[0].validation).toBeDefined();
    expect(plan.entries[0].validation).toHaveProperty('toolSchemaValid');
    expect(plan.entries[0].validation).toHaveProperty('confirmationLevelValid');
    expect(plan.entries[0].validation).toHaveProperty('rollbackMethodPresent');
    expect(plan.entries[0].validation).toHaveProperty('acceptanceProbePresent');
    expect(plan.entries[0].validation).toHaveProperty('capabilityGate');
    expect(plan.entries[0].validation).toHaveProperty('baselineMatched');
  });
});

// =====================
// Integration: baseline drift → execution plan rejection
// =====================

describe('v1.0-D: integration scenario — baseline drift rejection', () => {
  it('rejects execution when baseline has drifted since diagnosis', () => {
    // Simulate: diagnosis was done with profile-A, but user switched to profile-B
    const baselineVerification = {
      matched: false,
      driftDetails: ['活动 Profile 变更: profile-A → profile-B'],
      originalBaseline: createMatchingBaseline(),
      currentBaseline: createMatchingBaseline(),
      verifiedAt: '2026-07-13T12:00:00.000Z',
    };
    const actions = [
      createAction({ tool: 'clash.rules.add' }),
      createAction({ tool: 'clash.merge.update' }),
    ];
    // Even if all capabilities are enabled, baseline drift blocks everything
    const plan = buildExecutionPlan(baselineVerification, actions, () => true);

    expect(plan.canProceed).toBe(false);
    for (const entry of plan.entries) {
      expect(entry.executable).toBe(false);
      expect(entry.blockedReason).toContain('基线已漂移');
    }
  });
});

// =====================
// Integration: regression → auto-rollback trigger
// =====================

describe('v1.0-D: integration scenario — regression triggers rollback', () => {
  it('critical regression on DNS probe requires immediate stop and rollback', () => {
    // Before: DNS resolves, HTTP works
    const before = [
      createProbe({ id: 'p1', target: 'dns:example.com', category: 'dns', success: true, durationMs: 10 }),
      createProbe({ id: 'p2', target: 'https://example.com', category: 'http', success: true, durationMs: 200 }),
    ];
    // After: DNS fails, HTTP fails
    const after = [
      createProbe({ id: 'p3', target: 'dns:example.com', category: 'dns', success: false, durationMs: 5000, errorType: 'ENOTFOUND' }),
      createProbe({ id: 'p4', target: 'https://example.com', category: 'http', success: false, durationMs: 5000, errorType: 'ECONNREFUSED' }),
    ];
    const result = compareProbes(before, after);

    // Per v2.3.1 §6 v1.0-D step 7: DNS regression = critical regression = stop + rollback
    expect(result.outcome).toBe('REGRESSED');
    expect(result.criticalRegression).toBe(true);
    expect(result.regressionCount).toBe(2);
    expect(result.regressionDetails.length).toBeGreaterThan(0);
  });
});
