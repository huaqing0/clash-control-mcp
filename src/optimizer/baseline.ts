/**
 * 基线指纹收集器 — 在诊断或优化前捕获当前系统状态。
 *
 * Per v2.3.1 §6 v1.0：
 *   baselineFingerprint 至少绑定活动 Profile UID、配置链指纹、运行模式、
 *   关键代理组选择、DNS/TUN/系统代理/端口摘要和采集时间。
 *   执行前基线漂移时必须重新诊断。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import type { BaselineFingerprint } from './types.js';
import { inspectChain } from '../tools/profile-chain.js';
import { execFileSync } from 'node:child_process';
import { platform } from 'node:os';
import { createHash } from 'node:crypto';
import { getGeneratedConfig } from '../tools/audit.js';

/**
 * 收集当前状态的基线指纹。
 * 所有读取操作均为只读，不修改任何配置。
 */
export async function collectBaselineFingerprint(
  client: MihomoClient,
  detection: VergeDetectionResult,
): Promise<BaselineFingerprint> {
  const collectedAt = new Date().toISOString();

  // 1. 活动 Profile UID
  const activeProfileUid = detection.activeProfile?.uid ?? null;

  // 2. 配置链指纹（复用 inspectChain，只读）
  // InspectChainResult 没有 chain-level fingerprint 字段，从各层指纹派生。
  let configChainFingerprint: string | null = null;
  try {
    const chain = inspectChain(detection);
    const layerFps = chain.layers
      .map((l) => l.fingerprint)
      .filter((fp): fp is string => fp !== null);
    if (layerFps.length > 0) {
      const hash = createHash('sha256');
      hash.update(chain.activeProfileUid);
      for (const fp of layerFps) hash.update(fp);
      configChainFingerprint = hash.digest('hex').slice(0, 16);
    }
  } catch {
    // inspectChain 失败不阻塞基线收集
  }

  // 3. 运行模式 + 端口 + DNS + TUN（从 Mihomo API 读取）
  let runMode: string | null = null;
  let dnsSummary: BaselineFingerprint['dnsSummary'] = null;
  let tunSummary: BaselineFingerprint['tunSummary'] = null;
  let portSummary: BaselineFingerprint['portSummary'] = {
    mixedPort: null,
    socksPort: null,
    redirPort: null,
  };

  try {
    const config = await client.getConfigs();
    const cfg = config as Record<string, unknown>;
    runMode = (cfg.mode as string) ?? null;
    portSummary = {
      mixedPort: (cfg['mixed-port'] as number) ?? null,
      socksPort: (cfg['socks-port'] as number) ?? null,
      redirPort: (cfg['redir-port'] as number) ?? null,
    };

    // DNS 摘要
    if (cfg.dns && typeof cfg.dns === 'object') {
      const dns = cfg.dns as Record<string, unknown>;
      const ns = Array.isArray(dns.nameserver) ? dns.nameserver : [];
      const fb = Array.isArray(dns.fallback) ? dns.fallback : [];
      dnsSummary = {
        enabled: dns.enable === true,
        listen: (dns.listen as string) ?? null,
        ipv6: dns.ipv6 === true,
        nameserverCount: ns.length,
        fallbackCount: fb.length,
      };
    }

    // TUN 摘要
    if (cfg.tun && typeof cfg.tun === 'object') {
      const tun = cfg.tun as Record<string, unknown>;
      tunSummary = {
        enabled: tun.enable === true,
        stack: (tun.stack as string) ?? null,
        device: (tun.device as string) ?? null,
      };
    } else {
      tunSummary = { enabled: false, stack: null, device: null };
    }
  } catch {
    // Controller 不可达时使用 null
  }

  // Mihomo /configs may omit nested DNS/TUN blocks. Fall back to Verge's
  // generated effective config so diagnostics do not become blind to IPv6/TUN.
  if (dnsSummary === null) {
    const generated = getGeneratedConfig(detection, 'dns');
    if ('section' in generated && generated.section && typeof generated.section === 'object') {
      const dns = generated.section as Record<string, unknown>;
      const ns = Array.isArray(dns.nameserver) ? dns.nameserver : [];
      const fb = Array.isArray(dns.fallback) ? dns.fallback : [];
      dnsSummary = {
        enabled: dns.enable === true,
        listen: (dns.listen as string) ?? null,
        ipv6: dns.ipv6 === true,
        nameserverCount: ns.length,
        fallbackCount: fb.length,
      };
    }
  }
  if (tunSummary === null) {
    const generated = getGeneratedConfig(detection, 'tun');
    if ('section' in generated && generated.section && typeof generated.section === 'object') {
      const tun = generated.section as Record<string, unknown>;
      tunSummary = {
        enabled: tun.enable === true,
        stack: (tun.stack as string) ?? null,
        device: (tun.device as string) ?? null,
      };
    }
  }

  // 4. 关键代理组选择（从 Mihomo API 读取）
  let proxyGroupSelections: Array<{ group: string; selected: string }> = [];
  try {
    const proxiesResp = await client.getProxies();
    const proxies = proxiesResp.proxies;
    proxyGroupSelections = Object.values(proxies)
      .filter((p) => p.type === 'Selector' || p.type === 'URLTest' || p.type === 'Fallback' || p.type === 'LoadBalance')
      .filter((p) => p.now)
      .map((p) => ({ group: p.name, selected: p.now as string }));
  } catch {
    // 不可达时空数组
  }

  // 5. 系统代理状态（macOS / Linux 只读探测）
  const systemProxyEnabled = detectSystemProxy();

  return {
    activeProfileUid,
    configChainFingerprint,
    runMode,
    proxyGroupSelections,
    dnsSummary,
    tunSummary,
    systemProxyEnabled,
    portSummary,
    collectedAt,
  };
}

/**
 * 只读探测系统代理状态。
 * macOS: networksetup -getwebproxy
 * Linux: 读取环境变量
 * 不修改任何系统设置。
 */
function detectSystemProxy(): boolean | null {
  try {
    if (platform() === 'darwin') {
      // 获取活动网络服务（不硬编码 Wi-Fi）
      const services = execFileSync('networksetup', ['-listallnetworkservices'], {
        encoding: 'utf-8',
        timeout: 3000,
      }).split('\n').filter((s) => s.trim() && !s.startsWith('An asterisk'));
      for (const service of services) {
        const trimmed = service.trim();
        if (!trimmed) continue;
        try {
          const proxy = execFileSync('networksetup', ['-getwebproxy', trimmed], {
            encoding: 'utf-8',
            timeout: 3000,
          });
          if (proxy.includes('Enabled: Yes')) return true;
        } catch {
          continue;
        }
      }
      return false;
    }
    if (platform() === 'linux') {
      const httpProxy = process.env.http_proxy ?? process.env.HTTP_PROXY;
      const httpsProxy = process.env.https_proxy ?? process.env.HTTPS_PROXY;
      return !!(httpProxy || httpsProxy);
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * 比较两个基线指纹是否一致（用于检测基线漂移）。
 * 只比较关键字段，时间戳不参与比较。
 */
export function areProxyGroupSelectionsEqual(
  baseline: BaselineFingerprint['proxyGroupSelections'],
  current: BaselineFingerprint['proxyGroupSelections'],
): boolean {
  const baselineByGroup = new Map(baseline.map(({ group, selected }) => [group, selected]));
  const currentByGroup = new Map(current.map(({ group, selected }) => [group, selected]));

  // Duplicate group names are invalid input and must fail closed rather than
  // being silently collapsed by Map construction.
  if (baselineByGroup.size !== baseline.length || currentByGroup.size !== current.length) return false;
  if (baselineByGroup.size !== currentByGroup.size) return false;

  for (const [group, selected] of baselineByGroup) {
    if (currentByGroup.get(group) !== selected) return false;
  }
  return true;
}

export function isBaselineDrifted(
  baseline: BaselineFingerprint,
  current: BaselineFingerprint,
): boolean {
  if (baseline.activeProfileUid !== current.activeProfileUid) return true;
  if (baseline.runMode !== current.runMode) return true;
  if (baseline.configChainFingerprint !== current.configChainFingerprint) return true;
  if (!areProxyGroupSelectionsEqual(baseline.proxyGroupSelections, current.proxyGroupSelections)) return true;
  return false;
}
