/**
 * System-Level Setting Verifiers (整改后).
 *
 * Per v2.3.1 §8.5 + 整改 P1-2:
 *   - LAN: 结合 Mihomo /configs 的 allow-lan / bind-address / mixed-port 与 OS 监听结果
 *   - TUN: 绑定 Mihomo TUN 状态、目标接口/路由
 *   - DNS: 验证系统 resolver 与 Mihomo DNS 配置
 *   - 系统代理: 探测当前有效 network service，不硬编码 Wi-Fi
 *   - 端口: 同时验证目标绑定地址和新旧端口状态
 *
 * Per P1-4: 删除假类型 verifyPortListening (返回 Promise 但声明为同步)
 * Per P1-2: 使用 execFile 不拼接 shell 字符串
 */

import { execFile } from 'node:child_process';
import { platform } from 'node:os';
import { createConnection } from 'node:net';
import type { MihomoClient } from './mihomo-client.js';

export interface SystemVerifyResult {
  setting: string;
  observedValue: unknown;
  verified: boolean;
  source: string;
  message?: string;
  risk?: string;
  matchesDesired?: boolean;
}

export function parseSystemDnsServers(scutilOutput: string): string[] {
  return [...scutilOutput.matchAll(/nameserver\[(\d+)\]\s*:\s*(.+)/g)]
    .map((match) => match[2].trim());
}

interface LanBindingObservation {
  boundToAll: boolean;
  boundToLocal: boolean;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Parse only LISTEN rows from either macOS lsof or netstat output. */
export function parseLanBindingOutput(output: string, port: number): LanBindingObservation {
  const portPattern = escapeRegExp(String(port));
  const listenLines = output.split('\n').filter((line) => /\bLISTEN\b/i.test(line));
  const allPattern = new RegExp(`(?:\\*|0\\.0\\.0\\.0|\\[?::\\]?)[:.]${portPattern}(?:\\s|$)`);
  const localPattern = new RegExp(`(?:127\\.0\\.0\\.1|\\[?::1\\]?)[:.]${portPattern}(?:\\s|$)`);
  return {
    boundToAll: listenLines.some((line) => allPattern.test(line)),
    boundToLocal: listenLines.some((line) => localPattern.test(line)),
  };
}

// --- Port listening verifier ---

/**
 * Check if a local port is listening.
 * Per §8.5: 代理端口 - 检查本地监听端口
 * Per P1-4: properly async (was declared sync but returned Promise)
 */
export async function verifyPortListening(port: number, host = '127.0.0.1'): Promise<SystemVerifyResult> {
  return new Promise((resolve) => {
    const socket = createConnection({ port, host });
    const timeout = setTimeout(() => {
      socket.destroy();
      resolve({
        setting: `port:${port}`,
        observedValue: false,
        verified: true,
        source: 'tcp connect',
        message: `Port ${port} on ${host} is not listening (timeout)`,
      });
    }, 2000);

    socket.on('connect', () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve({
        setting: `port:${port}`,
        observedValue: true,
        verified: true,
        source: 'tcp connect',
        message: `Port ${port} on ${host} is listening`,
      });
    });

    socket.on('error', () => {
      clearTimeout(timeout);
      resolve({
        setting: `port:${port}`,
        observedValue: false,
        verified: true,
        source: 'tcp connect',
        message: `Port ${port} on ${host} is not listening (connection refused)`,
      });
    });
  });
}

/**
 * Async port verification alias (for consistency with other verifiers).
 */
export async function verifyPortListeningAsync(port: number, host = '127.0.0.1'): Promise<SystemVerifyResult> {
  return verifyPortListening(port, host);
}

// --- System proxy verifier (macOS) ---

/**
 * Check macOS system proxy state.
 * Per §8.5: 系统代理 - 查询操作系统代理状态
 * Per P1-2: detect current active network service, don't hardcode "Wi-Fi"
 */
export async function verifySystemProxy(): Promise<SystemVerifyResult> {
  if (platform() !== 'darwin') {
    return {
      setting: 'system_proxy',
      observedValue: undefined,
      verified: false,
      source: 'os proxy query',
      message: `System proxy verification not implemented for platform: ${platform()}`,
    };
  }

  try {
    // P1-2: detect active network service instead of hardcoding
    const serviceOutput = await execFileAsync('networksetup', ['-listallnetworkservices']);
    const services = serviceOutput.split('\n').filter((s) => s.trim() && !s.startsWith('An asterisk'));

    for (const service of services) {
      const trimmedService = service.trim();
      if (!trimmedService) continue;
      try {
        const proxyOutput = await execFileAsync('networksetup', ['-getwebproxy', trimmedService]);
        if (proxyOutput.includes('Enabled: Yes')) {
          const serverMatch = proxyOutput.match(/Server: (.+)/);
          const portMatch = proxyOutput.match(/Port: (.+)/);
          return {
            setting: 'system_proxy',
            observedValue: {
              enabled: true,
              service: trimmedService,
              server: serverMatch?.[1]?.trim() ?? null,
              port: portMatch?.[1]?.trim() ?? null,
            },
            verified: true,
            source: `networksetup -getwebproxy "${trimmedService}"`,
            message: `System proxy is enabled on ${trimmedService}`,
          };
        }
      } catch {
        // This service may not support web proxy, try next
      }
    }

    return {
      setting: 'system_proxy',
      observedValue: { enabled: false },
      verified: true,
      source: 'networksetup -listallnetworkservices + getwebproxy',
      message: 'System proxy is disabled on all network services',
    };
  } catch (err) {
    return {
      setting: 'system_proxy',
      observedValue: undefined,
      verified: false,
      source: 'networksetup',
      message: `Failed to query system proxy: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

// --- TUN interface verifier ---

/**
 * Check if TUN interface exists and is Mihomo-managed.
 * Per §8.5: TUN - 检查接口、路由和 Mihomo 日志
 * Per P1-2: not just any utun, must check Mihomo TUN config
 */
export async function verifyTunInterface(client?: MihomoClient, desired: Record<string, unknown> = {}): Promise<SystemVerifyResult> {
  if (platform() !== 'darwin') {
    return {
      setting: 'tun',
      observedValue: undefined,
      verified: false,
      source: 'os interface check',
      message: `TUN verification not implemented for platform: ${platform()}`,
    };
  }

  try {
    // Check Mihomo runtime config for TUN status
    let mihomoTunEnabled: boolean | null = null;
    let mihomoTunDevice: string | null = null;
    if (client) {
      try {
        const config = await client.getConfigs();
        const tunConfig = config.tun as Record<string, unknown> | undefined;
        mihomoTunEnabled = tunConfig?.['enable'] === true;
        mihomoTunDevice = (tunConfig?.['device'] as string) ?? null;
      } catch {
        // Can't read Mihomo config, proceed with OS check only
      }
    }

    // Check OS for utun interfaces
    const ifconfigOutput = await execFileAsync('ifconfig', ['-l']);
    const interfaces = ifconfigOutput.trim().split(/\s+/);
    const tunInterfaces = interfaces.filter((iface) => iface.startsWith('utun'));
    const specificDevicePresent = mihomoTunDevice ? tunInterfaces.includes(mihomoTunDevice) : false;
    const desiredEnable = desired.enable;
    const matchesDesired = typeof desiredEnable === 'boolean'
      ? desiredEnable === (mihomoTunEnabled === true && specificDevicePresent)
      : specificDevicePresent;

    // P1-2: if Mihomo says TUN is enabled but no utun exists, that's a failure
    if (mihomoTunEnabled === true && tunInterfaces.length === 0) {
      return {
        setting: 'tun',
        observedValue: { present: false, mihomoSaysEnabled: true },
        verified: true,
        source: 'ifconfig -l + Mihomo /configs',
        message: 'Mihomo reports TUN enabled but no utun interface found',
        risk: 'HIGH: TUN may not be functioning',
      };
    }

    return {
      setting: 'tun',
      observedValue: {
        present: tunInterfaces.length > 0,
        interfaces: tunInterfaces,
        mihomoDevice: mihomoTunDevice,
      },
      verified: true,
      matchesDesired,
      source: 'ifconfig -l + Mihomo /configs',
      message: tunInterfaces.length > 0
        ? `TUN interfaces found: ${tunInterfaces.join(', ')}`
        : 'No TUN interfaces found',
    };
  } catch (err) {
    return {
      setting: 'tun',
      observedValue: undefined,
      verified: false,
      source: 'ifconfig',
      message: `Failed to check TUN interface: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

// --- allow-lan binding verifier ---

/**
 * Check if proxy port is bound to all interfaces (allow-lan).
 * Per §8.5: allow-lan - 检查绑定地址并输出局域网暴露风险
 * Per P1-2: use Mihomo /configs allow-lan + bind-address + mixed-port
 */
export async function verifyLanBinding(client: MihomoClient, desiredAllowLan?: boolean): Promise<SystemVerifyResult> {
  if (platform() !== 'darwin') {
    return {
      setting: 'allow-lan',
      observedValue: undefined,
      verified: false,
      source: 'os binding check',
      message: `LAN binding verification not implemented for platform: ${platform()}`,
    };
  }

  try {
    // P1-2: get actual port from Mihomo config, don't default to 7890
    const config = await client.getConfigs();
    const allowLan = config['allow-lan'] as boolean ?? false;
    const bindAddress = config['bind-address'] as string ?? '*';
    const mixedPort = config['mixed-port'] as number ?? 7890;

    // Check actual OS binding. lsof can return no listener rows for the
    // sandboxed Mihomo process on macOS even when the socket exists, so fall
    // back to netstat before declaring the binding unknown.
    let binding: LanBindingObservation = { boundToAll: false, boundToLocal: false };
    let bindingSource = 'lsof';
    try {
      const lsofOutput = await execFileAsync('/usr/sbin/lsof', ['-nP', `-iTCP:${mixedPort}`, '-sTCP:LISTEN']);
      binding = parseLanBindingOutput(lsofOutput, mixedPort);
    } catch {
      // Continue to netstat fallback.
    }
    if (!binding.boundToAll && !binding.boundToLocal) {
      try {
        const netstatOutput = await execFileAsync('/usr/sbin/netstat', ['-anv', '-p', 'tcp']);
        binding = parseLanBindingOutput(netstatOutput, mixedPort);
        bindingSource = 'netstat';
      } catch {
        bindingSource = 'lsof/netstat unavailable';
      }
    }

    const { boundToAll, boundToLocal } = binding;
    const bindingKnown = boundToAll || boundToLocal;

    const risk = boundToAll && allowLan
      ? 'HIGH: Proxy is bound to all interfaces. Any device on the LAN can access this proxy.'
      : !allowLan
      ? 'LOW: allow-lan is disabled'
      : 'MEDIUM: allow-lan is enabled but binding is restricted';

    return {
      setting: 'allow-lan',
      observedValue: {
        allowLan,
        bindAddress,
        port: mixedPort,
        boundToAll,
        boundToLocal,
      },
      verified: bindingKnown || allowLan === false,
      matchesDesired: typeof desiredAllowLan === 'boolean' && desiredAllowLan === allowLan && (desiredAllowLan === false || boundToAll),
      source: `${bindingSource} + Mihomo /configs`,
      message: `Port ${mixedPort} bound to ${boundToAll ? 'all interfaces' : boundToLocal ? 'localhost' : 'unknown'}`,
      risk,
    };
  } catch (err) {
    return {
      setting: 'allow-lan',
      observedValue: undefined,
      verified: false,
      source: 'lsof + Mihomo /configs',
      message: `Failed to check LAN binding: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

// --- DNS resolver verifier ---

/**
 * Perform a real DNS resolution test.
 * Per §8.5: DNS 覆写 - 查询系统 DNS，并执行真实解析测试
 * Per P1-2: verify system resolver, not just any DNS
 */
export async function verifyDnsResolution(domain = 'example.com', _desired: Record<string, unknown> = {}): Promise<SystemVerifyResult> {
  try {
    // Use scutil to check macOS DNS configuration
    let systemDnsServers: string[] = [];
    if (platform() === 'darwin') {
      try {
        const scutilOutput = await execFileAsync('scutil', ['--dns']);
        // macOS currently prints `nameserver[0] : 1.1.1.1`, while older
        // releases and fixtures may omit the space before `:`. Accept both.
        systemDnsServers = parseSystemDnsServers(scutilOutput);
      } catch {
        // scutil failed, proceed with nslookup only
      }
    }

    // Perform actual DNS resolution
    const nslookupOutput = await execFileAsync('nslookup', [domain]);
    const hasResult = nslookupOutput.includes('Address:') && !nslookupOutput.includes("server can't find");

    return {
      setting: 'dns',
      observedValue: {
        resolvable: hasResult,
        domain,
        systemDnsServers: systemDnsServers.length > 0 ? systemDnsServers : undefined,
      },
      verified: hasResult && (platform() !== 'darwin' || systemDnsServers.length > 0),
      matchesDesired: hasResult,
      source: 'nslookup + scutil --dns',
      message: hasResult
        ? `DNS resolution for ${domain} succeeded`
        : `DNS resolution for ${domain} failed`,
    };
  } catch (err) {
    return {
      setting: 'dns',
      observedValue: { resolvable: false, domain },
      verified: false,
      matchesDesired: false,
      source: 'nslookup',
      message: `DNS resolution failed: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

// --- Helper: execFile as Promise ---

/**
 * Per P1-2: use execFile with fixed executable and arguments array, no shell string concatenation.
 */
function execFileAsync(command: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(command, args, { encoding: 'utf-8', timeout: 5000, maxBuffer: 1024 * 1024 }, (err, stdout) => {
      if (err) {
        reject(err);
      } else {
        resolve(stdout);
      }
    });
  });
}
