/**
 * Health Check Engine - Post-apply health verification.
 *
 * Per v2.3.1 §10.3:
 *   At least check:
 *   - Controller reachable
 *   - Proxy port listening
 *   - DNS working
 *   - Local gateway reachable
 *   - Test URL reachable
 *   - Current proxy group valid
 *   - Verge GUI state not obviously mismatched
 *
 * Per v2.3.1 §12.6:
 *   Recovery checks are layered:
 *   - Config safety check
 *   - Runtime health check
 *   - Network health check
 *
 * Per v0.3-B 整改 P1-1:
 *   - All checks must have total deadline, cancellation, and hard cap.
 *   - Must distinguish COMMITTED, ROLLED_BACK, RECOVERY_REQUIRED,
 *     CONFIG_SAFE_BUT_RUNTIME_UNHEALTHY.
 */

import type { MihomoClient } from './mihomo-client.js';
import { ErrorCode, ClashControlMcpError } from './errors.js';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { execFile } from 'node:child_process';
import { connect } from 'node:net';
import { platform } from 'node:os';
import * as yaml from 'yaml';

export type HealthStatus = 'healthy' | 'unhealthy' | 'unknown';

export interface HealthCheck {
  name: string;
  layer: 'config' | 'runtime' | 'network';
  status: HealthStatus;
  message?: string;
}

export type OverallHealthState =
  | 'HEALTHY'
  | 'CONFIG_SAFE_BUT_RUNTIME_UNHEALTHY'
  | 'UNHEALTHY';

export interface HealthCheckResult {
  healthy: boolean;
  state: OverallHealthState;
  checks: HealthCheck[];
  summary: string;
}

const HEALTH_CHECK_TIMEOUT_MS = 10_000;
const HEALTH_CHECK_HARD_CAP_MS = 15_000;
const SAFE_DNS_PROBE_HOST = 'example.com';
const SAFE_PROXY_PROBE_URL = 'https://www.gstatic.com/generate_204';

export interface HealthCheckOptions {
  timeoutMs?: number;
  configFilePath?: string;
  expectedConfigHash?: string;
  requireNetworkChecks?: boolean;
  /** Authenticated Adapter evidence that Verge memory was updated and a GUI refresh was queued. */
  vergeGuiSyncVerified?: boolean;
}

/**
 * Run post-apply health checks with total deadline and cancellation.
 *
 * Per §10.2: this must complete locally during apply_transaction.
 * Per P1-1: total deadline, cancellation, hard cap.
 */
export async function runHealthChecks(
  client: MihomoClient,
  options?: HealthCheckOptions,
): Promise<HealthCheckResult> {
  const checks: HealthCheck[] = [];
  const deadline = Math.min(options?.timeoutMs ?? HEALTH_CHECK_TIMEOUT_MS, HEALTH_CHECK_HARD_CAP_MS);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), deadline);

  try {
    // --- Layer 1: Config safety ---
    if (options?.configFilePath && options.expectedConfigHash) {
      try {
        const content = readFileSync(options.configFilePath);
        const parsed = yaml.parse(content.toString('utf8'));
        const hash = createHash('sha256').update(content).digest('hex');
        const validObject = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed);
        checks.push({
          name: 'config_file_integrity',
          layer: 'config',
          status: validObject && hash === options.expectedConfigHash ? 'healthy' : 'unhealthy',
          message: validObject && hash === options.expectedConfigHash ? 'Config hash and YAML structure verified' : 'Config hash or YAML structure mismatch',
        });
      } catch {
        checks.push({ name: 'config_file_integrity', layer: 'config', status: 'unhealthy', message: 'Config file cannot be verified' });
      }
    } else {
      checks.push({ name: 'config_file_integrity', layer: 'config', status: 'unknown', message: 'No expected config hash supplied' });
    }

    // 1. Controller reachable (runtime layer, but config safety depends on it)
    let controllerOk = false;
    try {
      const version = await client.getVersion({ timeoutMs: deadline, signal: controller.signal });
      if (version && version.version) {
        controllerOk = true;
        checks.push({ name: 'controller_reachable', layer: 'runtime', status: 'healthy', message: `Mihomo ${version.version}` });
      } else {
        checks.push({ name: 'controller_reachable', layer: 'runtime', status: 'unhealthy', message: 'Controller returned empty version' });
      }
    } catch (err) {
      checks.push({
        name: 'controller_reachable',
        layer: 'runtime',
        status: 'unhealthy',
        message: err instanceof ClashControlMcpError ? err.message : 'Cannot reach Mihomo controller',
      });
    }

    // If controller is unreachable, skip remaining checks
    if (!controllerOk) {
      checks.push({ name: 'proxy_groups', layer: 'runtime', status: 'unknown', message: 'Skipped - controller unreachable' });
      checks.push({ name: 'runtime_mode', layer: 'runtime', status: 'unknown', message: 'Skipped - controller unreachable' });
      checks.push({ name: 'proxy_port_listening', layer: 'runtime', status: 'unknown', message: 'Skipped - controller unreachable' });
      return {
        healthy: false,
        state: 'UNHEALTHY',
        checks,
        summary: 'Controller unreachable - cannot verify runtime health',
      };
    }

    // --- Layer 2: Runtime health ---

    // 2. Proxy groups valid
    try {
      const proxies = await client.getProxies({ timeoutMs: deadline, signal: controller.signal });
      const groups = Object.entries(proxies.proxies).filter(
        ([, p]) => p.type === 'Selector' || p.type === 'URLTest' || p.type === 'Fallback' || p.type === 'LoadBalance'
      );
      checks.push({
        name: 'proxy_groups',
        layer: 'runtime',
        status: 'healthy',
        message: `${groups.length} proxy group(s) available`,
      });
    } catch (err) {
      if (controller.signal.aborted) {
        checks.push({ name: 'proxy_groups', layer: 'runtime', status: 'unknown', message: 'Health check timed out' });
      } else {
        checks.push({
          name: 'proxy_groups',
          layer: 'runtime',
          status: 'unhealthy',
          message: err instanceof ClashControlMcpError ? err.message : 'Cannot read proxy groups',
        });
      }
    }

    // 3. Runtime mode correct
    try {
      const config = await client.getConfigs({ timeoutMs: deadline, signal: controller.signal });
      const mode = config.mode ?? 'unknown';
      checks.push({
        name: 'runtime_mode',
        layer: 'runtime',
        status: mode === 'rule' || mode === 'global' || mode === 'direct' ? 'healthy' : 'unhealthy',
        message: `Mode: ${mode}`,
      });
    } catch (err) {
      if (controller.signal.aborted) {
        checks.push({ name: 'runtime_mode', layer: 'runtime', status: 'unknown', message: 'Health check timed out' });
      } else {
        checks.push({
          name: 'runtime_mode',
          layer: 'runtime',
          status: 'unhealthy',
          message: err instanceof ClashControlMcpError ? err.message : 'Cannot read runtime config',
        });
      }
    }

    // 4. Proxy port listening (actual localhost TCP probe, not config presence)
    try {
      const config = await client.getConfigs({ timeoutMs: deadline, signal: controller.signal });
      const ports = [config['mixed-port'], config['port'], config['socks-port']].filter((p): p is number => typeof p === 'number' && p > 0);
      const listening = ports.length > 0 && await isAnyPortListening(ports, controller.signal);
      checks.push({
        name: 'proxy_port_listening',
        layer: 'runtime',
        status: listening ? 'healthy' : 'unhealthy',
        message: listening ? `Listening port found among: ${ports.join(', ')}` : 'No configured proxy port is accepting local TCP connections',
      });
    } catch {
      checks.push({ name: 'proxy_port_listening', layer: 'runtime', status: 'unknown', message: 'Cannot check ports' });
    }

    // --- Layer 3: Network health ---
    if (options?.requireNetworkChecks !== false) {
      checks.push(await checkDnsResolution(controller.signal));
      checks.push(await checkDefaultGateway(controller.signal));
      checks.push(await checkAllowlistedProxyUrl(client, deadline, controller.signal));
      checks.push({
        name: 'verge_gui_sync',
        layer: 'network',
        status: options?.vergeGuiSyncVerified === true ? 'healthy' : 'unhealthy',
        message: options?.vergeGuiSyncVerified === true
          ? 'Authenticated Clash Verge Adapter verified memory state and queued a GUI refresh'
          : 'No authenticated Clash Verge GUI synchronization evidence was supplied',
      });
    }

    // Determine overall state
    const runtimeFailures = checks.filter((c) => c.layer === 'runtime' && c.status === 'unhealthy');
    const configFailures = checks.filter((c) => c.layer === 'config' && c.status === 'unhealthy');
    const networkFailures = checks.filter((c) => c.layer === 'network' && c.status === 'unhealthy');

    let state: OverallHealthState;
    let healthy: boolean;

    if (configFailures.length > 0) {
      state = 'UNHEALTHY';
      healthy = false;
    } else if (runtimeFailures.length > 0 || networkFailures.length > 0) {
      // Config is safe but runtime has issues
      state = 'CONFIG_SAFE_BUT_RUNTIME_UNHEALTHY';
      healthy = false;
    } else {
      state = 'HEALTHY';
      healthy = true;
    }

    const failed = checks.filter((c) => c.status === 'unhealthy');
    const summary = healthy
      ? 'All health checks passed'
      : `Failed: ${failed.map((c) => c.name).join(', ')}`;

    return { healthy, state, checks, summary };
  } finally {
    clearTimeout(timeout);
  }
}

async function checkDnsResolution(signal: AbortSignal): Promise<HealthCheck> {
  if (signal.aborted) return { name: 'dns_resolution', layer: 'network', status: 'unknown', message: 'Health check timed out' };
  try {
    const addresses = await lookup(SAFE_DNS_PROBE_HOST, { all: true });
    const healthy = addresses.length > 0;
    return {
      name: 'dns_resolution',
      layer: 'network',
      status: healthy ? 'healthy' : 'unhealthy',
      message: healthy
        ? `${SAFE_DNS_PROBE_HOST} resolved through the system resolver`
        : `${SAFE_DNS_PROBE_HOST} returned no addresses`,
    };
  } catch (error) {
    return {
      name: 'dns_resolution',
      layer: 'network',
      status: 'unhealthy',
      message: `System DNS resolution failed: ${error instanceof Error ? error.message : 'unknown error'}`,
    };
  }
}

async function checkDefaultGateway(signal: AbortSignal): Promise<HealthCheck> {
  if (signal.aborted) return { name: 'default_gateway', layer: 'network', status: 'unknown', message: 'Health check timed out' };
  try {
    const os = platform();
    const { command, args } = os === 'darwin'
      ? { command: '/sbin/route', args: ['-n', 'get', 'default'] }
      : os === 'linux'
        ? { command: 'ip', args: ['route', 'show', 'default'] }
        : os === 'win32'
          ? { command: 'route', args: ['print', '0.0.0.0'] }
          : { command: '', args: [] };
    if (!command) {
      return { name: 'default_gateway', layer: 'network', status: 'unknown', message: `Default route probe is unsupported on ${os}` };
    }
    const output = await execFileText(command, args, 2_000, signal);
    const gateway = os === 'darwin'
      ? output.match(/^\s*gateway:\s*(\S+)/m)?.[1]
      : output.match(/\bdefault\b[^\n]*/i)?.[0] ?? output.match(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)/m)?.[1];
    const healthy = typeof gateway === 'string' && gateway.length > 0;
    return {
      name: 'default_gateway',
      layer: 'network',
      status: healthy ? 'healthy' : 'unhealthy',
      message: healthy ? 'A usable default route is present' : 'No default route was found',
    };
  } catch (error) {
    return {
      name: 'default_gateway',
      layer: 'network',
      status: 'unhealthy',
      message: `Default route probe failed: ${error instanceof Error ? error.message : 'unknown error'}`,
    };
  }
}

async function checkAllowlistedProxyUrl(
  client: MihomoClient,
  deadlineMs: number,
  signal: AbortSignal,
): Promise<HealthCheck> {
  if (signal.aborted) return { name: 'allowlisted_test_url', layer: 'network', status: 'unknown', message: 'Health check timed out' };
  try {
    const result = await client.getProxyDelay('GLOBAL', SAFE_PROXY_PROBE_URL, Math.min(deadlineMs, 5_000));
    const healthy = typeof result.delay === 'number' && result.delay > 0;
    return {
      name: 'allowlisted_test_url',
      layer: 'network',
      status: healthy ? 'healthy' : 'unhealthy',
      message: healthy
        ? `Allowlisted proxy probe succeeded in ${result.delay} ms`
        : result.message ?? 'Allowlisted proxy probe returned no usable delay',
    };
  } catch (error) {
    return {
      name: 'allowlisted_test_url',
      layer: 'network',
      status: 'unhealthy',
      message: `Allowlisted proxy probe failed: ${error instanceof Error ? error.message : 'unknown error'}`,
    };
  }
}

function execFileText(command: string, args: string[], timeoutMs: number, signal: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(command, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 256 * 1024, signal }, (error, stdout) => {
      if (error) reject(error);
      else resolve(stdout);
    });
  });
}

async function isAnyPortListening(ports: number[], signal: AbortSignal): Promise<boolean> {
  for (const port of ports) {
    if (signal.aborted) return false;
    const listening = await new Promise<boolean>((resolve) => {
      const socket = connect({ host: '127.0.0.1', port });
      let settled = false;
      const finish = (value: boolean) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener('abort', onAbort);
        socket.destroy();
        resolve(value);
      };
      const onAbort = () => finish(false);
      signal.addEventListener('abort', onAbort, { once: true });
      socket.setTimeout(500, () => finish(false));
      socket.once('connect', () => finish(true));
      socket.once('error', () => finish(false));
    });
    if (listening) return true;
  }
  return false;
}

/**
 * Check if a health check result indicates the config is safe
 * even if the runtime is not fully healthy.
 *
 * Per §12.6: if config is safe but runtime/network fails,
 * can enter CONFIG_SAFE_BUT_RUNTIME_UNHEALTHY.
 */
export function isConfigSafe(result: HealthCheckResult): boolean {
  // Config is "safe" if there are no config-layer failures
  const configFailures = result.checks.filter((c) => c.layer === 'config' && c.status === 'unhealthy');
  return configFailures.length === 0;
}
