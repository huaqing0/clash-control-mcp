/**
 * Tool: clash.doctor
 * Comprehensive diagnostic: checks Mihomo connectivity, Verge detection,
 * privileged service, TUN, system proxy, and common issues.
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { execSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { redactValue, redactString } from '../redaction.js';
import { normalizeError } from '../errors.js';

export interface DoctorResult {
  healthy: boolean;
  checks: Array<{
    name: string;
    status: 'pass' | 'fail' | 'warn';
    message: string;
    details?: unknown;
  }>;
}

export async function runDoctor(
  client: MihomoClient,
  detection: VergeDetectionResult
): Promise<DoctorResult> {
  const checks: DoctorResult['checks'] = [];

  // 1. Mihomo controller connectivity
  try {
    const version = await client.getVersion();
    checks.push({
      name: 'mihomo_controller',
      status: 'pass',
      message: `Connected to Mihomo ${version.version}`,
    });
  } catch (err) {
    checks.push({
      name: 'mihomo_controller',
      status: 'fail',
      message: `Cannot connect to Mihomo controller: ${normalizeError(err)}`,
    });
  }

  // 2. Mihomo config
  try {
    const config = await client.getConfigs();
    const cfg = config as Record<string, unknown>;
    checks.push({
      name: 'mihomo_config',
      status: 'pass',
      message: `mode=${cfg.mode}, port=${cfg['mixed-port']}, tun=${typeof cfg.tun === 'object' ? 'on' : 'off'}`,
    });
  } catch (err) {
    checks.push({
      name: 'mihomo_config',
      status: 'fail',
      message: `Cannot read Mihomo config: ${normalizeError(err)}`,
    });
  }

  // 3. Verge detection
  if (detection.detected) {
    checks.push({
      name: 'verge_detection',
      status: 'pass',
      message: `Clash Verge Rev ${detection.appVersion} detected`,
      details: {
        configRoot: detection.configRoot,
        clashCore: detection.clashCore,
        compatibility: detection.compatibility,
      },
    });
  } else {
    checks.push({
      name: 'verge_detection',
      status: 'fail',
      message: 'Clash Verge Rev not detected',
    });
  }

  // 4. Active profile
  if (detection.activeProfile) {
    checks.push({
      name: 'active_profile',
      status: 'pass',
      message: `Active profile: ${detection.activeProfile.name ?? detection.activeProfile.uid} (${detection.activeProfile.type})`,
    });
  } else {
    checks.push({
      name: 'active_profile',
      status: 'warn',
      message: 'No active profile found',
    });
  }

  // 5. Privileged service
  if (detection.privilegedServiceInstalled) {
    checks.push({
      name: 'privileged_service',
      status: 'pass',
      message: `Privileged service installed: ${detection.privilegedServiceName}`,
    });
  } else {
    checks.push({
      name: 'privileged_service',
      status: 'warn',
      message: 'Privileged service not installed - TUN and system proxy may require manual setup',
    });
  }

  // 6. Unix socket
  if (detection.unixSocket) {
    checks.push({
      name: 'unix_socket',
      status: existsSync(detection.unixSocket) ? 'pass' : 'warn',
      message: `Unix socket: ${detection.unixSocket}`,
    });
  }

  // 7. System proxy (macOS)
  try {
    const proxyOutput = execSync('networksetup -getwebproxy "Wi-Fi" 2>/dev/null', { encoding: 'utf-8' });
    if (proxyOutput.includes('Enabled: Yes')) {
      checks.push({
        name: 'system_proxy',
        status: 'pass',
        message: 'System proxy is enabled',
      });
    } else {
      checks.push({
        name: 'system_proxy',
        status: 'warn',
        message: 'System proxy is not enabled',
      });
    }
  } catch {
    checks.push({
      name: 'system_proxy',
      status: 'warn',
      message: 'Cannot check system proxy state',
    });
  }

  // 8. Compatibility
  if (detection.compatibility === 'unsupported') {
    checks.push({
      name: 'version_compatibility',
      status: 'fail',
      message: `Verge ${detection.appVersion} is below minimum ${detection.minimumSupportedVersion}`,
    });
  } else if (detection.compatibility === 'compatible') {
    checks.push({
      name: 'version_compatibility',
      status: 'warn',
      message: `Verge ${detection.appVersion} is compatible but not tested (tested: ${detection.testedVersions.join(', ')})`,
    });
  } else {
    checks.push({
      name: 'version_compatibility',
      status: 'pass',
      message: `Verge ${detection.appVersion} is a tested version`,
    });
  }

  const hasFail = checks.some((c) => c.status === 'fail');

  return redactValue({
    healthy: !hasFail,
    checks,
  }) as DoctorResult;
}
