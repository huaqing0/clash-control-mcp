/**
 * Tests for v0.4 Verge Settings Adapter tools (post-整改).
 *
 * Per 整改任务单:
 *   P0-1: Tools use full transaction infrastructure
 *   P0-2: Failure -> rollback -> RECOVERY_REQUIRED
 *   P0-3: Five-state verification from real file re-read
 *   P0-4: TUN/DNS Strategic Merge preserves fields
 *   P0-5: Strong confirmation with nonce
 *   P0-6: Capability gate driven by auditable evidence (no testBypass)
 *   P1-1: Owner semantics (DNS switch vs DNS kernel block, etc.)
 *   P1-3: MCP isError for error results
 *   P1-4: No fake types
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { MockMihomoServer } from './mock-mihomo-server.js';
import { MihomoClient } from '../src/mihomo-client.js';
import { setUnifiedDelay, setLogLevel, setIpv6, configureTun, configureDnsOverride, configurePorts, configureLanAccess, configureLanAccessWithAdapter, modifySettingWithAdapter, SETTING_DEFS } from '../src/tools/verge-settings.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';
import type { ClashControlConfig } from '../src/config.js';
import type { VergeSettingsExecutionContext } from '../src/tools/verge-settings.js';
import { ErrorCode } from '../src/errors.js';

describe('v0.4 Verge Settings Adapter (post-整改)', () => {
  let mockServer: MockMihomoServer;
  let client: MihomoClient;
  let tempDir: string;
  let configYamlPath: string;

  const sampleConfigYaml = `
unified-delay: false
log-level: info
ipv6: false
allow-lan: false
mode: rule
mixed-port: 7890
tun:
  enable: false
  stack: system
  dns-hijack:
    - 0.0.0.0:53
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 8.8.8.8
    - 1.1.1.1
`;

  beforeAll(async () => {
    mockServer = new MockMihomoServer({
      proxyGroups: { Proxy: { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01'] } },
      proxies: { 'HK-01': { name: 'HK-01', type: 'Shadowsocks', alive: true } },
      runtimeConfig: { mode: 'rule', 'unified-delay': false, 'log-level': 'info', 'mixed-port': 7890 },
    });
    await mockServer.start();
    const config: ClashControlConfig = {
      controllerUrl: mockServer.url,
      controllerSecret: 'test-secret',
      requestTimeoutMs: 5000,
      payload: { defaultLimit: 50, maxLimit: 200, summarizeByDefault: true },
    };
    client = new MihomoClient(config);
  });

  afterAll(async () => {
    await mockServer.stop();
  });

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'ccm-v04-fix-'));
    configYamlPath = join(tempDir, 'config.yaml');
    writeFileSync(configYamlPath, sampleConfigYaml, 'utf-8');
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  function makeDetection(): VergeDetectionResult {
    return {
      detected: true,
      appVersion: '2.5.1',
      mihomoVersion: 'v1.19.25',
      executablePath: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
      configRoot: tempDir,
      isPortable: false,
      profilesYaml: null,
      activeProfile: null,
      activeProfilePath: null,
      vergeYamlPath: join(tempDir, 'verge.yaml'),
      vergeYaml: {},
      generatedConfigPath: null,
      configYamlPath,
      clashCore: 'verge-mihomo',
      unixSocket: null,
      privilegedServiceInstalled: false,
      privilegedServiceName: null,
      hasMultipleInstallations: false,
      compatibility: 'tested',
      testedVersions: ['2.5.1'],
      minimumSupportedVersion: '2.0.0',
      notes: [],
    };
  }

  const enabledContext: VergeSettingsExecutionContext = {
    capabilityEvidence: { verified: true, evidence: ['isolated temp-dir test'], blockedReason: '' },
    healthCheck: async () => ({ healthy: true, state: 'HEALTHY' as const, checks: [], summary: 'isolated test health' }),
  };

  // --- P0-6: Capability gate (always fails closed) ---

  describe('P0-6: capability gate (fail closed)', () => {
    it('set_unified_delay returns BLOCKED', async () => {
      const result = await setUnifiedDelay(client, makeDetection(), { value: true, confirmed: true });
      expect(result.status).toBe('BLOCKED');
      expect(result.toolVerificationLevel).toBe('BLOCKED_BY_CAPABILITY_GATE');
      expect(result.manualSteps).toBeDefined();
      // File NOT modified
      expect(readFileSync(configYamlPath, 'utf-8')).toContain('unified-delay: false');
    });

    it('set_log_level returns BLOCKED', async () => {
      const result = await setLogLevel(client, makeDetection(), { value: 'debug', confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });

    it('configure_tun returns BLOCKED', async () => {
      const result = await configureTun(client, makeDetection(), { patch: { enable: true }, confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });

    it('configure_dns_override returns BLOCKED', async () => {
      const result = await configureDnsOverride(client, makeDetection(), { patch: { 'enhanced-mode': 'redir-host' }, confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });

    it('configure_ports returns BLOCKED', async () => {
      const result = await configurePorts(client, makeDetection(), { value: 7891, confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });

    it('configure_lan_access returns BLOCKED', async () => {
      const result = await configureLanAccess(client, makeDetection(), { value: true, confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });

    it('set_ipv6 returns BLOCKED', async () => {
      const result = await setIpv6(client, makeDetection(), { value: true, confirmed: true });
      expect(result.status).toBe('BLOCKED');
    });
  });

  // --- P0-5: Strong confirmation nonce ---
  // Note: capability gate runs BEFORE confirmation check, so all tools
  // return BLOCKED in production regardless of confirmed value.
  // Nonce flow only works when capability gate is opened (future).

  describe('P0-5: strong confirmation', () => {
    it('configure_tun without confirmed returns BLOCKED (gate first)', async () => {
      const result = await configureTun(client, makeDetection(), { patch: { enable: true }, confirmed: false });
      expect(result.status).toBe('BLOCKED');
    });

    it('configure_lan_access without confirmed returns BLOCKED (gate first)', async () => {
      const result = await configureLanAccess(client, makeDetection(), { value: true, confirmed: false });
      expect(result.status).toBe('BLOCKED');
    });

    it('returns a structured strong-confirmation nonce on the verified Adapter path', async () => {
      const adapter = {
        setAllowLan: async () => { throw new Error('preview must not mutate'); },
      };
      const result = await configureLanAccessWithAdapter(
        client,
        makeDetection(),
        { value: false, confirmed: false },
        adapter,
      );
      expect(result.status).toBe('REJECTED');
      expect(result.confirmation).toMatchObject({
        risk: 'high',
        setting: 'allow-lan',
      });
      expect(result.confirmation?.nonce).toMatch(/^sc_/);
      expect(result.confirmation?.expiresAt).toBeGreaterThan(Date.now());
    });
  });

  // --- P0-4: Schema validation ---

  describe('P0-4: schema validation', () => {
    it('rejects invalid log-level value', async () => {
      const result = await setLogLevel(client, makeDetection(), { value: 'INVALID', confirmed: true });
      expect(result.status).toBe('REJECTED');
      expect(result.toolVerificationLevel).toBe('UNVERIFIED');
      expect(readFileSync(configYamlPath, 'utf8')).toContain('log-level: info');
    });

    it('SETTING_DEFS has schema validators for TUN', () => {
      const tunDef = SETTING_DEFS['tun'];
      expect(tunDef.validateValue).toBeDefined();
      const errors = tunDef.validateValue!({ stack: 'INVALID' });
      expect(errors.some((e) => e.includes('tun.stack'))).toBe(true);
    });

    it('SETTING_DEFS has schema validators for DNS', () => {
      const dnsDef = SETTING_DEFS['dns'];
      expect(dnsDef.validateValue).toBeDefined();
      const errors = dnsDef.validateValue!({ 'enhanced-mode': 'INVALID' });
      expect(errors.some((e) => e.includes('enhanced-mode'))).toBe(true);
    });

    it('SETTING_DEFS has schema validators for ports', () => {
      const portsDef = SETTING_DEFS['ports'];
      const errors = portsDef.validateValue!(-1);
      expect(errors.length).toBeGreaterThan(0);
    });

    it('accepts valid TUN patch', () => {
      const tunDef = SETTING_DEFS['tun'];
      const errors = tunDef.validateValue!({ enable: true, stack: 'system' });
      expect(errors).toHaveLength(0);
    });

    it('accepts valid DNS patch', () => {
      const dnsDef = SETTING_DEFS['dns'];
      const errors = dnsDef.validateValue!({ enable: true, 'enhanced-mode': 'fake-ip' });
      expect(errors).toHaveLength(0);
    });
  });

  // --- P1-1: Owner semantics ---

  describe('P1-1: owner semantics', () => {
    it('TUN tool targets config.yaml (kernel block, not enable_tun_mode switch)', () => {
      const tunDef = SETTING_DEFS['tun'];
      expect(tunDef.key).toBe('tun');
      expect(tunDef.runtimeKey).toBe('tun.enable');
    });

    it('DNS tool uses the DNS kernel block key, not enable_dns_settings switch', () => {
      const dnsDef = SETTING_DEFS['dns'];
      expect(dnsDef.key).toBe('dns');
      expect(dnsDef.runtimeKey).toBe('dns');
    });

    it('ports tool uses mixed-port key', () => {
      const portsDef = SETTING_DEFS['ports'];
      expect(portsDef.key).toBe('mixed-port');
    });

    it('allow_lan tool uses allow-lan key', () => {
      const lanDef = SETTING_DEFS['allow_lan'];
      expect(lanDef.key).toBe('allow-lan');
    });
  });

  describe('authenticated Adapter settings path', () => {
    it('commits a light-confirmed scalar through Verge memory, persistence and runtime states', async () => {
      const adapter = {
        setClashSetting: async (setting: string, value: unknown, expectedCurrent: unknown) => {
          expect(setting).toBe('unified-delay');
          expect(expectedCurrent).toBe(false);
          expect(value).toBe(true);
          return {
            ok: true,
            setting,
            previous: expectedCurrent,
            desiredState: value,
            memoryState: value,
            persistedState: value,
            runtimeState: value,
            appliedToRuntime: true,
            verified: true,
            guiRefreshEmitted: true,
            traySynced: true,
          };
        },
      };
      const result = await modifySettingWithAdapter(
        client,
        makeDetection(),
        'unified_delay',
        { value: true, confirmed: true },
        adapter,
      );
      expect(result.status).toBe('COMMITTED');
      expect(result.toolVerificationLevel).toBe('REAL_ENV_PASSED');
      expect(result.fiveState?.status).toBe('CONSISTENT');
    });

    it('does not crash when the Adapter omits a state field and verifies rollback instead', async () => {
      let callCount = 0;
      const adapter = {
        setClashSetting: async (setting: string, value: unknown, expectedCurrent: unknown) => {
          callCount += 1;
          if (callCount === 1) {
            return {
              ok: true,
              setting,
              previous: expectedCurrent,
              desiredState: value,
              memoryState: undefined,
              persistedState: value,
              runtimeState: value,
              appliedToRuntime: true,
              verified: true,
              guiRefreshEmitted: true,
              traySynced: true,
            };
          }
          return {
            ok: true,
            setting,
            previous: expectedCurrent,
            desiredState: value,
            memoryState: value,
            persistedState: value,
            runtimeState: value,
            appliedToRuntime: true,
            verified: true,
            guiRefreshEmitted: true,
            traySynced: true,
          };
        },
      };

      const result = await modifySettingWithAdapter(
        client,
        makeDetection(),
        'unified_delay',
        { value: true, confirmed: true },
        adapter,
      );

      expect(result.status).toBe('UNVERIFIED');
      expect(result.error?.code).toBe(ErrorCode.HEALTH_CHECK_FAILED);
      expect(callCount).toBe(2);
    });

    it('resolves DNS override content to dns_config.yaml when Clash Verge 2.5.1 stores it there', async () => {
      writeFileSync(join(tempDir, 'dns_config.yaml'), 'dns:\n  enable: true\n  enhanced-mode: fake-ip\n', 'utf8');
      const adapter = {
        setClashSetting: async () => { throw new Error('preview must not mutate'); },
      };
      const result = await modifySettingWithAdapter(
        client,
        makeDetection(),
        'dns',
        { patch: { 'enhanced-mode': 'redir-host' }, confirmed: false },
        adapter,
      );
      expect(result.status).toBe('REJECTED');
      expect(result.targetFile).toBe(join(tempDir, 'dns_config.yaml'));
      expect(result.owner).toBe('verge_dns_override');
      expect(result.confirmation?.nonce).toMatch(/^sc_/);
    });
  });

  // --- Security ---

  describe('security', () => {
    it('no secrets in BLOCKED output', async () => {
      const result = await setUnifiedDelay(client, makeDetection(), { value: true, confirmed: true });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
      expect(json).not.toContain('Bearer');
    });

    it('no secrets in REJECTED output', async () => {
      const result = await configureTun(client, makeDetection(), { patch: { enable: true }, confirmed: false });
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret');
      expect(json).not.toContain('Bearer');
    });

    it('BLOCKED result has manualSteps', async () => {
      const result = await setUnifiedDelay(client, makeDetection(), { value: true, confirmed: true });
      expect(result.manualSteps).toBeDefined();
      expect(result.manualSteps!.length).toBeGreaterThan(0);
    });
  });

  // --- P0-5: Nonce flow ---
  // Note: capability gate runs before nonce check in production.
  // Nonce flow is only reachable when gate is opened (future).

  describe('P0-5: nonce lifecycle', () => {
    it('first call without confirmed is BLOCKED by capability gate (not nonce)', async () => {
      const result = await configureLanAccess(client, makeDetection(), { value: true, confirmed: false });
      expect(result.status).toBe('BLOCKED');
    });

    it('calling with confirmed=true but no nonce is BLOCKED by capability gate', async () => {
      const result = await configureLanAccess(client, makeDetection(), { value: true, confirmed: true });
      // Capability gate blocks before nonce check
      expect(result.status).toBe('BLOCKED');
    });
  });

  describe('reachable isolated transaction paths', () => {
    it('persists a durable PENDING_RESTART record when reload fails', async () => {
      mockServer.updateConfig({ reloadShouldFail: true });
      const result = await setUnifiedDelay(client, makeDetection(), { value: true, confirmed: true }, enabledContext);
      expect(result.status).toBe('PENDING_RESTART');
      expect(result.transactionId).toMatch(/^tx_/);
      expect(readFileSync(configYamlPath, 'utf8')).toContain('unified-delay: true');
      expect(readFileSync(join(tempDir, '.clash-control-mcp', 'transactions', `${result.transactionId}.json`), 'utf8')).toContain('PENDING_RESTART');
      mockServer.updateConfig({ reloadShouldFail: false });
    });

    it('awaits rollback and restores the original file on reported-state mismatch', async () => {
      mockServer.updateConfig({ reloadShouldFail: false, runtimeConfig: { mode: 'rule', 'unified-delay': false, 'log-level': 'info', 'mixed-port': 7890 } });
      const rollbackContext: VergeSettingsExecutionContext = {
        ...enabledContext,
        reloadOwner: async () => true,
      };
      const result = await setUnifiedDelay(client, makeDetection(), { value: true, confirmed: true }, rollbackContext);
      expect(result.status).toBe('UNVERIFIED');
      expect(readFileSync(configYamlPath, 'utf8')).toContain('unified-delay: false');
    });

    it('runs strong confirmation and strategic merge without dropping existing TUN fields', async () => {
      const first = await configureTun(client, makeDetection(), { patch: { enable: true }, confirmed: false }, enabledContext);
      const nonce = first.confirmation?.nonce;
      expect(nonce).toBeTruthy();
      mockServer.updateConfig({ reloadShouldFail: true });
      const second = await configureTun(client, makeDetection(), { patch: { enable: true }, confirmed: true, confirmNonce: nonce }, enabledContext);
      expect(second.status).toBe('PENDING_RESTART');
      const config = readFileSync(configYamlPath, 'utf8');
      expect(config).toContain('enable: true');
      expect(config).toContain('stack: system');
      expect(config).toContain('dns-hijack:');
      mockServer.updateConfig({ reloadShouldFail: false });
    });
  });
});
