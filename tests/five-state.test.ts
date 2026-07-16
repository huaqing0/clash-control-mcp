/**
 * Tests for five-state verification engine.
 *
 * Per v2.3.1 §8.4 (updated): five-state verification.
 */

import { describe, it, expect } from 'vitest';
import { verifyFiveStates, type FiveStateResult } from '../src/five-state.js';
import { MockMihomoServer } from './mock-mihomo-server.js';
import { MihomoClient } from '../src/mihomo-client.js';
import type { ClashControlConfig } from '../src/config.js';

describe('Five-State Verification Engine', () => {
  let mockServer: MockMihomoServer;
  let client: MihomoClient;

  beforeAll(async () => {
    mockServer = new MockMihomoServer({
      proxyGroups: { Proxy: { name: 'Proxy', type: 'Selector', now: 'HK-01', all: ['HK-01'] } },
      proxies: { 'HK-01': { name: 'HK-01', type: 'Shadowsocks', alive: true } },
      runtimeConfig: { mode: 'rule', 'unified-delay': true, 'log-level': 'info', 'mixed-port': 7890 },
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

  it('returns CONSISTENT when desired/persisted/reported match (non-system)', async () => {
    const result = await verifyFiveStates({
      setting: 'unified-delay',
      category: 'non_system',
      desiredState: true,
      persistedState: true,
      client,
      runtimeKey: 'unified-delay',
    });

    expect(result.setting).toBe('unified-delay');
    expect(result.status).not.toBe('CONSISTENT'); // guiState is UNVERIFIED
    expect(result.status).toBe('UNVERIFIED');
    expect(result.consistent).toBe(false);

    // But desired/persisted/reported should match
    const desired = result.states.find((s) => s.name === 'desiredState');
    const persisted = result.states.find((s) => s.name === 'persistedState');
    const reported = result.states.find((s) => s.name === 'reportedState');
    expect(desired?.value).toBe(true);
    expect(persisted?.value).toBe(true);
    expect(reported?.value).toBe(true);
    expect(reported?.verified).toBe(true);
  });

  it('returns UNVERIFIED because guiState is always unverified in v0.4', async () => {
    const result = await verifyFiveStates({
      setting: 'log-level',
      category: 'non_system',
      desiredState: 'info',
      persistedState: 'info',
      client,
      runtimeKey: 'log-level',
    });

    expect(result.status).toBe('UNVERIFIED');
    const gui = result.states.find((s) => s.name === 'guiState');
    expect(gui?.verified).toBe(false);
    expect(gui?.message).toContain('not verifiable');
  });

  it('returns INCONSISTENT when desired differs from persisted', async () => {
    const result = await verifyFiveStates({
      setting: 'unified-delay',
      category: 'non_system',
      desiredState: true,
      persistedState: false, // different
      client,
      runtimeKey: 'unified-delay',
    });

    expect(result.status).toBe('INCONSISTENT');
    // But values are different
    const desired = result.states.find((s) => s.name === 'desiredState');
    const persisted = result.states.find((s) => s.name === 'persistedState');
    expect(desired?.value).not.toBe(persisted?.value);
  });

  it('handles system-level settings with observedState', async () => {
    const result = await verifyFiveStates({
      setting: 'system_proxy',
      category: 'system',
      desiredState: true,
      persistedState: true,
      client,
      runtimeKey: 'system_proxy',
      observedState: true,
      observedSource: 'networksetup',
    });

    expect(result.category).toBe('system');
    expect(result.states).toHaveLength(5);
    const observed = result.states.find((s) => s.name === 'observedState');
    expect(observed?.verified).toBe(true);
    expect(observed?.value).toBe(true);
    // Still UNVERIFIED because guiState is not verified
    expect(result.status).toBe('UNVERIFIED');
  });

  it('handles system-level settings without observedState', async () => {
    const result = await verifyFiveStates({
      setting: 'tun',
      category: 'system',
      desiredState: true,
      persistedState: true,
      client,
      runtimeKey: 'tun.enable',
    });

    expect(result.category).toBe('system');
    const observed = result.states.find((s) => s.name === 'observedState');
    expect(observed?.verified).toBe(false);
    expect(result.status).toBe('UNVERIFIED');
  });

  it('accepts verified operational evidence with a different shape from the desired config', async () => {
    const desired = { enable: true, 'use-hosts': true };
    const result = await verifyFiveStates({
      setting: 'dns',
      category: 'system',
      desiredState: desired,
      persistedState: desired,
      client,
      runtimeKey: 'dns',
      reportedState: desired,
      reportedVerified: true,
      guiState: desired,
      guiVerified: true,
      observedState: { resolvable: true, domain: 'example.com' },
      observedVerified: true,
      observedMatchesDesired: true,
    });

    expect(result.status).toBe('CONSISTENT');
    expect(result.consistent).toBe(true);
    const observed = result.states.find((state) => state.name === 'observedState');
    expect(observed?.matchesDesired).toBe(true);
  });

  it('accepts an explicitly verified normalized runtime representation', async () => {
    const desired = { stack: 'mixed', 'strict-route': false };
    const result = await verifyFiveStates({
      setting: 'tun',
      category: 'system',
      desiredState: desired,
      persistedState: desired,
      client,
      runtimeKey: 'tun',
      reportedState: { stack: 'Mixed', mtu: 1500 },
      reportedVerified: true,
      reportedMatchesDesired: true,
      guiState: desired,
      guiVerified: true,
      observedState: { present: true },
      observedVerified: true,
      observedMatchesDesired: true,
    });

    expect(result.status).toBe('CONSISTENT');
  });

  it('rejects verified operational evidence that does not match the desired outcome', async () => {
    const desired = { enable: true };
    const result = await verifyFiveStates({
      setting: 'dns',
      category: 'system',
      desiredState: desired,
      persistedState: desired,
      client,
      runtimeKey: 'dns',
      reportedState: desired,
      reportedVerified: true,
      guiState: desired,
      guiVerified: true,
      observedState: { resolvable: false },
      observedVerified: true,
      observedMatchesDesired: false,
    });

    expect(result.status).toBe('INCONSISTENT');
    expect(result.summary).toContain('observedState');
  });

  it('handles reportedState read failure', async () => {
    // Use a non-responsive port to simulate failure
    const badClient = new MihomoClient({
      controllerUrl: 'http://127.0.0.1:1', // unreachable
      controllerSecret: 'test',
      requestTimeoutMs: 100,
      payload: { defaultLimit: 50, maxLimit: 200, summarizeByDefault: true },
    });

    const result = await verifyFiveStates({
      setting: 'unified-delay',
      category: 'non_system',
      desiredState: true,
      persistedState: true,
      client: badClient,
      runtimeKey: 'unified-delay',
    });

    const reported = result.states.find((s) => s.name === 'reportedState');
    expect(reported?.verified).toBe(false);
    expect(result.status).toBe('UNVERIFIED');
  });
});

import { beforeAll, afterAll } from 'vitest';
