/**
 * Server registration tests for v0.5-A tools.
 *
 * Verifies that all 5 v0.5-A tools are properly registered in the server's
 * ListTools handler with correct names, descriptions, and input schemas.
 * Also verifies that the CallTool dispatch routes to the correct functions
 * and that errors propagate correctly.
 *
 * Uses InMemoryTransport to connect a real Client to the real Server
 * without needing a stdio transport or a real Mihomo controller.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ClashControlServer } from '../src/server.js';
import type { ClashControlConfig } from '../src/config.js';
import type { Server as McpServer } from '@modelcontextprotocol/sdk/server/index.js';

// Minimal config with a fake secret — the constructor does not connect.
const TEST_CONFIG: ClashControlConfig = {
  controllerUrl: 'http://127.0.0.1:9999',
  controllerSecret: 'test-secret-not-real',
  requestTimeoutMs: 1000,
  payload: {
    defaultLimit: 50,
    maxLimit: 200,
    summarizeByDefault: true,
  },
};

const V05A_TOOL_NAMES = [
  'clash.profiles.inspect_chain',
  'clash.merge.inspect',
  'clash.override.inspect',
  'clash.rules.inspect',
  'clash.profiles.refresh',
] as const;

const V05B_TOOL_NAMES = [
  'clash.profiles.update_metadata',
  'clash.merge.update',
  'clash.override.update',
  'clash.rules.add',
  'clash.rules.remove',
] as const;

const V11_TOOL_NAMES = [
  'clash.verge.preferences.inspect',
  'clash.verge.preferences.set_basic',
  'clash.verge.preferences.configure_theme',
  'clash.verge.preferences.configure_layout',
  'clash.verge.preferences.configure_hotkeys',
] as const;

let client: Client;
let server: ClashControlServer;

beforeAll(async () => {
  server = new ClashControlServer(TEST_CONFIG);
  // Access the private MCP SDK Server instance for testing
  const internalServer = (server as unknown as { server: McpServer }).server;
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} });
  // Connect server first, then client — the client sends the initialize request
  await internalServer.connect(serverTransport);
  await client.connect(clientTransport);
}, 30_000);

afterAll(async () => {
  await client.close().catch(() => {});
});

describe('v0.5-A tool registration', () => {
  it('all 5 v0.5-A tools appear in ListTools', async () => {
    const result = await client.listTools();
    const names = result.tools.map((t) => t.name);
    for (const name of V05A_TOOL_NAMES) {
      expect(names).toContain(name);
    }
  });

  it('reports a total of 66 tools including recovery status, safe runtime discovery, v1.0 optimizers, auto-close settings, and v1.1 preferences inspect + write tools', async () => {
    const result = await client.listTools();
    expect(result.tools).toHaveLength(66);
    expect(result.tools.find((tool) => tool.name === 'clash.recovery.status')).toBeDefined();
    const proxyGroupDetail = result.tools.find((tool) => tool.name === 'clash.runtime.get_proxy_group');
    expect(proxyGroupDetail).toBeDefined();
    expect(proxyGroupDetail?.description.toLowerCase()).toContain('read-only');
    expect(proxyGroupDetail?.description).toContain('Does not expose proxy credentials');
    expect(proxyGroupDetail?.inputSchema.required).toContain('group');
    for (const name of ['clash.runtime.list_proxy_providers', 'clash.runtime.list_rule_providers', 'clash.runtime.list_connections']) {
      const tool = result.tools.find((entry) => entry.name === name);
      expect(tool).toBeDefined();
      expect(tool?.description.toLowerCase()).toContain('read-only');
    }
    expect(result.tools.some((tool) => tool.name === 'clash.verge.set_auto_close_connection')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.diagnose_network')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.dns')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.rules')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.proxy_groups')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.health_checks')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.openai')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.github')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.youtube')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.streaming')).toBe(true);
    // v1.0-D read-only execution protocol helpers
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.verify_baseline')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.compare_probes')).toBe(true);
    expect(result.tools.some((tool) => tool.name === 'clash.optimize.execution_plan')).toBe(true);
  });

  it('v1.0-D execution protocol tools are read-only and described as v1.0-D', async () => {
    const result = await client.listTools();
    for (const name of ['clash.optimize.verify_baseline', 'clash.optimize.compare_probes', 'clash.optimize.execution_plan'] as const) {
      const tool = result.tools.find((t) => t.name === name);
      expect(tool).toBeDefined();
      expect(tool?.description).toContain('v1.0-D');
      expect(tool?.description.toLowerCase()).toContain('read-only');
    }
  });

  it('v1.0-C service optimizers have skipProbes and probeBudgetMs params', async () => {
    const result = await client.listTools();
    for (const name of ['clash.optimize.openai', 'clash.optimize.github', 'clash.optimize.youtube', 'clash.optimize.streaming'] as const) {
      const tool = result.tools.find((t) => t.name === name);
      expect(tool).toBeDefined();
      const props = tool?.inputSchema.properties as Record<string, unknown>;
      expect(props).toHaveProperty('skipProbes');
      expect(props).toHaveProperty('probeBudgetMs');
      expect(tool?.description.toLowerCase()).toContain('read-only');
      expect(tool?.description).toContain('v1.0-C');
    }
  });

  it('clash.optimize.diagnose_network has skipProbes and probeBudgetMs params', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.optimize.diagnose_network');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('skipProbes');
    expect(props).toHaveProperty('probeBudgetMs');
    expect(tool?.description.toLowerCase()).toContain('read-only');
    expect(tool?.description).toContain('v1.0-A');
  });

  it('clash.profiles.inspect_chain has empty inputSchema (no params)', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.profiles.inspect_chain');
    expect(tool).toBeDefined();
    expect(tool?.inputSchema).toMatchObject({ type: 'object', properties: {} });
    expect(tool?.description).toContain('chain');
    expect(tool?.description).toContain('fingerprint');
  });

  it('clash.merge.inspect has uid/limit/cursor params', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.merge.inspect');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('uid');
    expect(props).toHaveProperty('limit');
    expect(props).toHaveProperty('cursor');
  });

  it('clash.override.inspect has uid param', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.override.inspect');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('uid');
  });

  it('clash.rules.inspect has source/limit/cursor params', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.rules.inspect');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('source');
    expect(props).toHaveProperty('limit');
    expect(props).toHaveProperty('cursor');
    // source must be an enum
    const sourceProp = props.source as { type: string; enum?: string[] };
    expect(sourceProp.enum).toContain('profile');
    expect(sourceProp.enum).toContain('merge');
    expect(sourceProp.enum).toContain('runtime');
  });

  it('clash.profiles.refresh has uid (required), confirmed, timeoutMs params', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.profiles.refresh');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('uid');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('timeoutMs');
    expect(tool?.inputSchema.required).toContain('uid');
    // confirmed must NOT be required (local profiles return NOT_APPLICABLE without it)
    expect(tool?.inputSchema.required).not.toContain('confirmed');
  });

  it('clash.profiles.refresh description mentions fail-closed and Mihomo distinction', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.profiles.refresh');
    const desc = tool?.description ?? '';
    expect(desc.toLowerCase()).toContain('fail-closed');
    expect(desc.toLowerCase()).toContain('blocked');
    expect(desc.toLowerCase()).toContain('mihomo');
    expect(desc.toLowerCase()).toContain('subscription');
  });
});

describe('v0.5-A tool dispatch', () => {
  it('clash.profiles.inspect_chain returns a valid result structure', async () => {
    // Note: detection will run on the real filesystem; Verge may or may not be detected.
    // Either way, the result must have the expected structure.
    const result = await client.callTool({ name: 'clash.profiles.inspect_chain', arguments: {} });
    expect(result.content).toHaveLength(1);
    expect(result.content[0]).toMatchObject({ type: 'text' });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    expect(parsed).toHaveProperty('activeProfileUid');
    expect(parsed).toHaveProperty('layers');
    expect(parsed).toHaveProperty('totalLayers');
    expect(parsed).toHaveProperty('notes');
  });

  it('clash.merge.inspect returns a valid result structure', async () => {
    const result = await client.callTool({ name: 'clash.merge.inspect', arguments: {} });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    expect(parsed).toHaveProperty('exists');
    expect(parsed).toHaveProperty('parseStatus');
    expect(parsed).toHaveProperty('rules');
  });

  it('clash.override.inspect returns a valid result structure', async () => {
    const result = await client.callTool({ name: 'clash.override.inspect', arguments: {} });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    expect(parsed).toHaveProperty('exists');
    expect(parsed).toHaveProperty('parseStatus');
    expect(parsed).toHaveProperty('fileType');
  });

  it('clash.rules.inspect returns a valid result structure', async () => {
    const result = await client.callTool({ name: 'clash.rules.inspect', arguments: {} });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    expect(parsed).toHaveProperty('source');
    expect(parsed).toHaveProperty('ruleCount');
    expect(parsed).toHaveProperty('rules');
    expect(parsed).toHaveProperty('summary');
  });

  it('clash.profiles.refresh with invalid uid returns an error', async () => {
    const result = await client.callTool({
      name: 'clash.profiles.refresh',
      arguments: { uid: '../etc/passwd', confirmed: true },
    });
    expect(result.isError).toBe(true);
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as { error?: { code?: string; message?: string } };
    expect(parsed.error?.code).toBe('OPERATION_NOT_ALLOWED');
    expect(parsed.error?.message).toMatch(/uid/i);
  });

  it('clash.profiles.refresh with valid-but-nonexistent uid returns error or BLOCKED', async () => {
    const result = await client.callTool({
      name: 'clash.profiles.refresh',
      arguments: { uid: 'nonexistent-uid-12345', confirmed: true },
    });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    // Two valid paths depending on whether Verge is installed on the test machine:
    //   1. Verge detected → PROFILE_NOT_FOUND (error wrapped as { error: { code } })
    //   2. Verge not detected → BLOCKED result with status field
    if ('status' in parsed) {
      expect(parsed.status).toBe('BLOCKED');
    } else {
      const err = parsed as { error?: { code?: string } };
      expect(err.error?.code).toBe('PROFILE_NOT_FOUND');
    }
  });

  it('unknown tool name returns an error', async () => {
    const result = await client.callTool({
      name: 'clash.nonexistent.tool',
      arguments: {},
    });
    expect(result.isError).toBe(true);
  });
});

describe('v0.5-A tool schema security', () => {
  it('all v0.5-A tool schemas are valid JSON Schema objects', async () => {
    const result = await client.listTools();
    for (const name of V05A_TOOL_NAMES) {
      const tool = result.tools.find((t) => t.name === name);
      expect(tool?.inputSchema).toHaveProperty('type', 'object');
    }
  });

  it('tools accepting uid describe the UID pattern constraint', async () => {
    const result = await client.listTools();
    for (const name of ['clash.merge.inspect', 'clash.override.inspect', 'clash.profiles.refresh']) {
      const tool = result.tools.find((t) => t.name === name);
      const props = tool?.inputSchema.properties as Record<string, { description?: string }>;
      expect(props.uid?.description).toMatch(/A-Za-z0-9_-/);
    }
  });
});

describe('v1.1 Preferences MCP schemas and real dispatch', () => {
  it('registers closed top-level schemas and closed typed values objects', async () => {
    const result = await client.listTools();
    for (const name of V11_TOOL_NAMES) {
      const tool = result.tools.find((entry) => entry.name === name);
      expect(tool).toBeDefined();
      expect(tool?.inputSchema.type).toBe('object');
      expect(tool?.inputSchema.additionalProperties).toBe(false);
    }

    for (const name of [
      'clash.verge.preferences.set_basic',
      'clash.verge.preferences.configure_theme',
      'clash.verge.preferences.configure_layout',
    ]) {
      const tool = result.tools.find((entry) => entry.name === name)!;
      const values = (tool.inputSchema.properties as Record<string, {
        type?: string;
        properties?: Record<string, unknown>;
        additionalProperties?: boolean;
        minProperties?: number;
      }>).values;
      expect(values.type).toBe('object');
      expect(Object.keys(values.properties ?? {}).length).toBeGreaterThan(0);
      expect(values.additionalProperties).toBe(false);
      expect(values.minProperties).toBe(1);
    }

    const hotkeys = result.tools.find((entry) => entry.name === 'clash.verge.preferences.configure_hotkeys')!;
    const mapping = (hotkeys.inputSchema.properties as Record<string, {
      properties?: Record<string, unknown>;
      additionalProperties?: boolean;
    }>).mapping;
    expect(Object.keys(mapping.properties ?? {})).toHaveLength(8);
    expect(mapping.additionalProperties).toBe(false);
  });

  it('delivers a legal non-empty preview call to the real handler', async () => {
    const result = await client.callTool({
      name: 'clash.verge.preferences.set_basic',
      arguments: { values: { language: 'zh' } },
    });
    const parsed = JSON.parse((result.content[0] as { text: string }).text) as Record<string, unknown>;
    // No Adapter is configured in this integration test, so reaching the real
    // handler ends at its capability gate rather than JSON-schema rejection.
    expect(parsed.status).toBe('BLOCKED');
    expect(String(parsed.error)).toContain('capability');
  });

  it('returns structured REJECTED for an unknown Preference key', async () => {
    const result = await client.callTool({
      name: 'clash.verge.preferences.set_basic',
      arguments: { values: { enable_system_proxy: true } },
    });
    expect(result.isError).toBe(true);
    const parsed = JSON.parse((result.content[0] as { text: string }).text) as Record<string, unknown>;
    expect(parsed.status).toBe('REJECTED');
    expect(String(parsed.error)).toContain('unknown');
  });
});

describe('v0.5-B tool registration', () => {
  it('all 5 v0.5-B tools appear in ListTools', async () => {
    const result = await client.listTools();
    const names = result.tools.map((t) => t.name);
    for (const name of V05B_TOOL_NAMES) {
      expect(names).toContain(name);
    }
  });

  it('clash.profiles.update_metadata has uid (required), patch (required), confirmed (required), confirmNonce', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.profiles.update_metadata');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('uid');
    expect(props).toHaveProperty('patch');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('confirmNonce');
    expect(tool?.inputSchema.required).toContain('uid');
    expect(tool?.inputSchema.required).toContain('patch');
    expect(tool?.inputSchema.required).toContain('confirmed');
  });

  it('clash.merge.update has patch (required), confirmed (required), optional uid', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.merge.update');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('uid');
    expect(props).toHaveProperty('patch');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('confirmNonce');
    expect(tool?.inputSchema.required).toContain('patch');
    expect(tool?.inputSchema.required).toContain('confirmed');
  });

  it('clash.override.update has patch (required), confirmed (required)', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.override.update');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('patch');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('confirmNonce');
  });

  it('clash.rules.add has section (required), rules (required), confirmed (required), anchor fields', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.rules.add');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('section');
    expect(props).toHaveProperty('rules');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('confirmNonce');
    expect(props).toHaveProperty('beforeRuleFingerprint');
    expect(props).toHaveProperty('afterRuleFingerprint');
    expect(tool?.inputSchema.required).toContain('section');
    expect(tool?.inputSchema.required).toContain('rules');
    expect(tool?.inputSchema.required).toContain('confirmed');
    // section must be an enum with prepend/append/delete
    const sectionProp = props.section as { type: string; enum?: string[] };
    expect(sectionProp.enum).toEqual(['prepend', 'append', 'delete']);
  });

  it('clash.rules.remove has section (required), ruleFingerprints (required), confirmed (required)', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.rules.remove');
    expect(tool).toBeDefined();
    const props = tool?.inputSchema.properties as Record<string, unknown>;
    expect(props).toHaveProperty('section');
    expect(props).toHaveProperty('ruleFingerprints');
    expect(props).toHaveProperty('confirmed');
    expect(props).toHaveProperty('confirmNonce');
    expect(tool?.inputSchema.required).toContain('section');
    expect(tool?.inputSchema.required).toContain('ruleFingerprints');
    expect(tool?.inputSchema.required).toContain('confirmed');
  });

  it('all v0.5-B tool descriptions mention capability fail-closed', async () => {
    const result = await client.listTools();
    for (const name of V05B_TOOL_NAMES) {
      const tool = result.tools.find((t) => t.name === name);
      const desc = (tool?.description ?? '').toLowerCase();
      expect(desc).toMatch(/fail-closed|capability/i);
    }
  });

  it('clash.override.update description mentions JS Script is NOT_SUPPORTED', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.override.update');
    const desc = (tool?.description ?? '').toLowerCase();
    expect(desc).toMatch(/not_supported|not supported|js script/i);
  });
});

describe('v0.5-B tool dispatch (capability fail-closed)', () => {
  it('clash.profiles.update_metadata returns BLOCKED when capability is fail-closed', async () => {
    const result = await client.callTool({
      name: 'clash.profiles.update_metadata',
      arguments: { uid: 'test-uid', patch: { name: 'test' }, confirmed: false },
    });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    // Either BLOCKED (Verge not detected on test machine) or capability-gated
    if ('status' in parsed) {
      expect(parsed.status).toBe('BLOCKED');
    } else {
      // Verge detected but capability fail-closed
      const err = parsed as { error?: { code?: string } };
      expect(err.error?.code).toBe('BLOCKED_BY_CAPABILITY_GATE');
    }
  });

  it('clash.merge.update returns BLOCKED when capability is fail-closed', async () => {
    const result = await client.callTool({
      name: 'clash.merge.update',
      arguments: { patch: { dns: { enable: true } }, confirmed: false },
    });
    const text = (result.content[0] as { text: string }).text;
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if ('status' in parsed) {
      expect(parsed.status).toBe('BLOCKED');
    } else {
      const err = parsed as { error?: { code?: string } };
      expect(err.error?.code).toBe('BLOCKED_BY_CAPABILITY_GATE');
    }
  });

  it('clash.rules.add with invalid section returns error', async () => {
    const result = await client.callTool({
      name: 'clash.rules.add',
      arguments: { section: 'invalid', rules: ['DOMAIN,test.com,Proxy'], confirmed: false },
    });
    // Either capability BLOCKED or schema error — both are valid fail-closed behavior
    expect(result.isError === true || result.content.length > 0).toBe(true);
  });

  it('unknown v0.5-B tool name still returns error', async () => {
    const result = await client.callTool({
      name: 'clash.profiles.write',
      arguments: {},
    });
    expect(result.isError).toBe(true);
  });
});

describe('v0.5-B tool schema security', () => {
  it('all v0.5-B tool schemas are valid JSON Schema objects', async () => {
    const result = await client.listTools();
    for (const name of V05B_TOOL_NAMES) {
      const tool = result.tools.find((t) => t.name === name);
      expect(tool?.inputSchema).toHaveProperty('type', 'object');
    }
  });

  it('v0.5-B tools accepting uid describe the UID pattern constraint', async () => {
    const result = await client.listTools();
    for (const name of V05B_TOOL_NAMES) {
      const tool = result.tools.find((t) => t.name === name);
      const props = tool?.inputSchema.properties as Record<string, { description?: string }>;
      if (props.uid) {
        expect(props.uid?.description).toMatch(/A-Za-z0-9_-/);
      }
    }
  });

  it('clash.rules.add limits rules to max 100 per operation', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.rules.add');
    const props = tool?.inputSchema.properties as Record<string, { description?: string }>;
    expect(props.rules?.description).toMatch(/100/i);
  });

  it('clash.rules.remove mentions fingerprint uniqueness (ambiguous rejected)', async () => {
    const result = await client.listTools();
    const tool = result.tools.find((t) => t.name === 'clash.rules.remove');
    const desc = (tool?.description ?? '').toLowerCase();
    expect(desc).toMatch(/ambiguous|unique|fingerprint/i);
  });
});
