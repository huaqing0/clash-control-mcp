/**
 * MCP Server - registers v0.1 read-only, v0.2 runtime, v0.3 workspace/transaction,
 * v0.4 verge-settings, v0.5-A profile/subscription inspect, and v0.5-B profile
 * persistent write tools.
 *
 * Per v2.3.1 §6 v0.1 tool list:
 *   clash.capabilities
 *   clash.doctor
 *   clash.verge.detect
 *   clash.verge.get_settings
 *   clash.verge.get_directories
 *   clash.verge.get_active_profile
 *   clash.profiles.list
 *   clash.profiles.inspect
 *   clash.config.get_effective
 *   clash.config.get_persistent
 *   clash.config.audit
 *   clash.runtime.get_status
 *   clash.runtime.list_proxy_groups
 *
 * v0.5-A (read-only profile/subscription inspect + Adapter-gated refresh):
 *   clash.profiles.inspect_chain
 *   clash.merge.inspect
 *   clash.override.inspect
 *   clash.rules.inspect
 *   clash.profiles.refresh (fails closed when the authenticated Adapter is unavailable)
 *
 * v0.5-B (profile persistent writes, independently Adapter-gated):
 *   clash.profiles.update_metadata
 *   clash.merge.update
 *   clash.override.update (YAML only; JS Script returns NOT_SUPPORTED)
 *   clash.rules.add
 *   clash.rules.remove
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type ListToolsResult,
} from '@modelcontextprotocol/sdk/types.js';

import type { ClashControlConfig } from './config.js';
import { MihomoClient } from './mihomo-client.js';
import { detectVerge, type VergeDetectionResult } from './verge-detector.js';
import { discoverSettings, type SettingsDiscoveryResult } from './settings-discovery.js';
import { buildCapabilities, VERSION } from './capabilities.js';
import { ClashControlMcpError, normalizeError } from './errors.js';
import { redactValue } from './redaction.js';

// Tools
import { getStatus } from './tools/status.js';
import { getProxyGroup, listProxyGroups } from './tools/proxies.js';
import { testProxyDelay, selectProxy } from './tools/runtime-control.js';
import { listProxyProviders, listRuleProviders, listConnections, refreshProxyProvider, refreshRuleProvider, closeConnection } from './tools/runtime-ops.js';
import { listProfiles, inspectProfile } from './tools/profiles.js';
import { getVergeSettings, getVergeDirectories, getActiveProfile } from './tools/settings.js';
import { getEffectiveConfig, getGeneratedConfig, getPersistentConfig, auditConfig } from './tools/audit.js';
import { runDoctor } from './tools/doctor.js';
import { getVergeDetection } from './tools/detect.js';
import { createWorkspace, previewChange, validateChange } from './tools/config-workspace.js';
import { getRecoveryStatus } from './tools/recovery.js';
import { applyTransaction, rollbackTransaction, resumeTransaction } from './tools/config-transaction.js';
import { setUnifiedDelay, setLogLevel, setIpv6, configureTun, configureDnsOverride, configurePorts, configureLanAccess, configureLanAccessWithAdapter, modifySettingWithAdapter } from './tools/verge-settings.js';
import {
  inspectChain,
  inspectMerge,
  inspectOverride,
  inspectRules,
} from './tools/profile-chain.js';
import { refreshProfile } from './tools/profile-refresh.js';
import { activateProfile } from './tools/profile-activate.js';
import { VergeAdapterClient, type AdapterProbeResult } from './verge-adapter-client.js';
import {
  updateProfileMetadata,
  updateMerge,
  updateOverride,
  addRules,
  removeRules,
} from './tools/profile-write.js';
import type { ConfigChange } from './workspace.js';
import { setAutoCloseConnection } from './tools/adapter-settings.js';
import { diagnoseNetwork } from './optimizer/diagnose-network.js';
import { optimizeDns } from './optimizer/dns.js';
import { optimizeRules } from './optimizer/rules.js';
import { optimizeProxyGroups } from './optimizer/proxy-groups.js';
import { optimizeHealthChecks } from './optimizer/health-checks.js';
import { optimizeOpenai } from './optimizer/openai.js';
import { optimizeGithub } from './optimizer/github.js';
import { optimizeYoutube } from './optimizer/youtube.js';
import { optimizeStreaming } from './optimizer/streaming.js';
import {
  verifyBaseline,
  compareProbes,
  buildExecutionPlan,
  buildFiveStateVerification,
  enforceReportCrossReferences,
} from './optimizer/execution-protocol.js';
import type { ProposedAction, ProbeResult, BaselineFingerprint } from './optimizer/types.js';
// v1.1: Verge Preferences (read-only inspect in v1.1-A; write tools added in v1.1-C)
import {
  inspectPreferences,
  setBasicPreferences,
  configureTheme,
  configureLayout,
  configureHotkeys,
} from './tools/verge-preferences.js';

export class ClashControlServer {
  private readonly server: Server;
  private client: MihomoClient;
  private readonly baseConfig: ClashControlConfig;
  private detection: VergeDetectionResult | null = null;
  private settings: SettingsDiscoveryResult | null = null;
  private detectionCachedAt: number = 0;
  private readonly DETECTION_TTL_MS = 60_000; // Re-detect after 60s
  private readonly adapter: VergeAdapterClient | null;
  private adapterProbe: AdapterProbeResult | null = null;

  constructor(config: ClashControlConfig) {
    this.baseConfig = config;
    this.adapter = config.vergeAdapter ? new VergeAdapterClient(config.vergeAdapter) : null;
    this.client = new MihomoClient(config);
    this.server = new Server(
      {
        name: 'clash-control-mcp',
        version: VERSION,
      },
      {
        capabilities: {
          tools: {},
        },
      }
    );

    this.setupHandlers();
  }

  private async ensureDetection(): Promise<void> {
    const now = Date.now();
    if (this.detection && now - this.detectionCachedAt < this.DETECTION_TTL_MS) return;

    this.detection = detectVerge();

    // If Verge detected a unix socket and the user didn't explicitly configure one,
    // inject the auto-detected socket path into the client for fallback
    if (this.detection.detected && this.detection.unixSocket && !this.baseConfig.controllerSocket) {
      this.client = new MihomoClient({
        ...this.baseConfig,
        controllerSocket: this.detection.unixSocket,
      });
    }

    try {
      this.settings = await discoverSettings(this.detection);
    } catch {
      this.settings = null;
    }
    this.adapterProbe = this.adapter ? await this.adapter.probe() : null;
    this.detectionCachedAt = now;
  }

  private setupHandlers(): void {
    // List tools
    this.server.setRequestHandler(ListToolsRequestSchema, async (): Promise<ListToolsResult> => {
      return {
        tools: [
          // 1. clash.capabilities
          {
            name: 'clash.capabilities',
            description: 'Get environment capabilities. MUST be called before any write tools. Returns Mihomo/Verge detection, feature flags, and pending transactions.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 2. clash.doctor
          {
            name: 'clash.doctor',
            description: 'Run comprehensive diagnostics: Mihomo connectivity, Verge detection, privileged service, TUN, system proxy.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 3. clash.verge.detect
          {
            name: 'clash.verge.detect',
            description: 'Get Clash Verge Rev detection result: version, paths, config root, portable mode, compatibility.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 4. clash.verge.get_settings
          {
            name: 'clash.verge.get_settings',
            description: 'Read Clash Verge Rev network and runtime settings from verge.yaml.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 5. clash.verge.get_directories
          {
            name: 'clash.verge.get_directories',
            description: 'Get Verge config directories: config root, profiles dir, executable path, unix socket.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 6. clash.verge.get_active_profile
          {
            name: 'clash.verge.get_active_profile',
            description: 'Get the currently active Verge profile: uid, type, name, path, selected proxies.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 7. clash.profiles.list
          {
            name: 'clash.profiles.list',
            description: 'List Verge profiles with summarized, paginated results.',
            inputSchema: {
              type: 'object',
              properties: {
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive uid, type, or name filter' },
              },
            },
          },
          // 8. clash.profiles.inspect
          {
            name: 'clash.profiles.inspect',
            description: 'Inspect a specific Verge profile by uid. Returns config keys and summary.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Profile UID to inspect' },
              },
              required: ['uid'],
            },
          },
          // 9. clash.config.get_effective
          {
            name: 'clash.config.get_effective',
            description: 'Get Mihomo runtime effective config (from API /configs). Returns summary by default. Use "section" to get a specific config block (e.g. "dns", "tun").',
            inputSchema: {
              type: 'object',
              properties: {
                section: { type: 'string', description: 'Optional: get a specific config section (e.g. "dns", "tun", "mode")' },
              },
            },
          },
          // 10. clash.config.get_generated
          {
            name: 'clash.config.get_generated',
            description: 'Get Verge generated config (clash-verge.yaml). This is a GENERATED file, NOT a persistent source. Returns summary by default. Use "section" for specific block.',
            inputSchema: {
              type: 'object',
              properties: {
                section: { type: 'string', description: 'Optional: get a specific config section' },
              },
            },
          },
          // 11. clash.config.get_persistent
          {
            name: 'clash.config.get_persistent',
            description: 'Get persistent config sources summary: active profile, merge file, verge settings, and config chain. Does NOT return the generated clash-verge.yaml. Use clash.config.get_generated for that.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 12. clash.config.audit
          {
            name: 'clash.config.audit',
            description: 'Audit current configuration for issues with conditional recommendations. Each issue includes: current fact, potential impact, applicability condition.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 13. clash.runtime.get_status
          {
            name: 'clash.runtime.get_status',
            description: 'Get Mihomo runtime status: version, mode, ports, connections count, traffic totals.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 14. clash.runtime.list_proxy_groups
          {
            name: 'clash.runtime.list_proxy_groups',
            description: 'List policy groups with summarized, paginated results.',
            inputSchema: {
              type: 'object',
              properties: {
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive group name, type, or current proxy filter' },
              },
            },
          },
          // 15. clash.runtime.get_proxy_group
          {
            name: 'clash.runtime.get_proxy_group',
            description: 'Read-only: get the safe, paginated candidate names, types, liveness, and recent delay history for one policy group. Does not expose proxy credentials.',
            inputSchema: {
              type: 'object',
              properties: {
                group: { type: 'string', description: 'Policy group name' },
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive candidate name filter' },
              },
              required: ['group'],
            },
          },
          // 16. clash.runtime.test_proxy_delay
          {
            name: 'clash.runtime.test_proxy_delay',
            description: 'Test delay for a specific proxy with multiple samples. Returns median delay and jitter. Uses predefined test targets only (no arbitrary URL). Auto-allowed.',
            inputSchema: {
              type: 'object',
              properties: {
                proxy: { type: 'string', description: 'Proxy name to test (must exist)' },
                target: { type: 'string', description: 'Predefined test target: default, google_204, cloudflare_204 (default: default)' },
                timeoutMs: { type: 'number', description: 'Per-sample timeout in ms (500-30000, default: 5000)' },
                samples: { type: 'number', description: 'Number of samples (1-10, default: 3)' },
              },
              required: ['proxy'],
            },
          },
          // 16. clash.runtime.select_proxy
          {
            name: 'clash.runtime.select_proxy',
            description: 'Switch proxy in a Selector group. With the verified Clash Verge Adapter, atomically synchronizes Mihomo runtime, Verge memory, profiles.yaml, GUI/tray refresh, and optional old-connection cleanup. Otherwise falls back to verified runtime-only switching. Light confirmation required.',
            inputSchema: {
              type: 'object',
              properties: {
                group: { type: 'string', description: 'Selector group name' },
                proxy: { type: 'string', description: 'Proxy name to select (must be in group)' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed with switch' },
              },
              required: ['group', 'proxy', 'confirmed'],
            },
          },
          {
            name: 'clash.runtime.list_proxy_providers',
            description: 'Read-only: list proxy Provider names and safe runtime summaries for use with refresh_proxy_provider. Subscription URLs and credentials are never returned.',
            inputSchema: {
              type: 'object',
              properties: {
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive name, type, or vehicle filter' },
              },
            },
          },
          {
            name: 'clash.runtime.list_rule_providers',
            description: 'Read-only: list rule Provider names and safe runtime summaries for use with refresh_rule_provider. Provider URLs and credentials are never returned.',
            inputSchema: {
              type: 'object',
              properties: {
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive name, type, vehicle, or behavior filter' },
              },
            },
          },
          {
            name: 'clash.runtime.list_connections',
            description: 'Read-only: list safe, paginated connection summaries including IDs for use with close_connection. IP addresses and local paths are redacted.',
            inputSchema: {
              type: 'object',
              properties: {
                limit: { type: 'number', description: 'Page size, capped at 200' },
                cursor: { type: 'string', description: 'Opaque next cursor from the previous response' },
                filter: { type: 'string', description: 'Case-insensitive destination host filter' },
              },
            },
          },
          // 17. clash.runtime.refresh_proxy_provider
          {
            name: 'clash.runtime.refresh_proxy_provider',
            description: 'Refresh a proxy provider by name. Per-provider lock prevents concurrent refresh. Light confirmation required. Does NOT modify persistent config.',
            inputSchema: {
              type: 'object',
              properties: {
                name: { type: 'string', description: 'Proxy provider name to refresh' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['name', 'confirmed'],
            },
          },
          // 18. clash.runtime.refresh_rule_provider
          {
            name: 'clash.runtime.refresh_rule_provider',
            description: 'Refresh a rule provider by name. Per-provider lock prevents concurrent refresh. Light confirmation required. Does NOT modify persistent config.',
            inputSchema: {
              type: 'object',
              properties: {
                name: { type: 'string', description: 'Rule provider name to refresh' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['name', 'confirmed'],
            },
          },
          // 19. clash.runtime.close_connection
          {
            name: 'clash.runtime.close_connection',
            description: 'Close a specific connection by ID. Does NOT support closing all connections (that requires 强制确认 level). Light confirmation required.',
            inputSchema: {
              type: 'object',
              properties: {
                connectionId: { type: 'string', description: 'Connection ID to close' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['connectionId', 'confirmed'],
            },
          },
          // 20. clash.config.create_workspace
          {
            name: 'clash.config.create_workspace',
            description: 'Create a config workspace for previewing and validating changes. Reads the merge file (or profile if no merge file exists) and records fingerprints. No files are written. Workspace auto-expires after 5 minutes.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 21. clash.config.preview_change
          {
            name: 'clash.config.preview_change',
            description: 'Apply semantic changes to a workspace and generate a diff preview. Does NOT write to any file. Supports: set key, merge section (Strategic Merge), rule_add (fingerprint-based), rule_remove (fingerprint-based).',
            inputSchema: {
              type: 'object',
              properties: {
                workspaceId: { type: 'string', description: 'Workspace ID from create_workspace' },
                changes: {
                  type: 'array',
                  description: 'List of changes to apply',
                  items: {
                    type: 'object',
                    properties: {
                      type: { type: 'string', enum: ['set', 'merge_section', 'rule_add', 'rule_remove'], description: 'Change type' },
                      key: { type: 'string', description: 'For "set": the config key to set (e.g. "unified-delay", "log-level")' },
                      value: { description: 'For "set": the new value' },
                      section: { type: 'string', description: 'For "merge_section": the section to merge into (e.g. "dns", "tun", "health-check")' },
                      patch: { type: 'object', description: 'For "merge_section": the patch object to deep-merge into the section' },
                      rule: { type: 'string', description: 'For "rule_add": the rule string (e.g. "DOMAIN-SUFFIX,example.com,Proxy")' },
                      position: { type: 'string', enum: ['top', 'bottom', 'before', 'after'], description: 'For "rule_add": where to insert the rule (default: bottom)' },
                      anchor: { type: 'string', description: 'For "rule_add" with before/after: the rule fingerprint to anchor against' },
                      ruleId: { type: 'string', description: 'For "rule_remove": the fingerprint of the rule to remove' },
                    },
                    required: ['type'],
                  },
                },
              },
              required: ['workspaceId', 'changes'],
            },
          },
          // 22. clash.config.validate_change
          {
            name: 'clash.config.validate_change',
            description: 'Validate a workspace\'s modified config. Checks YAML syntax, schema, ruleset fingerprint consistency, profile fingerprint consistency, and risk classification. Does NOT write to any file.',
            inputSchema: {
              type: 'object',
              properties: {
                workspaceId: { type: 'string', description: 'Workspace ID from create_workspace' },
              },
              required: ['workspaceId'],
            },
          },
          // 23. clash.config.apply_transaction
          {
            name: 'clash.config.apply_transaction',
            description: 'Apply a validated workspace\'s changes to the persistent config file. Creates a snapshot, writes the file, attempts Mihomo reload, runs health checks, and auto-rolls back on failure. Light confirmation required (confirmed=true).',
            inputSchema: {
              type: 'object',
              properties: {
                workspaceId: { type: 'string', description: 'Workspace ID from create_workspace (must be VALIDATED)' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed with persistent modification' },
              },
              required: ['workspaceId', 'confirmed'],
            },
          },
          // 24. clash.config.rollback
          {
            name: 'clash.config.rollback',
            description: 'Rollback a previously applied transaction. Restores the original config file from snapshot and attempts to reload Mihomo. Light confirmation required (confirmed=true).',
            inputSchema: {
              type: 'object',
              properties: {
                transactionId: { type: 'string', description: 'Transaction ID from apply_transaction' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['transactionId', 'confirmed'],
            },
          },
          // 25. clash.transaction.resume
          {
            name: 'clash.transaction.resume',
            description: 'Resume verification of a persisted PENDING_RESTART transaction after Verge has been restarted. Does not write configuration.',
            inputSchema: {
              type: 'object',
              properties: { transactionId: { type: 'string', description: 'Persisted pending transaction ID' } },
              required: ['transactionId'],
            },
          },
          // 26. clash.verge.set_unified_delay
          {
            name: 'clash.recovery.status',
            description: 'Inspect durable transaction and recovery state. Read-only; does not modify manifests, snapshots, profiles, or runtime state.',
            inputSchema: {
              type: 'object',
              properties: {},
            },
          },
          // 27. clash.verge.set_unified_delay
          {
            name: 'clash.verge.set_unified_delay',
            description: 'Set unified-delay through the authenticated native Clash Verge Adapter. Light confirmation required; returns COMMITTED only after persistence, runtime, GUI-refresh evidence, and applicable five-state verification succeed.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'boolean', description: 'true to enable, false to disable' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['value', 'confirmed'],
            },
          },
          // 27. clash.verge.set_log_level
          {
            name: 'clash.verge.set_log_level',
            description: 'Set log-level in config.yaml (verge_clash_base owner). Light confirmation required.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'string', enum: ['debug', 'info', 'warning', 'error', 'silent'], description: 'Log level' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['value', 'confirmed'],
            },
          },
          // 28. clash.verge.set_ipv6
          {
            name: 'clash.verge.set_ipv6',
            description: 'Set ipv6 in config.yaml (verge_clash_base owner). Light confirmation required.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'boolean', description: 'true to enable, false to disable' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['value', 'confirmed'],
            },
          },
          // 29. clash.verge.configure_tun
          {
            name: 'clash.verge.configure_tun',
            description: 'Configure TUN section in config.yaml (verge_clash_base owner). Strong confirmation required (call first without confirmed to get nonce, then retry with nonce). System-level verification included.',
            inputSchema: {
              type: 'object',
              properties: {
                patch: { type: 'object', description: 'TUN section patch (e.g. {enable: true, stack: "system"})' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed (strong confirmation)' },
                confirmNonce: { type: 'string', description: 'Nonce from first call, required for strong confirmation' },
              },
              required: ['patch', 'confirmed'],
            },
          },
          // 30. clash.verge.configure_dns_override
          {
            name: 'clash.verge.configure_dns_override',
            description: 'Configure the DNS kernel section in dns_config.yaml (verge_dns_base owner). Strong confirmation required (call first without confirmed to get nonce). DNS resolution verification included.',
            inputSchema: {
              type: 'object',
              properties: {
                patch: { type: 'object', description: 'DNS section patch' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed (strong confirmation)' },
                confirmNonce: { type: 'string', description: 'Nonce from first call, required for strong confirmation' },
              },
              required: ['patch', 'confirmed'],
            },
          },
          // 31. clash.verge.configure_ports
          {
            name: 'clash.verge.configure_ports',
            description: 'Configure proxy ports in config.yaml (verge_clash_base owner). Strong confirmation required (call first without confirmed to get nonce). Port listening verification included.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'number', description: 'Mixed port number (0-65535)' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed (strong confirmation)' },
                confirmNonce: { type: 'string', description: 'Nonce from first call, required for strong confirmation' },
              },
              required: ['value', 'confirmed'],
            },
          },
          // 32. clash.verge.configure_lan_access
          {
            name: 'clash.verge.configure_lan_access',
            description: 'Configure allow-lan in config.yaml (verge_clash_base owner). Strong confirmation required (call first without confirmed to get nonce). LAN binding risk assessment included.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'boolean', description: 'true to allow LAN access, false to restrict to localhost' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed (strong confirmation)' },
                confirmNonce: { type: 'string', description: 'Nonce from first call, required for strong confirmation' },
              },
              required: ['value', 'confirmed'],
            },
          },
          {
            name: 'clash.verge.set_auto_close_connection',
            description: 'Enable or disable Clash Verge auto-close connection through the authenticated local Adapter. Updates Verge memory and verge.yaml, emits a GUI refresh, and verifies both states. Light confirmation required.',
            inputSchema: {
              type: 'object',
              properties: {
                value: { type: 'boolean', description: 'true to close stale connections after proxy or mode changes; false to keep them' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed' },
              },
              required: ['value', 'confirmed'],
            },
          },
          // 33. clash.profiles.inspect_chain (v0.5-A read-only)
          {
            name: 'clash.profiles.inspect_chain',
            description: 'Inspect the active profile\'s full reference chain: profile, merge, script, rules, proxies, groups layers with per-layer fingerprints. Read-only. Script files are fingerprinted by raw content (not YAML-parsed).',
            inputSchema: { type: 'object', properties: {} },
          },
          // 34. clash.merge.inspect (v0.5-A read-only)
          {
            name: 'clash.merge.inspect',
            description: 'Inspect a Merge file by uid. Defaults to the active profile\'s merge reference. Returns DNS/TUN/rules summary, fingerprint, and paginated rules. Read-only.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Merge profile UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to active profile\'s merge.' },
                limit: { type: 'number', description: 'Page size for rules, capped at 200 (default 50)' },
                cursor: { type: 'string', description: 'Opaque next cursor from previous response' },
              },
            },
          },
          // 35. clash.override.inspect (v0.5-A read-only)
          {
            name: 'clash.override.inspect',
            description: 'Inspect the active profile\'s referenced Script/Override owner, or a specific script UID. The file path is resolved from profiles.yaml; script content is fingerprinted as raw bytes. Read-only.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Script/Override UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to the active profile\'s option.script reference.' },
              },
            },
          },
          // 36. clash.rules.inspect (v0.5-A read-only)
          {
            name: 'clash.rules.inspect',
            description: 'Inspect rules from profile, merge, rules layer, or runtime source. Returns ruleset fingerprint, paginated rules with per-rule fingerprints, and MATCH position. Read-only. source="rules" inspects the active profile\'s independent rules layer (Verge prepend/append/delete enhancement template); use "section" to select which part. For runtime rules use clash.config.get_effective with section="rules".',
            inputSchema: {
              type: 'object',
              properties: {
                source: { type: 'string', enum: ['profile', 'merge', 'rules', 'runtime'], description: 'Rule source (default: profile). "rules" inspects the active profile\'s independent rules layer file.' },
                targetProfileUid: { type: 'string', description: 'Target Profile UID. Defaults to active Profile; supports inspecting an inactive Profile without switching it.' },
                section: { type: 'string', enum: ['prepend', 'append', 'delete'], description: 'When source="rules", which section to show (default: prepend)' },
                limit: { type: 'number', description: 'Page size, capped at 200 (default 50)' },
                cursor: { type: 'string', description: 'Opaque next cursor from previous response' },
              },
            },
          },
          // 37. clash.profiles.refresh (v0.5-A Adapter-gated)
          {
            name: 'clash.profiles.refresh',
            description: 'Refresh a remote subscription Profile through the authenticated local Clash Verge Adapter. Local profiles return NOT_APPLICABLE. Remote profiles require light confirmation. Capability remains fail-closed and returns BLOCKED when the Adapter is unavailable or unauthenticated. This is a Verge subscription refresh, not a Mihomo Provider refresh.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Profile UID to refresh (must match ^[A-Za-z0-9_-]{1,120}$)' },
                confirmed: { type: 'boolean', description: 'Must be true to proceed (light confirmation). Not required for local profiles, which return NOT_APPLICABLE.' },
                timeoutMs: { type: 'number', description: 'Optional refresh timeout in ms (clamped to [1000, 60000], default 30000)' },
              },
              required: ['uid'],
            },
          },
          {
            name: 'clash.profiles.activate',
            description: 'Activate a Profile through Clash Verge itself. Strong two-step confirmation is required because this may change the active network configuration. First call with confirmed=false to receive a nonce, then retry with confirmed=true and confirmNonce.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Target Profile UID' },
                confirmed: { type: 'boolean', description: 'False for preview; true for execution' },
                confirmNonce: { type: 'string', description: 'One-time nonce returned by preview' },
                timeoutMs: { type: 'number', description: 'Timeout in ms, clamped to [1000, 60000]' },
              },
              required: ['uid', 'confirmed'],
            },
          },
          // 38. clash.profiles.update_metadata (v0.5-B Adapter-gated)
          {
            name: 'clash.profiles.update_metadata',
            description: 'Capability-gated update of non-sensitive Profile metadata through the authenticated native Clash Verge Adapter. Allowlist: name, update_interval, desc. Protected fields (uid, type, file, url, option, auth, token, secret) are NEVER modifiable. Two-phase: preview, then confirmed execution with the returned nonce. Fails closed when Adapter evidence is unavailable.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Profile UID (must match ^[A-Za-z0-9_-]{1,120}$)' },
                patch: { type: 'object', description: 'Metadata patch. Only allowlist fields accepted: name, update_interval, desc.' },
                confirmed: { type: 'boolean', description: 'Must be true to execute (light confirmation).' },
                confirmNonce: { type: 'string', description: 'Nonce from preview call, required for execution.' },
              },
              required: ['uid', 'patch', 'confirmed'],
            },
          },
          // 39. clash.merge.update (v0.5-B Adapter-gated)
          {
            name: 'clash.merge.update',
            description: 'Capability-gated update of a Merge YAML owner with a strategic merge patch through the authenticated native Clash Verge Adapter. targetProfileUid can select an inactive Profile; the owner is resolved from that Profile\'s option.merge. Two-phase preview/nonce execution with optimistic fingerprint verification and compensation.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Merge profile UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to active profile\'s option.merge.' },
                targetProfileUid: { type: 'string', description: 'Target Profile UID. Defaults to the active Profile; may select an inactive Profile without switching it.' },
                patch: { type: 'object', description: 'Strategic merge patch (key-value pairs to merge into the Merge YAML file).' },
                confirmed: { type: 'boolean', description: 'Must be true to execute (light confirmation).' },
                confirmNonce: { type: 'string', description: 'Nonce from preview call, required for execution.' },
              },
              required: ['patch', 'confirmed'],
            },
          },
          // 40. clash.override.update (v0.5-B Adapter-gated; JS Script blocked)
          {
            name: 'clash.override.update',
            description: 'Capability-gated update of a YAML Override owner through the authenticated native Clash Verge Adapter. JavaScript Script files (.js/.mjs) return NOT_SUPPORTED and are never parsed as YAML or modified by string replacement. Two-phase preview/nonce execution with optimistic fingerprint verification.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Override/Script profile UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to active profile\'s option.script.' },
                targetProfileUid: { type: 'string', description: 'Target Profile UID. Defaults to the active Profile; may select an inactive Profile without switching it.' },
                patch: { type: 'object', description: 'Strategic merge patch for the YAML Override file.' },
                confirmed: { type: 'boolean', description: 'Must be true to execute (light confirmation).' },
                confirmNonce: { type: 'string', description: 'Nonce from preview call, required for execution.' },
              },
              required: ['patch', 'confirmed'],
            },
          },
          // 41. clash.rules.add (v0.5-B Adapter-gated)
          {
            name: 'clash.rules.add',
            description: 'Capability-gated rule addition to a section (prepend/append/delete) of the independent Rules owner through the authenticated native Clash Verge Adapter. Stable fingerprint anchors are used instead of line numbers; duplicates and drift are rejected. Two-phase preview/nonce execution.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Rules profile UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to active profile\'s option.rules.' },
                targetProfileUid: { type: 'string', description: 'Target Profile UID. Defaults to the active Profile; may select an inactive Profile without switching it.' },
                section: { type: 'string', enum: ['prepend', 'append', 'delete'], description: 'Target section in the Rules owner file.' },
                rules: { type: 'array', items: { type: 'string' }, description: 'Rule strings to add (e.g. "DOMAIN-SUFFIX,example.com,Proxy"). Max 100 per operation.' },
                beforeRuleFingerprint: { type: 'string', description: 'Insert before this rule fingerprint (stable anchor). If omitted, append to section end.' },
                afterRuleFingerprint: { type: 'string', description: 'Insert after this rule fingerprint (stable anchor).' },
                confirmed: { type: 'boolean', description: 'Must be true to execute (light confirmation).' },
                confirmNonce: { type: 'string', description: 'Nonce from preview call, required for execution.' },
              },
              required: ['section', 'rules', 'confirmed'],
            },
          },
          // 42. clash.rules.remove (v0.5-B Adapter-gated)
          {
            name: 'clash.rules.remove',
            description: 'Capability-gated rule removal by unique fingerprint from a section (prepend/append/delete) of the independent Rules owner through the authenticated native Clash Verge Adapter. Ambiguous matches and owner/ruleset drift are rejected. Two-phase preview/nonce execution.',
            inputSchema: {
              type: 'object',
              properties: {
                uid: { type: 'string', description: 'Rules profile UID (must match ^[A-Za-z0-9_-]{1,120}$). Defaults to active profile\'s option.rules.' },
                targetProfileUid: { type: 'string', description: 'Target Profile UID. Defaults to the active Profile; may select an inactive Profile without switching it.' },
                section: { type: 'string', enum: ['prepend', 'append', 'delete'], description: 'Target section in the Rules owner file.' },
                ruleFingerprints: { type: 'array', items: { type: 'string' }, description: 'Rule fingerprints to remove (from clash.rules.inspect). Each must uniquely match one rule. Max 100 per operation.' },
                confirmed: { type: 'boolean', description: 'Must be true to execute (light confirmation).' },
                confirmNonce: { type: 'string', description: 'Nonce from preview call, required for execution.' },
              },
              required: ['section', 'ruleFingerprints', 'confirmed'],
            },
          },
          // 43. clash.optimize.diagnose_network (v1.0-A read-only)
          {
            name: 'clash.optimize.diagnose_network',
            description: 'v1.0-A: Read-only network diagnosis. Checks Controller, Adapter, active Profile, run mode, TUN, system proxy, listening ports, DNS, key proxy groups, connections, IPv6 capability, and basic connectivity. Returns a versioned report with facts, probes, findings, recommendations, and proposedActions. Does NOT modify any configuration. Uses predefined safe probe targets only (no arbitrary URL).',
            inputSchema: {
              type: 'object',
              properties: {
                skipProbes: { type: 'boolean', description: 'Skip network probes (collect local facts only). Default: false.' },
                probeBudgetMs: { type: 'number', description: 'Total probe budget in ms (default: 30000, max: 60000).' },
              },
            },
          },
          // 44. clash.optimize.dns (v1.0-B read-only)
          {
            name: 'clash.optimize.dns',
            description: 'v1.0-B: Read-only DNS configuration diagnosis. Checks listen exposure, unreachable servers, IPv4/IPv6 contradiction, invalid fallback, Fake-IP filter, resolution path and timeout. Returns a versioned report with findings and proposedActions. Does NOT modify DNS configuration. DNS strategy recommendations are based on structural evidence only, not regional templates.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 45. clash.optimize.rules (v1.0-B read-only)
          {
            name: 'clash.optimize.rules',
            description: 'v1.0-B: Read-only rules configuration diagnosis. Checks duplicate rules, invalid proxy references, MATCH position, rule shadowing, and rule count. Returns a versioned report with findings and proposedActions. Does NOT modify rules. Static order analysis cannot prove real traffic hits; runtime verification is required.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 46. clash.optimize.proxy_groups (v1.0-B read-only)
          {
            name: 'clash.optimize.proxy_groups',
            description: 'v1.0-B: Read-only proxy groups diagnosis. Checks empty groups, invalid references, current selection validity, candidate coverage, strategy type, and failover capability. Returns a versioned report with findings and proposedActions. Does NOT modify proxy groups. Node names are not used to infer real geographic location or quality.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 47. clash.optimize.health_checks (v1.0-B read-only)
          {
            name: 'clash.optimize.health_checks',
            description: 'v1.0-B: Read-only health-check configuration diagnosis. Checks test URL category, interval, timeout, concurrency, lazy mode, and Provider scale. Returns a versioned report with findings and proposedActions. Does NOT modify health-check configuration. Recommendations describe resource cost and timeliness trade-offs.',
            inputSchema: { type: 'object', properties: {} },
          },
          // 48. clash.optimize.openai (v1.0-C read-only)
          {
            name: 'clash.optimize.openai',
            description: 'v1.0-C: Read-only OpenAI service network reachability diagnosis. Checks rule coverage for OpenAI-related domains, API endpoint reachability (without API Key, without calling billing endpoints), and Chat endpoint reachability. Reports failures layer-by-layer (DNS/TCP/TLS/HTTP/rule_match). Does NOT collect API Keys, call billing model endpoints, read chat history, or carry auth credentials. HTTP 401/403 is NOT classified as a network failure.',
            inputSchema: {
              type: 'object',
              properties: {
                skipProbes: { type: 'boolean', description: 'Skip network probes (only collect local facts and rule coverage)' },
                probeBudgetMs: { type: 'number', description: 'Total probe budget in ms (default: 30000)' },
              },
            },
          },
          // 49. clash.optimize.github (v1.0-C read-only)
          {
            name: 'clash.optimize.github',
            description: 'v1.0-C: Read-only GitHub service network reachability diagnosis. Checks rule coverage for GitHub-related domains, and separately probes web (github.com), API metadata (api.github.com), and download (codeload.github.com) endpoints. Reports failures layer-by-layer (DNS/TCP/TLS/HTTP/rule_match). Does NOT carry GitHub Token, execute push/login/write operations, or read private repo content.',
            inputSchema: {
              type: 'object',
              properties: {
                skipProbes: { type: 'boolean', description: 'Skip network probes (only collect local facts and rule coverage)' },
                probeBudgetMs: { type: 'number', description: 'Total probe budget in ms (default: 30000)' },
              },
            },
          },
          // 50. clash.optimize.youtube (v1.0-C read-only)
          {
            name: 'clash.optimize.youtube',
            description: 'v1.0-C: Read-only YouTube service network reachability diagnosis. Checks rule coverage for YouTube-related domains (including googlevideo.com, ytimg.com), and probes YouTube web and API endpoints. Reports failures layer-by-layer (DNS/TCP/TLS/HTTP/rule_match). Does NOT promise unlock, modify account state, read watch history, or carry login credentials. HTTP 401/403 is NOT classified as a network failure.',
            inputSchema: {
              type: 'object',
              properties: {
                skipProbes: { type: 'boolean', description: 'Skip network probes (only collect local facts and rule coverage)' },
                probeBudgetMs: { type: 'number', description: 'Total probe budget in ms (default: 30000)' },
              },
            },
          },
          // 51. clash.optimize.streaming (v1.0-C read-only)
          {
            name: 'clash.optimize.streaming',
            description: 'v1.0-C: Read-only streaming service network reachability diagnosis. Checks rule coverage for Netflix, Disney+, and Prime Video domains, and probes their web endpoints. Reports failures layer-by-layer (DNS/TCP/TLS/HTTP/rule_match). Does NOT promise unlock, bypass DRM, modify account state, or read watch history. DRM status and region restrictions are NOT classified as network failures.',
            inputSchema: {
              type: 'object',
              properties: {
                skipProbes: { type: 'boolean', description: 'Skip network probes (only collect local facts and rule coverage)' },
                probeBudgetMs: { type: 'number', description: 'Total probe budget in ms (default: 30000)' },
              },
            },
          },
          // 52. clash.optimize.verify_baseline (v1.0-D read-only)
          {
            name: 'clash.optimize.verify_baseline',
            description: 'v1.0-D: Read-only baseline drift verification. Re-collects the current baseline fingerprint and compares it with the original baseline from diagnosis. Returns matched=true if unchanged, or matched=false with drift details if the active Profile, run mode, config chain, proxy group selections, DNS, TUN, system proxy, or ports have changed. Per v1.0-D protocol step 1: if drift is detected, re-diagnose instead of executing proposedActions. Does NOT modify any configuration.',
            inputSchema: {
              type: 'object',
              properties: {
                originalBaseline: {
                  type: 'object',
                  description: 'The baselineFingerprint from the original optimizer report.',
                },
              },
              required: ['originalBaseline'],
            },
          },
          // 53. clash.optimize.compare_probes (v1.0-D read-only)
          {
            name: 'clash.optimize.compare_probes',
            description: 'v1.0-D: Read-only before/after probe comparison. Takes beforeProbes and afterProbes (same targets, same sample counts, same timeouts) and classifies the outcome as IMPROVED, NO_MATERIAL_CHANGE, REGRESSED, or INCONCLUSIVE. Detects critical regression (DNS/HTTP/TCP newly_failing) which requires immediate stop and rollback. Per v1.0-D: config write success alone does NOT constitute optimization success. Does NOT execute probes or modify configuration.',
            inputSchema: {
              type: 'object',
              properties: {
                beforeProbes: {
                  type: 'array',
                  description: 'Probe results from before the configuration change.',
                  items: { type: 'object' },
                },
                afterProbes: {
                  type: 'array',
                  description: 'Probe results from after the configuration change (same targets).',
                  items: { type: 'object' },
                },
              },
              required: ['beforeProbes', 'afterProbes'],
            },
          },
          // 54. clash.optimize.execution_plan (v1.0-D read-only)
          {
            name: 'clash.optimize.execution_plan',
            description: 'v1.0-D: Read-only execution plan builder. Takes a baselineVerification result and a list of proposedActions, then checks each action against its own independent capability gate (per v1.0-D: no global optimizationWriteEnabled). Returns which actions are executable, which are blocked and why, and the 8-step execution protocol. Does NOT execute any action or modify configuration.',
            inputSchema: {
              type: 'object',
              properties: {
                baselineVerification: {
                  type: 'object',
                  description: 'Result from clash.optimize.verify_baseline.',
                },
                proposedActions: {
                  type: 'array',
                  description: 'proposedActions from an optimizer report.',
                  items: { type: 'object' },
                },
              },
              required: ['baselineVerification', 'proposedActions'],
            },
          },
          // 55. clash.verge.preferences.inspect (v1.1-A read-only)
          // Per v2.3.1 §6 v1.1-A: read-only discovery of Basic/Theme/Layout/Hotkeys
          // preferences from Adapter memory + verge.yaml. Does NOT require write
          // capability, does NOT trigger GUI refresh / hotkey re-registration /
          // persistence. Sensitive and non-Preferences fields are excluded.
          {
            name: 'clash.verge.preferences.inspect',
            description: 'v1.1-A: Read-only inspection of Clash Verge UI preferences (Basic / Theme / Layout / Hotkeys). Returns current values, defaults, schema metadata (risk, confirmation level, effectiveTiming), platform/version support, and validation errors. Reads from Adapter memory state (when authenticated) and verge.yaml. Does NOT require write capability and does NOT trigger GUI refresh, hotkey re-registration, or persistence. Sensitive fields (css_injection, WebDAV credentials, system proxy, TUN, DNS, ports, etc.) are explicitly excluded from the result.',
            inputSchema: {
              type: 'object',
              properties: {},
              additionalProperties: false,
            },
          },
          // 56. clash.verge.preferences.set_basic (v1.1-C write)
          // Per v2.3.1 §6 v1.1-C: Basic category preferences (language, theme_mode,
          // tray_event, env_type, start_page). Light confirmation. Requires
          // settings.verge-preferences-write capability.
          {
            name: 'clash.verge.preferences.set_basic',
            description: 'v1.1-C: Modify Clash Verge Basic UI preferences (language, theme_mode, tray_event, env_type, start_page). Returns a structured Diff in preview mode; call with confirm=true to apply. Requires Adapter authentication and settings.verge-preferences-write capability. All values are validated against real Clash Verge 2.5.1 enums. tray_event is unsupported on Linux. env_type controls copy-env output format (IMMEDIATE, no restart). start_page uses real route paths with leading slash.',
            inputSchema: {
              type: 'object',
              properties: {
                values: {
                  type: 'object',
                  description: 'Basic preference keys to modify.',
                  properties: {
                    language: {
                      type: 'string',
                      enum: ['en', 'ru', 'zh', 'fa', 'tt', 'id', 'ar', 'ko', 'tr', 'de', 'es', 'jp', 'zhtw'],
                    },
                    theme_mode: {
                      type: 'string',
                      enum: ['light', 'dark', 'system'],
                    },
                    tray_event: {
                      type: 'string',
                      enum: ['main_window', 'tray_menu', 'system_proxy', 'tun_mode', 'disable'],
                      description: 'Unsupported on Linux.',
                    },
                    env_type: {
                      type: 'string',
                      enum: ['bash', 'fish', 'nushell', 'cmd', 'powershell'],
                      description: 'Controls copy-env output format. IMMEDIATE (no restart needed).',
                    },
                    start_page: {
                      type: 'string',
                      enum: ['/', '/proxies', '/profile', '/connections', '/rules', '/logs', '/unlock', '/settings'],
                    },
                  },
                  minProperties: 1,
                  additionalProperties: false,
                },
                confirm: {
                  type: 'boolean',
                  description: 'Set to true to apply the changes. Default: false (preview mode).',
                },
                ownerFingerprint: {
                  type: 'string',
                  pattern: '^[0-9a-f]{32}$',
                  description: 'Owner fingerprint from a previous inspect or write call, for state drift detection.',
                },
              },
              required: ['values'],
              additionalProperties: false,
            },
          },
          // 57. clash.verge.preferences.configure_theme (v1.1-C write)
          // Per v2.3.1 §6 v1.1-C: Theme category (9 color fields + font_family).
          // Light confirmation. css_injection and background images are excluded.
          {
            name: 'clash.verge.preferences.configure_theme',
            description: 'v1.1-C: Modify Clash Verge Theme preferences (primary_color, secondary_color, primary_text, secondary_text, info_color, error_color, warning_color, success_color, font_family). Colors must be #RRGGBB or #RRGGBBAA hex strings; pass null for an allowlisted field to restore Verge\'s unset/default state. font_family rejects URLs, semicolons, braces, and control characters. css_injection and background image paths are NOT opened. Returns a structured Diff in preview mode; call with confirm=true to apply. Requires settings.verge-preferences-write capability.',
            inputSchema: {
              type: 'object',
              properties: {
                values: {
                  type: 'object',
                  description: 'Theme preference keys to modify. All color fields must be #RRGGBB or #RRGGBBAA hex strings.',
                  properties: {
                    primary_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    secondary_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    primary_text: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    secondary_text: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    info_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    error_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    warning_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    success_color: { anyOf: [{ type: 'string', pattern: '^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$' }, { type: 'null' }] },
                    font_family: { anyOf: [{ type: 'string', maxLength: 128 }, { type: 'null' }] },
                  },
                  minProperties: 1,
                  additionalProperties: false,
                },
                confirm: {
                  type: 'boolean',
                  description: 'Set to true to apply the changes. Default: false (preview mode).',
                },
                ownerFingerprint: {
                  type: 'string',
                  pattern: '^[0-9a-f]{32}$',
                  description: 'Owner fingerprint from a previous inspect or write call.',
                },
              },
              required: ['values'],
              additionalProperties: false,
            },
          },
          // 58. clash.verge.preferences.configure_layout (v1.1-C write)
          // Per v2.3.1 §6 v1.1-C: Layout category. Light confirmation.
          // menu_order must be a non-duplicate subset of real nav paths.
          {
            name: 'clash.verge.preferences.configure_layout',
            description: 'v1.1-C: Modify Clash Verge Layout preferences (traffic_graph, enable_memory_usage, enable_group_icon, pause_render_traffic_stats_on_blur, collapse_navbar, menu_icon, notice_position, enable_hover_jump_navigator, menu_order). menu_order must be a non-duplicate subset of real nav paths (/, /proxies, /profile, /connections, /rules, /logs, /unlock, /settings). All fields are IMMEDIATE. Returns a structured Diff in preview mode; call with confirm=true to apply. Requires settings.verge-preferences-write capability.',
            inputSchema: {
              type: 'object',
              properties: {
                values: {
                  type: 'object',
                  description: 'Layout preference keys to modify.',
                  properties: {
                    traffic_graph: { type: 'boolean' },
                    enable_memory_usage: { type: 'boolean' },
                    enable_group_icon: { type: 'boolean' },
                    pause_render_traffic_stats_on_blur: { type: 'boolean' },
                    collapse_navbar: { type: 'boolean' },
                    menu_icon: { type: 'string', enum: ['monochrome', 'colorful', 'disable'] },
                    notice_position: { type: 'string', enum: ['top-left', 'top-right', 'bottom-left', 'bottom-right'] },
                    enable_hover_jump_navigator: { type: 'boolean' },
                    menu_order: {
                      type: 'array',
                      maxItems: 8,
                      uniqueItems: true,
                      items: {
                        type: 'string',
                        enum: ['/', '/proxies', '/profile', '/connections', '/rules', '/logs', '/unlock', '/settings'],
                      },
                      description: 'Non-duplicate subset of real nav paths.',
                    },
                  },
                  minProperties: 1,
                  additionalProperties: false,
                },
                confirm: {
                  type: 'boolean',
                  description: 'Set to true to apply the changes. Default: false (preview mode).',
                },
                ownerFingerprint: {
                  type: 'string',
                  pattern: '^[0-9a-f]{32}$',
                  description: 'Owner fingerprint from a previous inspect or write call.',
                },
              },
              required: ['values'],
              additionalProperties: false,
            },
          },
          // 59. clash.verge.preferences.configure_hotkeys (v1.1-C write)
          // Per v2.3.1 §6 v1.1-C: Hotkeys category. Strong confirmation (nonce-bound).
          // Requires settings.verge-hotkeys-write capability.
          {
            name: 'clash.verge.preferences.configure_hotkeys',
            description: 'v1.1-C: Modify Clash Verge hotkey mapping. Strong confirmation required (nonce-bound). First call (confirm=false) returns a preview with a nonce; second call (confirm=true with nonce) applies the change. Function names must be in the allowlist (open_or_close_dashboard, clash_mode_rule, clash_mode_global, clash_mode_direct, toggle_system_proxy, toggle_tun_mode, entry_lightweight_mode, reactivate_profiles). Accelerators must match Tauri syntax. System-reserved combos and duplicates are rejected. Requires settings.verge-hotkeys-write capability.',
            inputSchema: {
              type: 'object',
              properties: {
                mapping: {
                  type: 'object',
                  description: 'Function name to accelerator mapping. e.g. {"open_or_close_dashboard": "CommandOrControl+Shift+V"}.',
                  properties: {
                    open_or_close_dashboard: { type: 'string', minLength: 1, maxLength: 64 },
                    clash_mode_rule: { type: 'string', minLength: 1, maxLength: 64 },
                    clash_mode_global: { type: 'string', minLength: 1, maxLength: 64 },
                    clash_mode_direct: { type: 'string', minLength: 1, maxLength: 64 },
                    toggle_system_proxy: { type: 'string', minLength: 1, maxLength: 64 },
                    toggle_tun_mode: { type: 'string', minLength: 1, maxLength: 64 },
                    entry_lightweight_mode: { type: 'string', minLength: 1, maxLength: 64 },
                    reactivate_profiles: { type: 'string', minLength: 1, maxLength: 64 },
                  },
                  additionalProperties: false,
                },
                enableGlobalHotkey: {
                  type: 'boolean',
                  description: 'Whether to enable global hotkey registration.',
                },
                confirm: {
                  type: 'boolean',
                  description: 'Set to true to apply. Default: false (preview mode, returns nonce).',
                },
                nonce: {
                  type: 'string',
                  pattern: '^hc_[0-9]+_[0-9a-f]{32}$',
                  description: 'Nonce from preview mode. Required when confirm=true.',
                },
                ownerFingerprint: {
                  type: 'string',
                  pattern: '^[0-9a-f]{32}$',
                  description: 'Owner fingerprint from a previous inspect or write call.',
                },
              },
              required: ['mapping', 'enableGlobalHotkey'],
              additionalProperties: false,
            },
          },
        ],
      };
    });

    // Call tool
    this.server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
      const { name, arguments: args } = request.params;

      try {
        await this.ensureDetection();

        switch (name) {
          case 'clash.capabilities': {
            let mihomoVersion = null;
            let controllerReachable = false;
            try {
              mihomoVersion = await this.client.getVersion();
              controllerReachable = true;
            } catch {
              controllerReachable = false;
            }
            const caps = buildCapabilities(
              this.detection!,
              this.settings,
              mihomoVersion,
              controllerReachable,
              this.adapterProbe,
            );
            return toResult(caps);
          }

          case 'clash.doctor': {
            const result = await runDoctor(this.client, this.detection!);
            return toResult(result);
          }

          case 'clash.verge.detect': {
            return toResult(getVergeDetection(this.detection!));
          }

          case 'clash.verge.get_settings': {
            return toResult(getVergeSettings(this.detection!));
          }

          case 'clash.verge.get_directories': {
            return toResult(getVergeDirectories(this.detection!));
          }

          case 'clash.verge.get_active_profile': {
            return toResult(getActiveProfile(this.detection!));
          }

          case 'clash.profiles.list': {
            return toResult(listProfiles(this.detection!, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            }));
          }

          case 'clash.profiles.inspect': {
            const uid = args?.uid as string;
            if (!uid) throw new ClashControlMcpError('PROFILE_NOT_FOUND', 'uid is required', false);
            const result = await inspectProfile(this.detection!, uid);
            if (!result) {
              throw new ClashControlMcpError('PROFILE_NOT_FOUND', 'The requested profile was not found', false);
            }
            return toResult(result);
          }

          case 'clash.config.get_effective': {
            const section = args?.section as string | undefined;
            const result = await getEffectiveConfig(this.client, section);
            return toResult(result);
          }

          case 'clash.config.get_generated': {
            const section = args?.section as string | undefined;
            const result = getGeneratedConfig(this.detection!, section);
            return toResult(result);
          }

          case 'clash.config.get_persistent': {
            const result = getPersistentConfig(this.detection!);
            return toResult(result);
          }

          case 'clash.config.audit': {
            const result = await auditConfig(this.client, this.detection!);
            return toResult(result);
          }

          case 'clash.runtime.get_status': {
            const result = await getStatus(this.client);
            return toResult(result);
          }

          case 'clash.runtime.list_proxy_groups': {
            const result = await listProxyGroups(this.client, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            });
            return toResult(result);
          }

          case 'clash.runtime.get_proxy_group': {
            const group = args?.group as string;
            if (!group) throw new ClashControlMcpError('GROUP_NOT_FOUND', 'group is required', false);
            const result = await getProxyGroup(this.client, group, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            });
            return toResult(result);
          }

          case 'clash.runtime.test_proxy_delay': {
            const result = await testProxyDelay(this.client, {
              proxy: args?.proxy as string,
              target: args?.target as string | undefined,
              timeoutMs: args?.timeoutMs as number | undefined,
              samples: args?.samples as number | undefined,
            });
            return toResult(result);
          }

          case 'clash.runtime.select_proxy': {
            const result = await selectProxy(this.client, {
              group: args?.group as string,
              proxy: args?.proxy as string,
              confirmed: args?.confirmed as boolean,
            }, this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('proxies.select-persistent')
              ? this.adapter
              : null,
            this.adapterProbe?.currentProfileUid);
            return toResult(result);
          }

          case 'clash.runtime.list_proxy_providers': {
            return toResult(await listProxyProviders(this.client, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            }));
          }

          case 'clash.runtime.list_rule_providers': {
            return toResult(await listRuleProviders(this.client, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            }));
          }

          case 'clash.runtime.list_connections': {
            return toResult(await listConnections(this.client, {
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
              filter: args?.filter as string | undefined,
            }));
          }

          case 'clash.runtime.refresh_proxy_provider': {
            const result = await refreshProxyProvider(this.client, {
              name: args?.name as string,
              confirmed: args?.confirmed as boolean,
            });
            return toResult(result);
          }

          case 'clash.runtime.refresh_rule_provider': {
            const result = await refreshRuleProvider(this.client, {
              name: args?.name as string,
              confirmed: args?.confirmed as boolean,
            });
            return toResult(result);
          }

          case 'clash.runtime.close_connection': {
            const result = await closeConnection(this.client, {
              connectionId: args?.connectionId as string,
              confirmed: args?.confirmed as boolean,
            });
            return toResult(result);
          }

          case 'clash.config.create_workspace': {
            const result = createWorkspace(this.detection!);
            return toResult(result);
          }

          case 'clash.config.preview_change': {
            const result = previewChange({
              workspaceId: args?.workspaceId as string,
              changes: (args?.changes as ConfigChange[]) ?? [],
            });
            return toResult(result);
          }

          case 'clash.config.validate_change': {
            const result = validateChange(this.detection!, {
              workspaceId: args?.workspaceId as string,
            });
            return toResult(result);
          }

          case 'clash.config.apply_transaction': {
            const result = await applyTransaction(this.client, this.detection!, {
              workspaceId: args?.workspaceId as string,
              confirmed: args?.confirmed as boolean,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          case 'clash.config.rollback': {
            const result = await rollbackTransaction(this.client, {
              transactionId: args?.transactionId as string,
              confirmed: args?.confirmed as boolean,
              configRoot: this.detection?.configRoot ?? undefined,
            });
            return toResult(result);
          }

          case 'clash.transaction.resume': {
            const result = await resumeTransaction(
              this.client,
              this.detection!,
              args?.transactionId as string
            );
            return toResult(result);
          }

          case 'clash.recovery.status': {
            return toResult(getRecoveryStatus(this.detection!));
          }

          case 'clash.verge.set_unified_delay': {
            const params = {
              value: args?.value as boolean,
              confirmed: args?.confirmed as boolean,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'unified_delay', params, this.adapter)
              : await setUnifiedDelay(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.set_log_level': {
            const params = {
              value: args?.value as string,
              confirmed: args?.confirmed as boolean,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'log_level', params, this.adapter)
              : await setLogLevel(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.set_ipv6': {
            const params = {
              value: args?.value as boolean,
              confirmed: args?.confirmed as boolean,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'ipv6', params, this.adapter)
              : await setIpv6(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.configure_tun': {
            const params = {
              patch: args?.patch as Record<string, unknown>,
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'tun', params, this.adapter)
              : await configureTun(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.configure_dns_override': {
            const params = {
              patch: args?.patch as Record<string, unknown>,
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'dns', params, this.adapter)
              : await configureDnsOverride(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.configure_ports': {
            const params = {
              value: args?.value as number,
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.clash-patch')
              ? await modifySettingWithAdapter(this.client, this.detection!, 'ports', params, this.adapter)
              : await configurePorts(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.configure_lan_access': {
            const params = {
              value: args?.value as boolean,
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            };
            const result = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.allow-lan')
              ? await configureLanAccessWithAdapter(this.client, this.detection!, params, this.adapter)
              : await configureLanAccess(this.client, this.detection!, params);
            return toResult(result);
          }

          case 'clash.verge.set_auto_close_connection': {
            const adapter = this.adapter
              && this.adapterProbe?.authenticated
              && this.adapterProbe.capabilities.includes('settings.auto-close-connection')
              ? this.adapter
              : null;
            const result = await setAutoCloseConnection(this.detection!, {
              value: args?.value as boolean,
              confirmed: args?.confirmed as boolean,
            }, adapter);
            return toResult(result);
          }

          case 'clash.profiles.inspect_chain': {
            const result = inspectChain(this.detection!);
            return toResult(result);
          }

          case 'clash.merge.inspect': {
            const result = inspectMerge(this.detection!, {
              uid: args?.uid as string | undefined,
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
            });
            return toResult(result);
          }

          case 'clash.override.inspect': {
            const result = inspectOverride(this.detection!, {
              uid: args?.uid as string | undefined,
            });
            return toResult(result);
          }

          case 'clash.rules.inspect': {
            const result = inspectRules(this.detection!, {
              targetProfileUid: args?.targetProfileUid as string | undefined,
              source: args?.source as 'profile' | 'merge' | 'rules' | 'runtime' | undefined,
              section: args?.section as 'prepend' | 'append' | 'delete' | undefined,
              limit: args?.limit as number | undefined,
              cursor: args?.cursor as string | undefined,
            });
            return toResult(result);
          }

          case 'clash.profiles.refresh': {
            const result = await refreshProfile(this.detection!, {
              uid: args?.uid as string,
              confirmed: args?.confirmed as boolean,
              timeoutMs: args?.timeoutMs as number | undefined,
            }, this.adapterProbe?.authenticated ? this.adapter : null);
            if (result.status === 'REFRESHED') this.detectionCachedAt = 0;
            return toResult(result);
          }

          case 'clash.profiles.activate': {
            const result = await activateProfile(
              this.detection!,
              this.adapterProbe?.authenticated ? this.adapter : null,
              {
                uid: args?.uid as string,
                confirmed: args?.confirmed as boolean,
                confirmNonce: args?.confirmNonce as string | undefined,
                timeoutMs: args?.timeoutMs as number | undefined,
              },
              async () => {
                const version = await this.client.getVersion({ timeoutMs: 5_000 });
                const delay = await this.client.getProxyDelay(
                  'GLOBAL',
                  'https://www.gstatic.com/generate_204',
                  5_000,
                );
                const proxyReachable = typeof delay.delay === 'number' && delay.delay > 0;
                return {
                  ok: typeof version.version === 'string'
                    && version.version.length > 0
                    && proxyReachable,
                  controllerVersion: version.version ?? null,
                  proxyDelayMs: delay.delay ?? null,
                  error: proxyReachable
                    ? undefined
                    : delay.message ?? 'GLOBAL proxy delay test failed',
                };
              },
            );
            if (result.status === 'ACTIVATED') this.detectionCachedAt = 0;
            return toResult(result);
          }

          // v0.5-B: 5 profile write tools (independently Adapter-gated)
          case 'clash.profiles.update_metadata': {
            const result = await updateProfileMetadata(this.detection!, {
              uid: args?.uid as string,
              patch: (args?.patch as Record<string, unknown>) ?? {},
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          case 'clash.merge.update': {
            const result = await updateMerge(this.detection!, {
              targetProfileUid: args?.targetProfileUid as string | undefined,
              uid: args?.uid as string | undefined,
              patch: (args?.patch as Record<string, unknown>) ?? {},
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          case 'clash.override.update': {
            const result = await updateOverride(this.detection!, {
              targetProfileUid: args?.targetProfileUid as string | undefined,
              uid: args?.uid as string | undefined,
              patch: (args?.patch as Record<string, unknown>) ?? {},
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          case 'clash.rules.add': {
            const result = await addRules(this.detection!, {
              targetProfileUid: args?.targetProfileUid as string | undefined,
              uid: args?.uid as string | undefined,
              section: args?.section as 'prepend' | 'append' | 'delete',
              rules: (args?.rules as string[]) ?? [],
              beforeRuleFingerprint: args?.beforeRuleFingerprint as string | undefined,
              afterRuleFingerprint: args?.afterRuleFingerprint as string | undefined,
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          case 'clash.rules.remove': {
            const result = await removeRules(this.detection!, {
              targetProfileUid: args?.targetProfileUid as string | undefined,
              uid: args?.uid as string | undefined,
              section: args?.section as 'prepend' | 'append' | 'delete',
              ruleFingerprints: (args?.ruleFingerprints as string[]) ?? [],
              confirmed: args?.confirmed as boolean,
              confirmNonce: args?.confirmNonce as string | undefined,
            }, {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            });
            return toResult(result);
          }

          // v1.0-A: read-only network diagnosis
          case 'clash.optimize.diagnose_network': {
            const result = await diagnoseNetwork(
              this.client,
              this.detection!,
              this.adapterProbe,
              {
                skipProbes: args?.skipProbes as boolean | undefined,
                probeBudgetMs: args?.probeBudgetMs as number | undefined,
              },
            );
            return toResult(enforceReportCrossReferences(result));
          }

          // v1.0-B: read-only config structure optimizers
          case 'clash.optimize.dns': {
            const result = await optimizeDns(this.client, this.detection!);
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.rules': {
            const result = await optimizeRules(this.client, this.detection!);
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.proxy_groups': {
            const result = await optimizeProxyGroups(this.client, this.detection!);
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.health_checks': {
            const result = await optimizeHealthChecks(this.client, this.detection!);
            return toResult(enforceReportCrossReferences(result));
          }

          // v1.0-C: read-only service-specific optimizers
          case 'clash.optimize.openai': {
            const skipProbes = args?.skipProbes === true;
            const probeBudgetMs = typeof args?.probeBudgetMs === 'number' ? args.probeBudgetMs : undefined;
            const result = await optimizeOpenai(this.client, this.detection!, { skipProbes, probeBudgetMs });
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.github': {
            const skipProbes = args?.skipProbes === true;
            const probeBudgetMs = typeof args?.probeBudgetMs === 'number' ? args.probeBudgetMs : undefined;
            const result = await optimizeGithub(this.client, this.detection!, { skipProbes, probeBudgetMs });
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.youtube': {
            const skipProbes = args?.skipProbes === true;
            const probeBudgetMs = typeof args?.probeBudgetMs === 'number' ? args.probeBudgetMs : undefined;
            const result = await optimizeYoutube(this.client, this.detection!, { skipProbes, probeBudgetMs });
            return toResult(enforceReportCrossReferences(result));
          }
          case 'clash.optimize.streaming': {
            const skipProbes = args?.skipProbes === true;
            const probeBudgetMs = typeof args?.probeBudgetMs === 'number' ? args.probeBudgetMs : undefined;
            const result = await optimizeStreaming(this.client, this.detection!, { skipProbes, probeBudgetMs });
            return toResult(enforceReportCrossReferences(result));
          }

          // v1.0-D: read-only execution protocol helpers
          case 'clash.optimize.verify_baseline': {
            const originalBaseline = args?.originalBaseline as BaselineFingerprint;
            if (!originalBaseline || typeof originalBaseline !== 'object') {
              return toErrorResult({
                error: { code: 'INVALID_ARGUMENT', message: 'originalBaseline is required', recoverable: false },
              });
            }
            const result = await verifyBaseline(this.client, this.detection!, originalBaseline);
            return toResult(result);
          }
          case 'clash.optimize.compare_probes': {
            const beforeProbes = args?.beforeProbes as ProbeResult[];
            const afterProbes = args?.afterProbes as ProbeResult[];
            if (!Array.isArray(beforeProbes) || !Array.isArray(afterProbes)) {
              return toErrorResult({
                error: { code: 'INVALID_ARGUMENT', message: 'beforeProbes and afterProbes arrays are required', recoverable: false },
              });
            }
            const result = compareProbes(beforeProbes, afterProbes);
            return toResult(result);
          }
          case 'clash.optimize.execution_plan': {
            const baselineVerification = args?.baselineVerification as {
              matched: boolean;
              driftDetails: string[];
              originalBaseline: BaselineFingerprint;
              currentBaseline: BaselineFingerprint;
              verifiedAt: string;
            };
            const proposedActions = args?.proposedActions as ProposedAction[];
            if (!baselineVerification || !Array.isArray(proposedActions)) {
              return toErrorResult({
                error: { code: 'INVALID_ARGUMENT', message: 'baselineVerification and proposedActions are required', recoverable: false },
              });
            }
            // Build capabilities to check each tool's capability gate independently
            let mihomoVersion = null;
            let controllerReachable = false;
            try {
              mihomoVersion = await this.client.getVersion();
              controllerReachable = true;
            } catch {
              controllerReachable = false;
            }
            const caps = buildCapabilities(
              this.detection!,
              this.settings,
              mihomoVersion,
              controllerReachable,
              this.adapterProbe,
            );
            // Map tool names to their independent capability flags
            // Per v1.0-D: no global optimizationWriteEnabled — each tool has its own gate
            // v1.0 整改 P0-7 #3: capability 映射必须与底层工具真实 owner 和写入路径一致。
            //   - 持久设置写 (config.yaml/dns_config.yaml/verge.yaml) → persistentSettingsWrite
            //   - runtime 写 (Mihomo /configs PATCH) → runtimeSettingsWrite
            //   - Adapter GUI/内存同步 → vergeMemorySync
            //   - 未知情况 fail-closed
            const capabilityChecker = (toolName: string): boolean => {
              switch (toolName) {
                case 'clash.rules.add': return caps.features.rulesAdd;
                case 'clash.rules.remove': return caps.features.rulesRemove;
                case 'clash.merge.update': return caps.features.mergeWrite;
                case 'clash.override.update': return caps.features.overrideWrite;
                case 'clash.profiles.update_metadata': return caps.features.profileMetadataWrite;
                case 'clash.profiles.refresh': return caps.features.profileRefresh;
                case 'clash.profiles.activate': return caps.features.profileActivate;
                // v1.0 整改 P0-7: Verge 设置工具写入各自持久 owner
                // 不是 runtime API 写入，因此需要 persistentSettingsWrite 而非 runtimeSettingsWrite
                case 'clash.verge.configure_dns_override':
                case 'clash.verge.configure_tun':
                case 'clash.verge.configure_ports':
                case 'clash.verge.set_unified_delay':
                case 'clash.verge.set_log_level':
                case 'clash.verge.set_ipv6':
                  return caps.features.persistentSettingsWrite;
                case 'clash.verge.configure_lan_access':
                  // The tool selects the authenticated Adapter path when present,
                  // otherwise it falls back to the separately gated persistent path.
                  return caps.features.allowLanAdapterWriteSupported
                    || caps.features.persistentSettingsWrite;
                case 'clash.verge.set_auto_close_connection':
                  return caps.features.autoCloseConnectionWriteSupported;
                default:
                  // Unknown tools are fail-closed
                  return false;
              }
            };
            const result = buildExecutionPlan(baselineVerification, proposedActions, capabilityChecker);
            return toResult(result);
          }

          // 55. clash.verge.preferences.inspect (v1.1-A read-only)
          // Per v2.3.1 §6 v1.1-A line 849: read-only tool must NOT require Adapter
          // write capability, must NOT trigger GUI refresh / hotkey re-registration /
          // persistence.
          case 'clash.verge.preferences.inspect': {
            const adapterClient = this.adapter;
            const result = await inspectPreferences(this.detection!, adapterClient);
            return toResult(result);
          }

          // 56-58. clash.verge.preferences.set_basic / configure_theme / configure_layout
          // Per v2.3.1 §6 v1.1-C: write tools with structured Diff preview,
          // light confirmation, capability gate, and status values.
          case 'clash.verge.preferences.set_basic':
          case 'clash.verge.preferences.configure_theme':
          case 'clash.verge.preferences.configure_layout': {
            const execCtx = {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterAuthenticated: this.adapterProbe?.authenticated ?? false,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            };
            const params = {
              values: (args?.values as Record<string, unknown>) ?? {},
              confirm: args?.confirm as boolean | undefined,
              ownerFingerprint: args?.ownerFingerprint as string | undefined,
            };
            let result;
            if (name === 'clash.verge.preferences.set_basic') {
              result = await setBasicPreferences(this.detection!, execCtx, params);
            } else if (name === 'clash.verge.preferences.configure_theme') {
              result = await configureTheme(this.detection!, execCtx, params);
            } else {
              result = await configureLayout(this.detection!, execCtx, params);
            }
            return toResult(result);
          }

          // 59. clash.verge.preferences.configure_hotkeys
          // Per v2.3.1 §6 v1.1-C: hotkeys write with strong confirmation (nonce-bound).
          case 'clash.verge.preferences.configure_hotkeys': {
            const execCtx = {
              adapter: this.adapterProbe?.authenticated ? this.adapter : null,
              adapterAuthenticated: this.adapterProbe?.authenticated ?? false,
              adapterCapabilities: this.adapterProbe?.capabilities ?? [],
            };
            const params = {
              mapping: (args?.mapping as Record<string, string>) ?? {},
              enableGlobalHotkey: args?.enableGlobalHotkey as boolean,
              confirm: args?.confirm as boolean | undefined,
              nonce: args?.nonce as string | undefined,
              ownerFingerprint: args?.ownerFingerprint as string | undefined,
            };
            const result = await configureHotkeys(this.detection!, execCtx, params);
            return toResult(result);
          }

          default:
            return toErrorResult({ error: `Unknown tool: ${name}` });
        }
      } catch (err) {
        if (err instanceof ClashControlMcpError) {
          return toErrorResult({ error: err.toJSON() });
        }
        return toErrorResult({
          error: {
            code: 'INTERNAL_ERROR',
            message: normalizeError(err),
            recoverable: false,
          },
        });
      }
    });
  }

  async run(): Promise<void> {
    const transport = new StdioServerTransport();
    await this.server.connect(transport);
  }
}

export function toResult(data: unknown): CallToolResult {
  const redacted = redactValue(data);
  // P1-3: If the result looks like an error, set isError: true so MCP
  // clients don't treat it as success. Older settings/profile tools use
  // `status`, while runtime tools use `state`; both are protocol outcomes.
  const errorStatuses = new Set([
    'BLOCKED', 'REJECTED', 'RECOVERY_REQUIRED', 'UNVERIFIED',
    'FAILED', 'TIMEOUT', 'RATE_LIMITED', 'BUSY',
    // v0.5-B P1-3: error statuses that must set isError: true
    'OWNER_NOT_FOUND', 'NOT_SUPPORTED', 'CHANGED', 'ROLLBACK_FAILED',
    // v1.1-C: verification-failure statuses that must set isError: true
    'ROLLED_BACK',
  ]);
  if (data !== null && typeof data === 'object' && 'error' in data) {
    const record = data as { status?: unknown; state?: unknown; error?: unknown };
    const outcome = typeof record.status === 'string'
      ? record.status
      : typeof record.state === 'string'
        ? record.state
        : null;
    if (outcome && errorStatuses.has(outcome) && !!record.error) {
      return {
        content: [{ type: 'text', text: JSON.stringify(redacted, null, 2) }],
        isError: true,
      };
    }
  }
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(redacted, null, 2),
      },
    ],
  };
}

export function toErrorResult(data: unknown): CallToolResult {
  return {
    ...toResult(data),
    isError: true,
  };
}
