/**
 * Tools: Verge Preferences (v1.1)
 *
 * Per v2.3.1 section 6 v1.1:
 *   - v1.1-A: read-only inspect + versioned field schema (allowlist/enum/platform/risk/effectiveTiming)
 *   - v1.1-B: Adapter native write + compensating rollback (handled in Adapter + adapter client)
 *   - v1.1-C: MCP preview + confirmation + capability gate (write tools)
 *   - v1.1-D: tests + verification
 *
 * Allowlist (v2.3.1 section 6 v1.1 line 833-836):
 *   - Basic:    language, theme_mode, tray_event, env_type, start_page
 *   - Theme:    primary_color, secondary_color, primary_text, secondary_text,
 *               info_color, error_color, warning_color, success_color, font_family
 *               (9 fields, NO css_injection, NO background image path)
 *   - Layout:   traffic_graph, enable_memory_usage, enable_group_icon,
 *               pause_render_traffic_stats_on_blur, collapse_navbar, menu_icon,
 *               notice_position, enable_hover_jump_navigator, menu_order
 *               (9 fields, NO common_tray_icon -- icon file ops are unsafe for HTTP write)
 *   - Hotkeys:  enable_global_hotkey + 8-function mapping
 *               (open_or_close_dashboard, clash_mode_rule, clash_mode_global,
 *                clash_mode_direct, toggle_system_proxy, toggle_tun_mode,
 *                entry_lightweight_mode, reactivate_profiles -- NO quit/hide)
 *
 * Excluded (v2.3.1 section 6 v1.1 line 838-842):
 *   - startup_script, config/kernel dirs, WebDAV credentials, external-controller,
 *     auto-launch, system proxy, TUN, DNS, ports -- non-UI preferences
 *   - Any CSS, any script, any file path, any Preference key, any JSON/YAML Patch
 *
 * effectiveTiming (v2.3.1 section 6 v1.1-A line 847):
 *   - IMMEDIATE:    field is applied to memory + persisted + GUI/sideEffect verified in same call
 *   - NEXT_LAUNCH:  requires restarting Verge (e.g. start_page)
 *   - NEXT_LAUNCH:  requires full Verge restart (rare; reserved)
 */

import type { VergeDetectionResult } from '../verge-detector.js';
import type {
  VergeAdapterClient,
  AdapterVergePreferencesWriteResponse,
  AdapterHotkeysWriteResponse,
} from '../verge-adapter-client.js';
import { ClashControlMcpError, ErrorCode } from '../errors.js';
import { createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { configFingerprint } from '../rule-fingerprint.js';
import { redactValue } from '../redaction.js';

// ============================================================================
// v1.1-A: Schema definitions
// ============================================================================

export type PreferenceCategory = 'basic' | 'theme' | 'layout' | 'hotkeys';
export type EffectiveTiming = 'IMMEDIATE' | 'NEXT_WINDOW' | 'NEXT_LAUNCH';
export type RiskLevel = 'low' | 'medium' | 'high';
export type ConfirmationLevel = 'light' | 'strong';
export type Platform = 'darwin' | 'windows' | 'linux';
export type VerificationStatus =
  | 'COMMITTED'        // effectiveTiming satisfied; memory+persisted+GUI/sideEffect verified
  | 'PENDING_RESTART'  // delayed effect: reopen window (NEXT_WINDOW) or restart (NEXT_LAUNCH)
  | 'UNVERIFIED'       // write happened but a required state could not be verified
  | 'ROLLED_BACK'      // verification failed, rollback succeeded
  | 'RECOVERY_REQUIRED'// rollback failed; needs recovery
  | 'BLOCKED'          // capability gate or precondition blocked the operation
  | 'REJECTED';        // request rejected (invalid value, state drift, etc.)

/** Schema version for the preferences field registry. */
export const PREFERENCES_SCHEMA_VERSION = '1.0.0';

/** Maximum font_family length -- guards against oversized payloads. */
const MAX_FONT_FAMILY_LEN = 128;
/** Maximum menu_order entries (must be a subset of known nav items). */
const MAX_MENU_ORDER_LEN = 32;
/** Maximum hotkey accelerator string length. */
const MAX_ACCELERATOR_LEN = 64;

// ---------------------------------------------------------------------------
// Basic category enums (v2.3.1 section 6 v1.1 line 833)
// ---------------------------------------------------------------------------

const VALID_LANGUAGES = new Set(['en', 'ru', 'zh', 'fa', 'tt', 'id', 'ar', 'ko', 'tr', 'de', 'es', 'jp', 'zhtw']);
const VALID_THEME_MODES = new Set(['light', 'dark', 'system']);
const VALID_TRAY_EVENTS = new Set(['main_window', 'tray_menu', 'system_proxy', 'tun_mode', 'disable']);
const VALID_ENV_TYPES = new Set(['bash', 'fish', 'nushell', 'cmd', 'powershell']);
// start_page is bounded to real Verge nav paths (with leading slash); arbitrary paths are rejected.
const VALID_START_PAGES = new Set(['/', '/proxies', '/profile', '/connections', '/rules', '/logs', '/unlock', '/settings']);

// ---------------------------------------------------------------------------
// Theme category: color + font validation
// ---------------------------------------------------------------------------

/**
 * Color must be a 6- or 8-digit hex string (with leading #).
 * Rejects rgb(), hsl(), named colors, var(--x), url() -- anything that could
 * carry CSS injection or external resources. Per v2.3.1 section 6 v1.1 line 834.
 */
const COLOR_RE = /^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

/**
 * Font family must be a plain font name list. Rejects:
 *   - URLs (http:, https:, //, data:)
 *   - Semicolons (CSS statement terminator)
 *   - Curly braces (CSS block delimiter)
 *   - Control characters (C0 + DEL + unicode C1/control categories)
 *   - Backslash (string-context escape)
 *
 * Per v2.3.1 section 6 v1.1 line 834.
 */
const FONT_FORBIDDEN_RE = /[;{}\\\u0000-\u001F\u007F-\u009F]|https?:|\/\//i;

// ---------------------------------------------------------------------------
// Layout category: enums and bounds
// ---------------------------------------------------------------------------

const VALID_MENU_ICONS = new Set(['monochrome', 'colorful', 'disable']);
const VALID_NOTICE_POSITIONS = new Set(['top-left', 'top-right', 'bottom-left', 'bottom-right']);

// ---------------------------------------------------------------------------
// Hotkeys: function-name allowlist
// ---------------------------------------------------------------------------

/**
 * Hotkey function names whitelisted by Clash Verge Rev -- only the 8 functions
 * exposed in the UI HotkeyViewer (per real source: hotkey-viewer.tsx HOTKEY_FUNC).
 * `quit` and `hide` are NOT in the UI HotkeyViewer -- they are internal/system.
 *
 * Any function name not in this set is rejected (v2.3.1 section 6 v1.1 line 836).
 */
export const HOTKEY_FUNCTION_ALLOWLIST = new Set<string>([
  'open_or_close_dashboard',
  'clash_mode_rule',
  'clash_mode_global',
  'clash_mode_direct',
  'toggle_system_proxy',
  'toggle_tun_mode',
  'entry_lightweight_mode',
  'reactivate_profiles',
]);

/**
 * Accelerator grammar (subset of Electron/Tauri accelerator syntax).
 * Permits: Modifier+Key chains where modifiers come from
 * {Command/Cmd/Super, Control/Ctrl, Alt/Option, Shift} and the terminal key is
 * a single A-Z, 0-9, F1-F24, or one of the named special keys.
 * Disallows empty strings and any other characters.
 */
const ACCELERATOR_RE = /^(CommandOrControl|CommandOrCtrl|CmdOrControl|CmdOrCtrl|Command|Cmd|Super|Meta|Control|Ctrl|Alt|Option|Shift)(\+(CommandOrControl|CommandOrCtrl|CmdOrControl|CmdOrCtrl|Command|Cmd|Super|Meta|Control|Ctrl|Alt|Option|Shift))*\+([A-Za-z0-9]|F([1-9]|1[0-9]|2[0-4])|Space|Enter|Escape|Tab|Backspace|Up|Down|Left|Right|Home|End|PageUp|PageDown)$/;

/**
 * Canonical system-reserved accelerators. Modifier aliases are normalized
 * before this set is checked so `Cmd+Q`, `Meta+Q`, and `Command+Q` cannot
 * bypass the same safety rule. `CommandOrControl` expands to both platform
 * meanings, which is intentionally conservative for a cross-platform MCP.
 */
const SYSTEM_RESERVED_ACCELERATORS = new Set<string>([
  // macOS application/window/system shortcuts
  'command+q',
  'command+w',
  'command+m',
  'command+h',
  'command+space',
  'command+tab',
  'alt+command+escape',
  'alt+command+space',
  'command+control+q',
  'command+control+space',
  'control+space',
  'alt+control+space',
  // Windows/Linux window/session shortcuts
  'alt+f4',
  'alt+control+del',
  'alt+control+delete',
]);

function canonicalAcceleratorVariants(accelerator: string): string[] {
  const parts = accelerator.split('+');
  const key = parts.pop()!.toLowerCase();
  const modifiers: string[] = [];
  let commandOrControl = false;

  for (const part of parts) {
    switch (part) {
      case 'Command':
      case 'Cmd':
      case 'Super':
      case 'Meta':
        modifiers.push('command');
        break;
      case 'CommandOrControl':
      case 'CommandOrCtrl':
      case 'CmdOrControl':
      case 'CmdOrCtrl':
        commandOrControl = true;
        break;
      case 'Control':
      case 'Ctrl':
        modifiers.push('control');
        break;
      case 'Alt':
      case 'Option':
        modifiers.push('alt');
        break;
      case 'Shift':
        modifiers.push('shift');
        break;
    }
  }

  const platformModifiers = commandOrControl ? ['command', 'control'] : [null];
  return [...new Set(platformModifiers.map((platformModifier) => {
    const normalized = [...modifiers, ...(platformModifier ? [platformModifier] : [])];
    normalized.sort();
    return `${[...new Set(normalized)].join('+')}+${key}`;
  }))];
}

// ---------------------------------------------------------------------------
// Layout nav items (subset whitelist for menu_order validation)
// ---------------------------------------------------------------------------

/**
 * Known Clash Verge Rev nav items -- real route paths from _routers.tsx
 * (with leading slash). menu_order must be a non-duplicate subset of this list.
 * Per v2.3.1 section 6 v1.1 line 835.
 */
export const LAYOUT_NAV_ITEMS = new Set<string>([
  '/',
  '/proxies',
  '/profile',
  '/connections',
  '/rules',
  '/logs',
  '/unlock',
  '/settings',
]);

// ============================================================================
// Field registry
// ============================================================================

export interface PreferenceFieldSchema {
  /** Stable field key as used in verge.yaml. */
  key: string;
  category: PreferenceCategory;
  risk: RiskLevel;
  confirmation: ConfirmationLevel;
  effectiveTiming: EffectiveTiming;
  /** Platforms where this field is supported. Empty = all platforms. */
  platforms: Platform[];
  /** Minimum Clash Verge Rev app version that supports this field. */
  minAppVersion?: string;
  sideEffects: string[];
  limitations: string[];
  /** Validate a candidate value. Returns list of error messages (empty = valid). */
  validateValue?: (value: unknown, ctx: ValidationContext) => string[];
  /** Default value, when known. */
  defaultValue?: unknown;
}

export interface ValidationContext {
  /** Current platform (used by platform-conditional fields). */
  platform: Platform;
  /** Current Verge app version. */
  appVersion: string | null;
}

/**
 * THE allowlist. Any preference key not present here is treated as unsupported
 * and rejected by both inspect (excluded from result) and write tools.
 *
 * Per v2.3.1 section 6 v1.1 line 838-842: startup_script, kernel/config dirs,
 * WebDAV credentials, external-controller, auto-launch, system proxy, TUN,
 * DNS, ports are explicitly excluded -- they belong to other tools and risk
 * models.
 */
export const PREFERENCE_FIELDS: Record<string, PreferenceFieldSchema> = {
  // ---- Basic ----
  language: {
    key: 'language',
    category: 'basic',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['GUI language switched in current window'],
    limitations: [],
    validateValue: (v) => typeof v === 'string' && VALID_LANGUAGES.has(v)
      ? []
      : [`language must be one of: ${[...VALID_LANGUAGES].join(', ')}`],
    defaultValue: 'en',
  },
  theme_mode: {
    key: 'theme_mode',
    category: 'basic',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['GUI theme switched in current window'],
    limitations: [],
    validateValue: (v) => typeof v === 'string' && VALID_THEME_MODES.has(v)
      ? []
      : [`theme_mode must be one of: ${[...VALID_THEME_MODES].join(', ')}`],
    defaultValue: 'system',
  },
  tray_event: {
    key: 'tray_event',
    category: 'basic',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    // UI hidden on Linux (OS !== 'linux' guard in setting-verge-basic.tsx)
    platforms: ['darwin', 'windows'],
    minAppVersion: '2.5.0',
    sideEffects: ['Tray click behavior changed'],
    limitations: [],
    validateValue: (v) => typeof v === 'string' && VALID_TRAY_EVENTS.has(v)
      ? []
      : [`tray_event must be one of: ${[...VALID_TRAY_EVENTS].join(', ')}`],
    defaultValue: 'main_window',
  },
  env_type: {
    key: 'env_type',
    category: 'basic',
    risk: 'low',
    confirmation: 'light',
    // Real source: controls "copy proxy env" output format; applied immediately,
    // does NOT require restart.
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Copy proxy environment variable output format changes immediately'],
    // Real source: default is platform-dependent (windows->powershell, others->bash)
    limitations: ['default is platform-dependent: powershell on Windows, bash on others'],
    validateValue: (v) => typeof v === 'string' && VALID_ENV_TYPES.has(v)
      ? []
      : [`env_type must be one of: ${[...VALID_ENV_TYPES].join(', ')}`],
    defaultValue: undefined,
  },
  start_page: {
    key: 'start_page',
    category: 'basic',
    risk: 'low',
    confirmation: 'light',
    // Clash Verge keeps one unique `main` WebView and merely hides/shows it
    // when the dashboard is closed. start_page is read only while building
    // that WebView, so the value becomes effective on the next app launch.
    effectiveTiming: 'NEXT_LAUNCH',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Default page on the next Clash Verge launch changes'],
    limitations: ['Closing and reopening the dashboard reuses the current WebView; restart Clash Verge to apply'],
    validateValue: (v) => typeof v === 'string' && VALID_START_PAGES.has(v)
      ? []
      : [`start_page must be one of: ${[...VALID_START_PAGES].join(', ')}`],
    defaultValue: '/',
  },

  // ---- Theme ----
  // Per v2.3.1 section 6 v1.1 line 834: only predefined color fields + font_family.
  // css_injection, arbitrary background image paths, and external resources
  // are NOT opened. Inspect must NOT echo excluded field bodies.
  theme_primary_color: {
    key: 'primary_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Primary UI color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['primary_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_secondary_color: {
    key: 'secondary_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Secondary UI color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['secondary_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_primary_text: {
    key: 'primary_text',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Primary text color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['primary_text must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_secondary_text: {
    key: 'secondary_text',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Secondary text color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['secondary_text must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_info_color: {
    key: 'info_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Info color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['info_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_error_color: {
    key: 'error_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Error color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['error_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_warning_color: {
    key: 'warning_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Warning color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['warning_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_success_color: {
    key: 'success_color',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Success color changes immediately'],
    limitations: ['default value unknown — inspect returns null when unset'],
    validateValue: (v) => typeof v === 'string' && COLOR_RE.test(v)
      ? []
      : ['success_color must be a #RRGGBB or #RRGGBBAA hex string'],
    defaultValue: undefined,
  },
  theme_font_family: {
    key: 'font_family',
    category: 'theme',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Font family changes immediately'],
    limitations: ['Only plain font name lists are accepted; URLs, CSS, and scripts are rejected'],
    validateValue: (v) => {
      if (typeof v !== 'string') return ['font_family must be a string'];
      if (v.length > MAX_FONT_FAMILY_LEN) return [`font_family must be <= ${MAX_FONT_FAMILY_LEN} characters`];
      if (FONT_FORBIDDEN_RE.test(v)) return ['font_family contains forbidden characters (URLs, semicolons, braces, or control chars)'];
      return [];
    },
    defaultValue: '',
  },

  // ---- Layout ----
  // Per v2.3.1 section 6 v1.1 line 835: verified UI fields. menu_order must be a
  // non-duplicate subset of current nav items; numeric fields must have bounds.
  // Field keys match actual IVerge struct field names in verge.rs.
  layout_traffic_graph: {
    key: 'traffic_graph',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Traffic graph rendering toggled immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['traffic_graph must be a boolean'],
    defaultValue: true,
  },
  layout_enable_memory_usage: {
    key: 'enable_memory_usage',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Memory usage panel toggled immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['enable_memory_usage must be a boolean'],
    defaultValue: true,
  },
  layout_enable_group_icon: {
    key: 'enable_group_icon',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Proxy group icons toggled immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['enable_group_icon must be a boolean'],
    defaultValue: true,
  },
  layout_pause_render_traffic_stats_on_blur: {
    key: 'pause_render_traffic_stats_on_blur',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Pause traffic stats rendering on window blur toggled immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['pause_render_traffic_stats_on_blur must be a boolean'],
    // Real source: layout-viewer.tsx default is TRUE
    defaultValue: true,
  },
  layout_collapse_navbar: {
    key: 'collapse_navbar',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    // Real source: current window DOES refresh via frontend state -- IMMEDIATE
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Navigation bar collapse state refreshes via frontend state'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['collapse_navbar must be a boolean'],
    defaultValue: false,
  },
  // NOTE: common_tray_icon, sysproxy_tray_icon, tun_tray_icon, tray_icon REMOVED
  // from v1.1 write scope -- they involve icon file selection + copyIconFile
  // operations that are unsafe for HTTP write (per Codex P0 review).
  layout_menu_icon: {
    key: 'menu_icon',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Menu icon style changes immediately'],
    limitations: ['Only predefined icon identifiers are accepted'],
    validateValue: (v) => typeof v === 'string' && VALID_MENU_ICONS.has(v)
      ? []
      : [`menu_icon must be one of: ${[...VALID_MENU_ICONS].join(', ')}`],
    defaultValue: 'monochrome',
  },
  layout_notice_position: {
    key: 'notice_position',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Notification position changes immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'string' && VALID_NOTICE_POSITIONS.has(v)
      ? []
      : [`notice_position must be one of: ${[...VALID_NOTICE_POSITIONS].join(', ')}`],
    defaultValue: 'top-right',
  },
  layout_enable_hover_jump_navigator: {
    key: 'enable_hover_jump_navigator',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Hover jump navigator toggled immediately'],
    limitations: [],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['enable_hover_jump_navigator must be a boolean'],
    // Real source: layout-viewer.tsx default is TRUE
    defaultValue: true,
  },
  layout_menu_order: {
    key: 'menu_order',
    category: 'layout',
    risk: 'low',
    confirmation: 'light',
    // Real source: sidebar menu order refreshes via frontend state -- IMMEDIATE
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Sidebar menu order refreshes via frontend state'],
    limitations: [],
    validateValue: (v) => {
      if (!Array.isArray(v)) return ['menu_order must be an array of nav item names'];
      if (v.length > MAX_MENU_ORDER_LEN) return [`menu_order must be <= ${MAX_MENU_ORDER_LEN} entries`];
      if (v.some((x) => typeof x !== 'string')) return ['menu_order entries must be strings'];
      const seen = new Set<string>();
      for (const item of v) {
        if (!LAYOUT_NAV_ITEMS.has(item)) return [`menu_order entry "${item}" is not a known nav item`];
        if (seen.has(item)) return [`menu_order entry "${item}" is duplicated`];
        seen.add(item);
      }
      return [];
    },
    defaultValue: ['/', '/proxies', '/profile', '/connections', '/rules', '/logs', '/unlock', '/settings'],
  },

  // ---- Hotkeys ----
  // Per v2.3.1 section 6 v1.1 line 836 + v1.1-B line 856:
  //   - function names and accelerator syntax must be allowlist-validated
  //   - duplicates, system-reserved combos, unknown functions, empty keys rejected
  //   - strong confirmation required (nonce-bound)
  hotkeys_enable_global: {
    key: 'enable_global_hotkey',
    category: 'hotkeys',
    risk: 'medium',
    confirmation: 'strong',
    effectiveTiming: 'IMMEDIATE',
    platforms: [],
    minAppVersion: '2.5.0',
    sideEffects: ['Global hotkey registration toggled at OS level'],
    limitations: ['Requires OS-level accessibility permission on macOS'],
    validateValue: (v) => typeof v === 'boolean' ? [] : ['enable_global_hotkey must be a boolean'],
    // Real source: hotkey-viewer.tsx default is TRUE (verge?.enable_global_hotkey ?? true)
    defaultValue: true,
  },
};

/**
 * Validate a hotkey mapping (function name to accelerator string).
 * Used by both inspect (read-only validation of current state) and write tools.
 *
 * Per v2.3.1 section 6 v1.1 line 836:
 *   - function name must be in HOTKEY_FUNCTION_ALLOWLIST
 *   - accelerator must match ACCELERATOR_RE
 *   - empty string is rejected (use delete instead)
 *   - system-reserved combos are rejected
 *   - duplicate combos (same accelerator for two functions) are rejected at write time
 */
export function validateHotkeyMapping(
  mapping: Record<string, string>,
  options: { allowEmpty?: boolean } = {},
): string[] {
  const errors: string[] = [];
  const seenAccelerators = new Map<string, string>();  // canonical accelerator variant to function

  for (const [funcName, accelerator] of Object.entries(mapping)) {
    if (!HOTKEY_FUNCTION_ALLOWLIST.has(funcName)) {
      errors.push(`unknown hotkey function: "${funcName}"`);
      continue;
    }
    if (typeof accelerator !== 'string') {
      errors.push(`accelerator for "${funcName}" must be a string`);
      continue;
    }
    if (accelerator === '') {
      if (!options.allowEmpty) {
        errors.push(`accelerator for "${funcName}" must not be empty (use delete instead)`);
      }
      continue;
    }
    if (accelerator.length > MAX_ACCELERATOR_LEN) {
      errors.push(`accelerator for "${funcName}" exceeds ${MAX_ACCELERATOR_LEN} characters`);
      continue;
    }
    if (!ACCELERATOR_RE.test(accelerator)) {
      errors.push(`accelerator "${accelerator}" for "${funcName}" has invalid syntax`);
      continue;
    }
    const canonicalVariants = canonicalAcceleratorVariants(accelerator);
    if (canonicalVariants.some((variant) => SYSTEM_RESERVED_ACCELERATORS.has(variant))) {
      errors.push(`accelerator "${accelerator}" for "${funcName}" is system-reserved`);
      continue;
    }
    const duplicateVariant = canonicalVariants.find((variant) => seenAccelerators.has(variant));
    if (duplicateVariant) {
      errors.push(
        `accelerator "${accelerator}" is duplicated between "${seenAccelerators.get(duplicateVariant)}" and "${funcName}"`,
      );
      continue;
    }
    for (const variant of canonicalVariants) {
      seenAccelerators.set(variant, funcName);
    }
  }
  return errors;
}

/**
 * Check whether a field is supported on the current platform/version.
 * Returns 'supported' / 'unsupported_platform' / 'unsupported_version' / 'unknown_field'.
 */
export function checkFieldSupport(
  fieldKey: string,
  ctx: ValidationContext,
): 'supported' | 'unsupported_platform' | 'unsupported_version' | 'unknown_field' {
  const schema = PREFERENCE_FIELDS[fieldKey];
  if (!schema) return 'unknown_field';
  if (schema.platforms.length > 0 && !schema.platforms.includes(ctx.platform)) {
    return 'unsupported_platform';
  }
  // Per Codex P0-1 requirement 2: unknown Verge version (appVersion=null) must
  // return 'unsupported_version' for fields with minAppVersion set, NOT 'supported'.
  if (schema.minAppVersion) {
    if (!ctx.appVersion || !isVersionGte(ctx.appVersion, schema.minAppVersion)) {
      return 'unsupported_version';
    }
  }
  return 'supported';
}

/** Compare two semver-like strings (e.g. "2.5.1" >= "2.5.0"). */
function isVersionGte(actual: string, required: string): boolean {
  const a = actual.split('.').map((x) => parseInt(x, 10) || 0);
  const r = required.split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(a.length, r.length); i++) {
    const av = a[i] ?? 0;
    const rv = r[i] ?? 0;
    if (av > rv) return true;
    if (av < rv) return false;
  }
  return true;
}

/**
 * Detect the current platform from process.platform.
 * Exposed for testability.
 */
export function detectPlatform(): Platform {
  if (process.platform === 'darwin') return 'darwin';
  if (process.platform === 'win32') return 'windows';
  return 'linux';
}

/**
 * Parse the `hotkeys` field from verge.yaml into a function-to-accelerator map.
 *
 * Real Clash Verge 2.5.1 verge.yaml format (per hotkey-viewer.tsx):
 *   hotkeys: string[]  where each item is "function,accelerator"
 *                       e.g. "open_or_close_dashboard,CommandOrControl+Shift+V"
 * The UI parses by splitting on comma, then splits key on '+'.
 *
 * For backward compatibility with test fixtures that use the legacy object form
 * (Record<string, string>), we also accept that shape.
 */
export function parseHotkeysArray(rawHotkeys: unknown): Record<string, string> {
  const mapping: Record<string, string> = {};
  if (Array.isArray(rawHotkeys)) {
    for (const entry of rawHotkeys) {
      if (typeof entry !== 'string') continue;
      const commaIdx = entry.indexOf(',');
      if (commaIdx === -1) continue;
      const func = entry.slice(0, commaIdx).trim();
      const accel = entry.slice(commaIdx + 1).trim();
      if (func && accel) mapping[func] = accel;
    }
  } else if (typeof rawHotkeys === 'object' && rawHotkeys !== null) {
    // Legacy object form (for backward compat with test fixtures).
    Object.assign(mapping, rawHotkeys as Record<string, string>);
  }
  return mapping;
}

// ============================================================================
// v1.1-A: Inspect (read-only)
// ============================================================================

/**
 * The shape returned by clash.verge.preferences.inspect.
 *
 * Per v2.3.1 section 6 v1.1-A line 846-848:
 *   - From Adapter memory state AND verge.yaml, grouped by category
 *   - Sensitive fields and non-Preferences fields MUST NOT appear
 *   - Each field must return owner, supported, currentValue, defaultValue,
 *     sideEffects, limitations
 *   - Unknown versions default to read-only or unsupported
 */
export interface PreferencesInspectResult {
  schemaVersion: string;
  detectedPlatform: Platform;
  appVersion: string | null;
  sources: {
    adapterMemory: boolean;     // did Adapter return memory state?
    vergeYaml: boolean;         // did we read verge.yaml?
  };
  /** Owner fingerprint used by write tools to detect state drift. */
  ownerFingerprint: string;
  basic: CategoryInspection;
  theme: CategoryInspection;
  layout: CategoryInspection;
  hotkeys: HotkeysInspection;
  /** Explicitly excluded sensitive/non-Preferences keys (names only, never values). */
  excludedKeys: string[];
  notes: string[];
}

export interface CategoryInspection {
  fields: FieldInspection[];
}

export interface FieldInspection {
  key: string;
  schemaKey: string;          // key in PREFERENCE_FIELDS registry
  category: PreferenceCategory;
  supported: 'supported' | 'unsupported_platform' | 'unsupported_version' | 'unknown_field';
  owner: 'verge_settings';    // all preferences are owned by verge.yaml (per v2.3.1 section 6 v1.1 line 819)
  currentValue: unknown;
  defaultValue: unknown | null;
  risk: RiskLevel;
  confirmation: ConfirmationLevel;
  effectiveTiming: EffectiveTiming;
  sideEffects: string[];
  limitations: string[];
  validationErrors: string[]; // validation errors in the CURRENT value (if any)
}

export interface HotkeysInspection {
  fields: FieldInspection[];
  /** Current function to accelerator map (validated). */
  mapping: Record<string, string>;
  /** Validation errors in the current mapping (duplicates, unknown functions, etc.). */
  mappingErrors: string[];
  enableGlobalHotkey: boolean | null;
}

/**
 * Read preferences from Adapter memory + verge.yaml and return a structured,
 * allowlist-filtered inspection. Read-only -- does NOT require Adapter write
 * capability, does NOT trigger GUI refresh / hotkey re-registration / persistence.
 *
 * Per v2.3.1 section 6 v1.1-A line 849.
 */
export async function inspectPreferences(
  detection: VergeDetectionResult,
  adapterClient: VergeAdapterClient | null,
  options: { platform?: Platform } = {},
): Promise<PreferencesInspectResult> {
  const platform = options.platform ?? detectPlatform();
  const appVersion = detection.appVersion;
  const ctx: ValidationContext = { platform, appVersion };

  // ---- Source 1: verge.yaml (always read when available) ----
  let vergeYamlState: Record<string, unknown> = {};
  let vergeYamlRead = false;
  if (detection.vergeYaml && typeof detection.vergeYaml === 'object') {
    vergeYamlState = { ...(detection.vergeYaml as Record<string, unknown>) };
    vergeYamlRead = true;
  }

  // ---- Source 2: Adapter memory state (best-effort) ----
  // Per v2.3.1 section 6 v1.1-A line 846: read from Adapter memory state when available.
  // The Adapter exposes memory state via /adapter/v1/settings/verge-preferences
  // (added in v1.1-B). If the capability is missing or the call fails, we fall
  // back to verge.yaml only.
  let adapterMemoryState: Record<string, unknown> = {};
  let adapterMemoryRead = false;
  let adapterOwnerFingerprint: string | null = null;
  if (adapterClient) {
    try {
      const response = await adapterClient.getVergePreferences();
      if (response?.ok && response.memoryState && typeof response.memoryState === 'object') {
        adapterMemoryState = { ...(response.memoryState as Record<string, unknown>) };
        adapterMemoryRead = true;
        if (/^[0-9a-f]{32}$/.test(response.ownerFingerprint)) {
          adapterOwnerFingerprint = response.ownerFingerprint;
        }
      }
    } catch {
      // Adapter unreachable or capability missing -- fall back to verge.yaml only.
      // This is acceptable for a read-only tool per v2.3.1 section 6 v1.1-A line 849.
    }
  }

  // Merge: Adapter memory takes precedence (it is the live draft), verge.yaml is
  // the persisted snapshot. We report which sources were used.
  const merged: Record<string, unknown> = { ...vergeYamlState, ...adapterMemoryState };

  // ---- Owner fingerprint (for write-tool state drift detection) ----
  // Use the same algorithm and source as the Adapter: SHA-256 over the exact
  // verge.yaml bytes, truncated to 16 bytes (32 lowercase hex characters).
  // Never substitute an object/JSON fingerprint: YAML normalization would make
  // it impossible to compare this value with write-preview evidence.
  let localOwnerFingerprint: string | null = null;
  if (detection.vergeYamlPath) {
    try {
      const ownerBytes = await readFile(detection.vergeYamlPath);
      localOwnerFingerprint = createHash('sha256')
        .update(ownerBytes)
        .digest('hex')
        .slice(0, 32);
    } catch {
      // Read-only inspection still succeeds, but the result explicitly reports
      // that no confirmation-grade owner fingerprint was available.
    }
  }
  const ownerFingerprint = adapterOwnerFingerprint ?? localOwnerFingerprint ?? '';
  const ownerFingerprintMismatch = adapterOwnerFingerprint !== null
    && localOwnerFingerprint !== null
    && adapterOwnerFingerprint !== localOwnerFingerprint;

  // ---- Build per-category inspections ----
  const basicFields: FieldInspection[] = [];
  const themeFields: FieldInspection[] = [];
  const layoutFields: FieldInspection[] = [];

  // Track explicitly excluded sensitive/non-Preferences keys (names only).
  // Per v2.3.1 section 6 v1.1 line 838-842 + line 834 (css_injection etc.).
  const EXCLUDED_KEYS = new Set<string>([
    'startup_script',
    'clash_core',           // kernel selector -- non-UI
    'config_dir',           // config directory
    'app_log_dir',          // log directory
    'core_dir',             // kernel directory
    'webdav_url',           // WebDAV credentials
    'webdav_username',
    'webdav_password',
    'external_controller',  // controller config -- non-UI
    'external_controller_secret',
    'enable_system_proxy',  // system proxy -- non-UI
    'enable_tun_mode',      // TUN -- non-UI
    'enable_dns_settings',  // DNS override -- non-UI
    'mixed_port',           // ports -- non-UI
    'proxy_port',
    'socks_port',
    'redir_port',
    'tproxy_port',
    'enable_auto_launch',   // auto-launch -- non-UI
    'auto_enable_connection_state', // non-UI behavior
    'css_injection',        // CSS injection -- explicitly excluded (v2.3.1 section 6 v1.1 line 834)
    'background_image',     // background image path -- explicitly excluded
    'background_image_blur',
    // Anything else not in PREFERENCE_FIELDS is also implicitly excluded.
  ]);
  const excludedKeysFound: string[] = [];
  for (const key of Object.keys(merged)) {
    if (EXCLUDED_KEYS.has(key)) {
      excludedKeysFound.push(key);
    }
  }

  // ---- Iterate the allowlist and build field inspections ----
  // Theme fields are nested under `theme_setting` in verge.yaml; basic/layout
  // fields are top-level. We resolve the current value accordingly.
  for (const [schemaKey, schema] of Object.entries(PREFERENCE_FIELDS)) {
    if (schema.category === 'hotkeys') continue;  // hotkeys handled separately
    const supportCode = checkFieldSupport(schemaKey, ctx);
    // Adapter v1 returns allowlisted theme fields as flat keys, whereas the
    // persisted Verge YAML nests them under `theme_setting`. Prefer the live
    // flat Adapter value and fall back to the nested YAML representation.
    const currentValue = readCurrentValueFromState(merged, schemaKey);
    const field: FieldInspection = {
      key: schema.key,
      schemaKey,
      category: schema.category,
      // Pass through supportCode directly -- unknown_field must NOT be silently
      // converted to 'supported' (per Codex P0 review).
      supported: supportCode,
      owner: 'verge_settings',
      currentValue: currentValue ?? null,
      defaultValue: schema.defaultValue ?? null,
      risk: schema.risk,
      confirmation: schema.confirmation,
      effectiveTiming: schema.effectiveTiming,
      sideEffects: schema.sideEffects,
      limitations: schema.limitations,
      validationErrors: currentValue !== undefined && currentValue !== null && schema.validateValue
        ? schema.validateValue(currentValue, ctx)
        : [],
    };
    switch (schema.category) {
      case 'basic': basicFields.push(field); break;
      case 'theme': themeFields.push(field); break;
      case 'layout': layoutFields.push(field); break;
    }
  }

  // ---- Hotkeys (separate handling -- they live under hotkeys map key) ----
  // Real Clash Verge 2.5.1 verge.yaml format: hotkeys is a string[] where each
  // item is "function,accelerator". parseHotkeysArray handles both the array
  // form (current) and the legacy object form (for backward compat).
  const rawHotkeys = merged['hotkeys'];
  const enableGlobal = merged['enable_global_hotkey'];
  let hotkeyMapping: Record<string, string> = {};
  let hotkeyMappingErrors: string[] = [];
  if (Array.isArray(rawHotkeys)) {
    hotkeyMapping = parseHotkeysArray(rawHotkeys);
    hotkeyMappingErrors = validateHotkeyMapping(hotkeyMapping);
  } else if (typeof rawHotkeys === 'object' && rawHotkeys !== null) {
    // Legacy object form (e.g. test fixtures using Record<string,string>).
    hotkeyMapping = parseHotkeysArray(rawHotkeys);
    hotkeyMappingErrors = validateHotkeyMapping(hotkeyMapping);
  } else if (typeof rawHotkeys === 'string') {
    // Older Clash Verge stored hotkeys as a single comma-separated string.
    // We surface it but flag the format as invalid (write tools will reject).
    hotkeyMappingErrors = [`hotkeys field must be a string[] of "function,accelerator" entries; got string`];
  }

  const enableGlobalField: FieldInspection | null = (() => {
    const schema = PREFERENCE_FIELDS['hotkeys_enable_global'];
    if (!schema) return null;
    const supportCode = checkFieldSupport('hotkeys_enable_global', ctx);
    return {
      key: schema.key,
      schemaKey: 'hotkeys_enable_global',
      category: 'hotkeys',
      // Pass through supportCode directly -- unknown_field must NOT be silently
      // converted to 'supported' (per Codex P0 review).
      supported: supportCode,
      owner: 'verge_settings',
      currentValue: typeof enableGlobal === 'boolean' ? enableGlobal : null,
      defaultValue: schema.defaultValue ?? null,
      risk: schema.risk,
      confirmation: schema.confirmation,
      effectiveTiming: schema.effectiveTiming,
      sideEffects: schema.sideEffects,
      limitations: schema.limitations,
      validationErrors: enableGlobal !== undefined && enableGlobal !== null && schema.validateValue
        ? schema.validateValue(enableGlobal, ctx)
        : [],
    };
  })();

  const hotkeys: HotkeysInspection = {
    fields: enableGlobalField ? [enableGlobalField] : [],
    mapping: hotkeyMapping,
    mappingErrors: hotkeyMappingErrors,
    enableGlobalHotkey: typeof enableGlobal === 'boolean' ? enableGlobal : null,
  };

  const notes: string[] = [];
  if (!vergeYamlRead) {
    notes.push('verge.yaml not available -- only Adapter memory state was read');
  }
  if (!adapterMemoryRead) {
    notes.push('Adapter memory state not available -- only verge.yaml was read (may be stale)');
  }
  if (hotkeyMappingErrors.length > 0) {
    notes.push('Current hotkey mapping has validation errors; write tools will reject until corrected');
  }
  if (!ownerFingerprint) {
    notes.push('Real verge.yaml owner fingerprint is unavailable; this inspection cannot be used as write confirmation evidence');
  }
  if (ownerFingerprintMismatch) {
    notes.push('Adapter and local verge.yaml fingerprints differ; Adapter state is authoritative and write tools require a fresh preview');
  }

  const result: PreferencesInspectResult = {
    schemaVersion: PREFERENCES_SCHEMA_VERSION,
    detectedPlatform: platform,
    appVersion,
    sources: {
      adapterMemory: adapterMemoryRead,
      vergeYaml: vergeYamlRead,
    },
    ownerFingerprint,
    basic: { fields: basicFields },
    theme: { fields: themeFields },
    layout: { fields: layoutFields },
    hotkeys,
    excludedKeys: excludedKeysFound,
    notes,
  };

  // Per P1-5 desensitization: redact the entire result before return.
  // (Local paths and credential patterns are already filtered by EXCLUDED_KEYS,
  // but redaction is defense-in-depth.)
  return redactValue(result) as PreferencesInspectResult;
}

// ============================================================================
// v1.1-C: Strong confirmation (hotkeys) -- nonce bound to mapping + fingerprint
// ============================================================================

/**
 * Strong confirmation for hotkey writes.
 *
 * Per v2.3.1 section 6 v1.1-C line 863:
 *   - Hotkey nonce must bind: function mapping digest, current owner fingerprint,
 *     enable status, and expiry
 *   - One-time use; no cross-tool or replay reuse
 */
export interface HotkeyStrongConfirmation {
  mappingDigest: string;
  ownerFingerprint: string;
  enableGlobalHotkey: boolean;
  expectedCurrentMapping: Record<string, string>;
  expectedEnableGlobal: boolean;
  nonce: string;
  createdAt: number;
  expiresAt: number;
}

const ACTIVE_HOTKEY_CONFIRMATIONS = new Map<string, HotkeyStrongConfirmation>();

/** Create a strong confirmation bound to a specific hotkey change. */
export function createHotkeyConfirmation(
  mapping: Record<string, string>,
  ownerFingerprint: string,
  enableGlobalHotkey: boolean,
  expectedCurrentMapping: Record<string, string> = {},
  expectedEnableGlobal = true,
): HotkeyStrongConfirmation {
  const now = Date.now();
  const nonce = `hc_${now}_${randomBytes(16).toString('hex')}`;
  const mappingDigest = configFingerprint(mapping);
  const confirmation: HotkeyStrongConfirmation = {
    mappingDigest,
    ownerFingerprint,
    enableGlobalHotkey,
    expectedCurrentMapping: { ...expectedCurrentMapping },
    expectedEnableGlobal,
    nonce,
    createdAt: now,
    expiresAt: now + 60_000,  // 60s expiry
  };
  ACTIVE_HOTKEY_CONFIRMATIONS.set(nonce, confirmation);
  return confirmation;
}

/**
 * Verify a strong confirmation. Throws on mismatch / expiry / replay.
 * One-time use: nonce is consumed on success.
 */
export function verifyHotkeyConfirmation(
  nonce: string,
  mapping: Record<string, string>,
  ownerFingerprint: string,
  enableGlobalHotkey: boolean,
): HotkeyStrongConfirmation {
  const confirmation = ACTIVE_HOTKEY_CONFIRMATIONS.get(nonce);
  if (!confirmation) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Invalid or expired hotkey confirmation nonce',
      true,
    );
  }
  if (Date.now() > confirmation.expiresAt) {
    ACTIVE_HOTKEY_CONFIRMATIONS.delete(nonce);
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Hotkey confirmation nonce has expired; request a new one',
      true,
    );
  }
  if (confirmation.ownerFingerprint !== ownerFingerprint) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Owner fingerprint changed since confirmation was issued; state drift detected',
      true,
    );
  }
  if (confirmation.enableGlobalHotkey !== enableGlobalHotkey) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'enable_global_hotkey flag changed since confirmation was issued',
      true,
    );
  }
  const expectedDigest = configFingerprint(mapping);
  if (confirmation.mappingDigest !== expectedDigest) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Hotkey mapping has changed since confirmation was issued; request a new confirmation',
      true,
    );
  }
  // Consume the nonce (one-time use)
  ACTIVE_HOTKEY_CONFIRMATIONS.delete(nonce);
  return confirmation;
}

/**
 * Restore a consumed strong confirmation only after the Adapter explicitly
 * reports that it rejected the request before mutation (rate limit / busy).
 * Ambiguous transport failures and Adapter responses continue to consume the
 * nonce so replay protection is preserved.
 */
function restoreHotkeyConfirmation(confirmation: HotkeyStrongConfirmation): boolean {
  if (confirmation.expiresAt <= Date.now()) return false;
  if (ACTIVE_HOTKEY_CONFIRMATIONS.has(confirmation.nonce)) return false;
  ACTIVE_HOTKEY_CONFIRMATIONS.set(confirmation.nonce, confirmation);
  return true;
}

interface PreferenceLightConfirmation {
  tool: string;
  category: 'basic' | 'theme' | 'layout';
  valuesDigest: string;
  ownerFingerprint: string;
  expectedCurrent: Record<string, unknown>;
  expiresAt: number;
}

const ACTIVE_LIGHT_CONFIRMATIONS = new Map<string, PreferenceLightConfirmation>();

function lightConfirmationKey(tool: string, ownerFingerprint: string, values: Record<string, unknown>): string {
  return `${tool}:${ownerFingerprint}:${configFingerprint(values)}`;
}

function createLightConfirmation(
  tool: string,
  category: 'basic' | 'theme' | 'layout',
  values: Record<string, unknown>,
  ownerFingerprint: string,
  expectedCurrent: Record<string, unknown>,
): void {
  ACTIVE_LIGHT_CONFIRMATIONS.set(
    lightConfirmationKey(tool, ownerFingerprint, values),
    {
      tool,
      category,
      valuesDigest: configFingerprint(values),
      ownerFingerprint,
      expectedCurrent: { ...expectedCurrent },
      expiresAt: Date.now() + 60_000,
    },
  );
}

function consumeLightConfirmation(
  tool: string,
  category: 'basic' | 'theme' | 'layout',
  values: Record<string, unknown>,
  ownerFingerprint: string,
): PreferenceLightConfirmation | null {
  const key = lightConfirmationKey(tool, ownerFingerprint, values);
  const confirmation = ACTIVE_LIGHT_CONFIRMATIONS.get(key);
  if (!confirmation) return null;
  ACTIVE_LIGHT_CONFIRMATIONS.delete(key);
  if (confirmation.expiresAt < Date.now()
    || confirmation.tool !== tool
    || confirmation.category !== category
    || confirmation.ownerFingerprint !== ownerFingerprint
    || confirmation.valuesDigest !== configFingerprint(values)) {
    return null;
  }
  return confirmation;
}

/**
 * Restore light-confirmation evidence after a definitive pre-mutation Adapter
 * rejection. The original expiry is retained; a retry never extends approval.
 */
function restoreLightConfirmation(confirmation: PreferenceLightConfirmation): boolean {
  if (confirmation.expiresAt <= Date.now()) return false;
  const key = `${confirmation.tool}:${confirmation.ownerFingerprint}:${confirmation.valuesDigest}`;
  if (ACTIVE_LIGHT_CONFIRMATIONS.has(key)) return false;
  ACTIVE_LIGHT_CONFIRMATIONS.set(key, confirmation);
  return true;
}

/** Test-only: clear all active confirmations. */
export function _clearHotkeyConfirmationsForTest(): void {
  ACTIVE_HOTKEY_CONFIRMATIONS.clear();
  ACTIVE_LIGHT_CONFIRMATIONS.clear();
}

/**
 * Reject a candidate preference patch against the allowlist.
 *
 * Per v2.3.1 section 6 v1.1 line 841: any Preference key and any JSON/YAML Patch
 * are explicitly excluded. Only known schema keys are accepted.
 *
 * Also guards against prototype pollution: __proto__, constructor, prototype
 * are always rejected.
 */
export function rejectUnknownPreferenceKeys(patch: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
  for (const key of Object.keys(patch)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      errors.push(`prototype pollution key "${key}" rejected`);
      continue;
    }
    // Find the schema entry whose key matches (the registry uses schemaKey
    // like "theme_primary_color" to schema.key "primary_color").
    const found = Object.values(PREFERENCE_FIELDS).some((s) => s.key === key);
    if (!found) {
      errors.push(`unknown preference key "${key}" -- not in allowlist`);
    }
  }
  return errors;
}

// ============================================================================
// v1.1-C: Write tools (set_basic, configure_theme, configure_layout, configure_hotkeys)
// ============================================================================
// Per v2.3.1 §6 v1.1-C:
//   - All write tools first return a structured Diff (preview mode)
//   - Basic/Theme/Layout use light confirmation (confirm=true)
//   - Hotkeys use strong confirmation (nonce-bound)
//   - MCP opens write tools only when Adapter auth + protocol compatible +
//     settings.verge-preferences-write (or settings.verge-hotkeys-write) all hold
//   - Each tool fails closed per field and platform
//   - COMMITTED only when effectiveTiming is satisfied
//   - NEXT_WINDOW/NEXT_LAUNCH fields report delayed effect
//   - Results distinguish: COMMITTED, PENDING_RESTART, UNVERIFIED, ROLLED_BACK,
//     RECOVERY_REQUIRED, BLOCKED, REJECTED
// ============================================================================

/** Execution context passed from server.ts to write tool functions. */
export interface PreferenceWriteExecutionContext {
  adapter: VergeAdapterClient | null;
  adapterAuthenticated: boolean;
  adapterCapabilities: string[];
}

/** Write status — extends VerificationStatus with PREVIEW for preview mode. */
export type PreferenceWriteStatus = VerificationStatus | 'PREVIEW';

/** Per-field diff entry returned in preview mode. */
export interface PreferenceDiffEntry {
  key: string;
  schemaKey: string;
  category: PreferenceCategory;
  currentValue: unknown;
  proposedValue: unknown;
  effectiveTiming: EffectiveTiming;
  sideEffects: string[];
  limitations: string[];
  validationErrors: string[];
  confirmation: ConfirmationLevel;
}

/** Hotkey-specific diff returned in preview mode. */
export interface HotkeyDiff {
  previousMapping: Record<string, string>;
  proposedMapping: Record<string, string>;
  addedEntries: Record<string, string>;
  removedEntries: Record<string, string>;
  changedEntries: Record<string, { from: string; to: string }>;
  previousEnableGlobal: boolean;
  proposedEnableGlobal: boolean;
  validationErrors: string[];
}

/** Result returned by all 4 write tools. */
export interface PreferenceWriteResult {
  tool: string;
  status: PreferenceWriteStatus;
  mode: 'preview' | 'confirm';
  category: PreferenceCategory;
  /** Present in preview mode for B/T/L; null otherwise. */
  diff: PreferenceDiffEntry[] | null;
  /** Present in preview mode for hotkeys; null otherwise. */
  hotkeyDiff: HotkeyDiff | null;
  /** Nonce for strong confirmation (hotkeys only, preview mode). */
  nonce: string | null;
  /** Per-field results from Adapter (confirm mode, B/T/L). */
  fieldResults: Record<string, {
    previous: unknown;
    desiredState: unknown;
    memoryState: unknown;
    persistedState: unknown;
    effectiveTiming: EffectiveTiming;
    verified: boolean;
    guiRefreshEmitted: boolean;
  }> | null;
  /** Hotkey results from Adapter (confirm mode, hotkeys only). */
  hotkeyResult: {
    previousMapping: Record<string, string>;
    desiredMapping: Record<string, string>;
    expectedNativeMapping: Record<string, string>;
    registeredMapping: Record<string, string>;
    previousEnableGlobal: boolean;
    desiredEnableGlobal: boolean;
    memoryEnableGlobal: boolean;
    persistedEnableGlobal: boolean;
    nativeRegistrationInvoked: boolean;
    guiRefreshEmitted: boolean;
    registrationFailures: string[];
    rollbackInvoked: boolean;
    rollbackVerified: boolean;
  } | null;
  ownerFingerprint: string;
  error: string | null;
  notes: string[];
}

// --- Helper: read current value for a field from merged state ---

function readCurrentValueFromState(
  merged: Record<string, unknown>,
  schemaKey: string,
): unknown {
  const schema = PREFERENCE_FIELDS[schemaKey];
  if (!schema) return undefined;
  if (schema.category === 'theme') {
    if (Object.prototype.hasOwnProperty.call(merged, schema.key)) {
      return merged[schema.key];
    }
    const themeSetting = (merged['theme_setting'] && typeof merged['theme_setting'] === 'object')
      ? (merged['theme_setting'] as Record<string, unknown>)
      : {};
    return themeSetting[schema.key];
  }
  return merged[schema.key];
}

// --- Helper: build diff entries for B/T/L categories ---

function buildPreferenceDiff(
  merged: Record<string, unknown>,
  category: PreferenceCategory,
  values: Record<string, unknown>,
  ctx: ValidationContext,
  options: { checkSupport?: boolean } = {},
): { diff: PreferenceDiffEntry[]; errors: string[] } {
  const diff: PreferenceDiffEntry[] = [];
  const errors: string[] = [];

  for (const [key, proposedValue] of Object.entries(values)) {
    // Find the schema entry whose key matches (registry uses schemaKey -> schema.key)
    const schemaEntry = Object.entries(PREFERENCE_FIELDS).find(
      ([, s]) => s.key === key && s.category === category,
    );
    if (!schemaEntry) {
      errors.push(`unknown ${category} preference key "${key}" -- not in allowlist`);
      continue;
    }
    const [schemaKey, schema] = schemaEntry;

    // Check platform/version support (v2.3.1 §6 v1.1-A line 848). The
    // structural pre-gate validation deliberately skips this check because a
    // machine without Verge has no trustworthy app version yet. Capability
    // and detection gates must report that environment as BLOCKED, while
    // unknown keys and malformed values are still rejected immediately.
    if (options.checkSupport !== false) {
      const supportCode = checkFieldSupport(schemaKey, ctx);
      if (supportCode !== 'supported') {
        errors.push(`field "${key}" is ${supportCode} on current platform/version`);
      }
    }

    const currentValue = readCurrentValueFromState(merged, schemaKey);
    // Theme fields alone accept null as an explicit reset to Verge's unset
    // state. Other categories remain non-null and use their normal validators.
    const validationErrors = category === 'theme' && proposedValue === null
      ? []
      : schema.validateValue
        ? schema.validateValue(proposedValue, ctx)
        : [];
    errors.push(...validationErrors);
    diff.push({
      key: schema.key,
      schemaKey,
      category: schema.category,
      currentValue: currentValue ?? null,
      proposedValue,
      effectiveTiming: schema.effectiveTiming,
      sideEffects: schema.sideEffects,
      limitations: schema.limitations,
      validationErrors,
      confirmation: schema.confirmation,
    });
  }

  return { diff, errors };
}

// --- Helper: build hotkey diff ---

function buildHotkeyDiff(
  merged: Record<string, unknown>,
  mapping: Record<string, string>,
  enableGlobalHotkey: boolean,
): { diff: HotkeyDiff; errors: string[] } {
  // Use parseHotkeysArray to handle the real verge.yaml string[] form as well
  // as the legacy object form (for backward compat with test fixtures).
  const previousMapping: Record<string, string> = parseHotkeysArray(merged['hotkeys']);
  const previousEnableGlobal = typeof merged['enable_global_hotkey'] === 'boolean'
    ? (merged['enable_global_hotkey'] as boolean)
    : true;

  const addedEntries: Record<string, string> = {};
  const removedEntries: Record<string, string> = {};
  const changedEntries: Record<string, { from: string; to: string }> = {};

  for (const [func, accel] of Object.entries(mapping)) {
    if (!(func in previousMapping)) {
      addedEntries[func] = accel;
    } else if (previousMapping[func] !== accel) {
      changedEntries[func] = { from: previousMapping[func], to: accel };
    }
  }
  for (const [func, accel] of Object.entries(previousMapping)) {
    if (!(func in mapping)) {
      removedEntries[func] = accel;
    }
  }

  const validationErrors = validateHotkeyMapping(mapping);

  return {
    diff: {
      previousMapping,
      proposedMapping: { ...mapping },
      addedEntries,
      removedEntries,
      changedEntries,
      previousEnableGlobal,
      proposedEnableGlobal: enableGlobalHotkey,
      validationErrors,
    },
    errors: validationErrors,
  };
}

// --- Helper: map Adapter write response to VerificationStatus ---
// Per P0-6: must NOT return COMMITTED when sideEffectState is UNVERIFIED.
// Preferences remain UNVERIFIED until GUI-visible effects are acknowledged.
// Hotkeys can be VERIFIED by the native Tauri shortcut manager, but only a
// complete and internally consistent response is eligible for COMMITTED.

function mapPreferenceWriteResponseToStatus(
  response: AdapterVergePreferencesWriteResponse,
): VerificationStatus {
  if (response.ok) {
    // A successful HTTP status is not verification evidence by itself. Reject
    // incomplete or malformed success bodies before considering COMMITTED or a
    // delayed-effect status.
    if (!/^[0-9a-f]{32}$/.test(response.ownerFingerprint ?? '')) return 'UNVERIFIED';
    const fields = Object.values(response.fields ?? {});
    if (fields.length === 0) return 'UNVERIFIED';
    const complete = fields.every((field) => (
      field.verified === true
      && typeof field.guiRefreshEmitted === 'boolean'
      && ['IMMEDIATE', 'NEXT_WINDOW', 'NEXT_LAUNCH'].includes(field.effectiveTiming)
      && (field.sideEffectState === 'VERIFIED' || field.sideEffectState === 'UNVERIFIED' || field.sideEffectState === null)
    ));
    if (!complete) {
      return 'UNVERIFIED';
    }
    // A delayed field can be persisted correctly while intentionally not yet
    // effective. Report the pending state before evaluating immediate GUI
    // acknowledgement; never call NEXT_WINDOW/NEXT_LAUNCH COMMITTED.
    if (fields.some((field) => field.effectiveTiming !== 'IMMEDIATE')) {
      return 'PENDING_RESTART';
    }
    // P0-6: top-level sideEffectState governs IMMEDIATE COMMITTED eligibility.
    if (response.sideEffectState !== 'VERIFIED' && response.sideEffectState !== null) {
      return 'UNVERIFIED';
    }
    // Any per-field UNVERIFIED side effect or missing GUI refresh evidence
    // blocks COMMITTED.
    const allImmediateSideEffectsVerified = fields.every((field) => (
      field.sideEffectState === 'VERIFIED' || field.sideEffectState === null
    ) && field.guiRefreshEmitted === true);
    if (!allImmediateSideEffectsVerified) {
      return 'UNVERIFIED';
    }
    // Only COMMITTED when sideEffectState is VERIFIED or null (N/A), all
    // fields are complete, and every immediate effect has refresh evidence.
    return 'COMMITTED';
  }
  // Failure cases
  if (response.rollbackInvoked || response.errorCode === 'ROLLED_BACK' || response.errorCode === 'RECOVERY_REQUIRED') {
    return response.rollbackVerified ? 'ROLLED_BACK' : 'RECOVERY_REQUIRED';
  }
  // ok=false without rollback — could be state drift or invalid value
  return response.error?.includes('VERGE_PREFERENCES_CHANGED') ? 'REJECTED' : 'UNVERIFIED';
}

function mapHotkeysWriteResponseToStatus(
  response: AdapterHotkeysWriteResponse,
): VerificationStatus {
  if (response.ok) {
    // Hotkeys have a real OS side effect, so null/absent evidence is never N/A.
    // Require a complete, internally consistent response from the native
    // Adapter. Missing fields must not imply success.
    const desiredMapping = response.desiredMapping;
    const expectedNativeMapping = response.expectedNativeMapping;
    const registeredMapping = response.registeredMapping;
    const complete = response.sideEffectState === 'VERIFIED'
      && !!desiredMapping
      && typeof desiredMapping === 'object'
      && !Array.isArray(desiredMapping)
      && !!expectedNativeMapping
      && typeof expectedNativeMapping === 'object'
      && !Array.isArray(expectedNativeMapping)
      && !!registeredMapping
      && typeof registeredMapping === 'object'
      && !Array.isArray(registeredMapping)
      && typeof response.desiredEnableGlobal === 'boolean'
      && (response.desiredEnableGlobal
        ? configFingerprint(expectedNativeMapping) === configFingerprint(desiredMapping)
        : (Object.keys(expectedNativeMapping).length === 0
          || configFingerprint(expectedNativeMapping) === configFingerprint(desiredMapping)))
      && configFingerprint(expectedNativeMapping) === configFingerprint(registeredMapping)
      && response.memoryEnableGlobal === response.desiredEnableGlobal
      && response.persistedEnableGlobal === response.desiredEnableGlobal
      && response.nativeRegistrationInvoked === true
      && response.guiRefreshEmitted === true
      && Array.isArray(response.registrationFailures)
      && response.registrationFailures.length === 0
      && response.rollbackInvoked === false
      && /^[0-9a-f]{32}$/.test(response.ownerFingerprint ?? '');
    return complete ? 'COMMITTED' : 'UNVERIFIED';
  }
  if (response.rollbackInvoked || response.errorCode === 'ROLLED_BACK' || response.errorCode === 'RECOVERY_REQUIRED') {
    return response.rollbackVerified ? 'ROLLED_BACK' : 'RECOVERY_REQUIRED';
  }
  return response.error?.includes('CHANGED') ? 'REJECTED' : 'UNVERIFIED';
}

// --- Core write function for Basic/Theme/Layout ---

async function executePreferenceWrite(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  category: 'basic' | 'theme' | 'layout',
  values: Record<string, unknown>,
  confirm: boolean,
  ownerFingerprint?: string,
): Promise<PreferenceWriteResult> {
  const tool = category === 'basic'
    ? 'clash.verge.preferences.set_basic'
    : `clash.verge.preferences.configure_${category}`;

  // Reject malformed tool input independently of capability availability.
  // A disabled Adapter must not turn an invalid/unknown field into a generic
  // capability error that hides the actual protocol violation.
  if (Object.keys(values).length === 0) {
    return {
      tool, status: 'REJECTED', mode: confirm ? 'confirm' : 'preview', category,
      diff: null, hotkeyDiff: null, nonce: null, fieldResults: null, hotkeyResult: null,
      ownerFingerprint: '', error: 'values must not be empty', notes: [],
    };
  }
  const earlyKeyErrors = rejectUnknownPreferenceKeys(values);
  const earlyState = detection.vergeYaml ? { ...detection.vergeYaml } : {};
  const earlyValidation = buildPreferenceDiff(
    earlyState,
    category,
    values,
    { platform: detectPlatform(), appVersion: detection.appVersion },
    { checkSupport: false },
  );
  const earlyErrors = [...earlyKeyErrors, ...earlyValidation.errors];
  if (earlyErrors.length > 0) {
    return {
      tool, status: 'REJECTED', mode: confirm ? 'confirm' : 'preview', category,
      diff: earlyValidation.diff, hotkeyDiff: null, nonce: null,
      fieldResults: null, hotkeyResult: null, ownerFingerprint: '',
      error: [...new Set(earlyErrors)].join('; '), notes: [],
    };
  }

  // 1. Capability gate (fail-closed)
  // Per v2.3.1 §6 v1.1-C line 864: MCP opens write tools only when Adapter
  // auth + protocol compatible + settings.verge-preferences-write all hold.
  if (!execCtx.adapter || !execCtx.adapterAuthenticated
    || !execCtx.adapterCapabilities.includes('settings.verge-preferences')
    || !execCtx.adapterCapabilities.includes('settings.verge-preferences-write')) {
    return {
      tool,
      status: 'BLOCKED',
      mode: 'confirm',
      category,
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'Adapter not authenticated or settings.verge-preferences / settings.verge-preferences-write capability missing',
      notes: ['Capability gate blocked the operation — preferences write is fail-closed'],
    };
  }

  // 2. Verge must be detected
  if (!detection.detected) {
    return {
      tool,
      status: 'BLOCKED',
      mode: 'confirm',
      category,
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'Verge not detected',
      notes: ['Cannot write preferences without Verge detection'],
    };
  }

  // 3. Empty patch rejected
  if (Object.keys(values).length === 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'values must not be empty',
      notes: [],
    };
  }

  // 4. Validate values (reject unknown keys, prototype pollution)
  const prototypeErrors = rejectUnknownPreferenceKeys(values);
  if (prototypeErrors.length > 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: prototypeErrors.join('; '),
      notes: [],
    };
  }

  // 5. Read the live Adapter snapshot. Detection-time YAML is intentionally
  // not accepted as confirmation evidence because it can be stale and uses a
  // different normalization than the Adapter's real owner-file fingerprint.
  let liveSnapshot;
  try {
    liveSnapshot = await execCtx.adapter.getVergePreferencesForWrite();
  } catch (error) {
    return {
      tool,
      status: 'BLOCKED',
      mode: confirm ? 'confirm' : 'preview',
      category,
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: '',
      error: `Could not read a live Adapter preference snapshot: ${error instanceof Error ? error.message : String(error)}`,
      notes: ['No preview evidence was issued and no write was attempted'],
    };
  }
  const merged: Record<string, unknown> = { ...liveSnapshot.memoryState };
  const currentFingerprint = liveSnapshot.ownerFingerprint;
  const ctx: ValidationContext = { platform: detectPlatform(), appVersion: detection.appVersion };

  // 6. Build diff
  const { diff, errors: validationErrors } = buildPreferenceDiff(merged, category, values, ctx);
  if (validationErrors.length > 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'preview',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: validationErrors.join('; '),
      notes: [],
    };
  }

  // 7. Preview mode — return diff without writing
  // Per v2.3.1 §6 v1.1-C line 862: all write tools first return structured Diff.
  if (!confirm) {
    const expectedCurrent = Object.fromEntries(diff.map((entry) => [entry.key, entry.currentValue]));
    createLightConfirmation(tool, category, values, currentFingerprint, expectedCurrent);
    return {
      tool,
      status: 'PREVIEW',
      mode: 'preview',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: null,
      notes: ['Preview mode — call again with confirm=true to apply the changes'],
    };
  }

  // 7b. P1-2: Light confirmation must require ownerFingerprint from preview.
  // Per v2.3.1 §6 v1.1-C: confirm=true without prior preview evidence is
  // rejected. The caller MUST pass the ownerFingerprint returned by preview,
  // and MCP re-verifies it against the current verge.yaml fingerprint to
  // detect state drift before even contacting the Adapter.
  if (!ownerFingerprint || ownerFingerprint.length === 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: 'ownerFingerprint from preview is required for confirm mode',
      notes: ['Call without confirm=true first to obtain an ownerFingerprint'],
    };
  }
  if (ownerFingerprint !== currentFingerprint) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: 'ownerFingerprint drift detected — verge.yaml changed since preview',
      notes: ['Re-preview is required before retrying the write'],
    };
  }

  const previewEvidence = consumeLightConfirmation(tool, category, values, currentFingerprint);
  if (!previewEvidence) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: 'No matching unexpired preview evidence for these values',
      notes: ['Call preview again; changing values after preview invalidates confirmation'],
    };
  }

  const currentExpected = Object.fromEntries(diff.map((entry) => [entry.key, entry.currentValue]));
  if (configFingerprint(currentExpected) !== configFingerprint(previewEvidence.expectedCurrent)) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentFingerprint,
      error: 'Live preference state changed since preview',
      notes: ['Re-preview is required before retrying the write'],
    };
  }

  // 8. Confirm mode — build patch and expectedCurrent, call Adapter
  // Per v2.3.1 §6 v1.1-B line 854: compare expected current state with verge.yaml.
  const patch: Record<string, unknown> = {};
  const expectedCurrent: Record<string, unknown> = { ...previewEvidence.expectedCurrent };
  for (const entry of diff) {
    patch[entry.key] = entry.proposedValue;
  }

  let response: AdapterVergePreferencesWriteResponse;
  try {
    response = await execCtx.adapter.setVergePreferences(
      patch,
      expectedCurrent,
      currentFingerprint,
    );
  } catch (err) {
    // P0-7: distinguish structured Adapter errors instead of flattening all
    // failures to UNVERIFIED.
    //   409 CHANGED       -> REJECTED (state drift; caller must re-preview)
    //   429 RATE_LIMITED  -> BLOCKED (retry after retryAfterMs)
    //   409 BUSY          -> BLOCKED (mutation in progress)
    //   other             -> UNVERIFIED (network/unknown failure)
    if (err instanceof ClashControlMcpError) {
      if (err.code === ErrorCode.PREFERENCES_CHANGED) {
        return {
          tool,
          status: 'REJECTED',
          mode: 'confirm',
          category,
          diff,
          hotkeyDiff: null,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: ownerFingerprint ?? '',
          error: 'Adapter detected state drift since preview — verge.yaml changed unexpectedly',
          notes: ['Re-preview is required before retrying the write'],
        };
      }
      if (err.code === ErrorCode.ADAPTER_RATE_LIMITED) {
        const details = err.details as { retryAfterMs?: number } | undefined;
        const waitMs = details?.retryAfterMs;
        const previewPreserved = restoreLightConfirmation(previewEvidence);
        return {
          tool,
          status: 'BLOCKED',
          mode: 'confirm',
          category,
          diff,
          hotkeyDiff: null,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: ownerFingerprint ?? '',
          error: 'Adapter rate limit is active',
          notes: [
            ...(waitMs !== undefined ? [`Retry after ${waitMs}ms`] : ['Retry later']),
            'Rate limit blocks the write — no state was changed',
            previewPreserved
              ? 'The same unexpired preview evidence remains valid for retry; re-preview is not required'
              : 'Preview evidence expired; call preview again before retrying',
          ],
        };
      }
      if (err.code === ErrorCode.TRANSACTION_BUSY) {
        const previewPreserved = restoreLightConfirmation(previewEvidence);
        return {
          tool,
          status: 'BLOCKED',
          mode: 'confirm',
          category,
          diff,
          hotkeyDiff: null,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: ownerFingerprint ?? '',
          error: 'Adapter is processing another mutation',
          notes: [
            'Mutation busy blocks the write — no state was changed',
            previewPreserved
              ? 'The same unexpired preview evidence remains valid for retry; re-preview is not required'
              : 'Preview evidence expired; call preview again before retrying',
          ],
        };
      }
    }
    return {
      tool,
      status: 'UNVERIFIED',
      mode: 'confirm',
      category,
      diff,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: `Adapter call failed: ${err instanceof Error ? err.message : String(err)}`,
      notes: [],
    };
  }

  // 9. Map response to status
  const status = mapPreferenceWriteResponseToStatus(response);

  // 10. Build field results
  const fieldResults: Record<string, {
    previous: unknown;
    desiredState: unknown;
    memoryState: unknown;
    persistedState: unknown;
    effectiveTiming: EffectiveTiming;
    verified: boolean;
    guiRefreshEmitted: boolean;
  }> = {};
  for (const [key, field] of Object.entries(response.fields ?? {})) {
    fieldResults[key] = {
      previous: field.previous,
      desiredState: field.desiredState,
      memoryState: field.memoryState,
      persistedState: field.persistedState,
      effectiveTiming: field.effectiveTiming,
      verified: field.verified,
      guiRefreshEmitted: field.guiRefreshEmitted,
    };
  }

  const notes: string[] = [];
  if (status === 'COMMITTED') {
    notes.push('All fields verified in memory + persisted state');
  }
  if (status === 'PENDING_RESTART') {
    const timings = Object.values(response.fields ?? {}).map((field) => field.effectiveTiming);
    if (timings.includes('NEXT_WINDOW')) {
      notes.push('Reopen the Verge window to verify NEXT_WINDOW fields before treating them as effective');
    }
    if (timings.includes('NEXT_LAUNCH')) {
      notes.push('Restart Clash Verge to verify NEXT_LAUNCH fields before treating them as effective');
    }
  }
  if (status === 'ROLLED_BACK') {
    notes.push('Verification failed; compensating rollback succeeded — original state restored');
  }
  if (status === 'RECOVERY_REQUIRED') {
    notes.push('Verification failed and rollback could not be verified — manual recovery required');
  }
  // Per v2.3.1 §6 v1.1-C line 865: NEXT_WINDOW fields must report delayed effect.
  const hasNextWindow = Object.values(response.fields ?? {}).some(
    (f) => f.effectiveTiming === 'NEXT_WINDOW',
  );
  if (hasNextWindow && status !== 'PENDING_RESTART') {
    notes.push('NEXT_WINDOW effect has not been independently verified');
  }

  return redactValue({
    tool,
    status,
    mode: 'confirm' as const,
    category,
    diff: null,
    hotkeyDiff: null,
    nonce: null,
    fieldResults,
    hotkeyResult: null,
    ownerFingerprint: response.ownerFingerprint ?? currentFingerprint,
    error: response.ok ? null : (response.error ?? 'Unknown error'),
    notes,
  }) as PreferenceWriteResult;
}

// --- Core write function for Hotkeys ---

async function executeHotkeysWrite(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  mapping: Record<string, string>,
  enableGlobalHotkey: boolean,
  confirm: boolean,
  nonce?: string,
  ownerFingerprint?: string,
): Promise<PreferenceWriteResult> {
  const tool = 'clash.verge.preferences.configure_hotkeys';

  const earlyHotkeyErrors = validateHotkeyMapping(mapping);
  if (earlyHotkeyErrors.length > 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: confirm ? 'confirm' : 'preview',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: '',
      error: earlyHotkeyErrors.join('; '),
      notes: [],
    };
  }

  // 1. Capability gate (fail-closed)
  // Per v2.3.1 §6 v1.1-C line 864: hotkeys require settings.verge-hotkeys-write.
  if (!execCtx.adapter || !execCtx.adapterAuthenticated
    || !execCtx.adapterCapabilities.includes('settings.verge-preferences')
    || !execCtx.adapterCapabilities.includes('settings.verge-hotkeys-write')) {
    return {
      tool,
      status: 'BLOCKED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'Adapter not authenticated or settings.verge-preferences / settings.verge-hotkeys-write capability missing',
      notes: ['Capability gate blocked the operation — hotkeys write is fail-closed'],
    };
  }

  // 2. Verge must be detected
  if (!detection.detected) {
    return {
      tool,
      status: 'BLOCKED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'Verge not detected',
      notes: ['Cannot write hotkeys without Verge detection'],
    };
  }

  // 3. Read the live Adapter snapshot and its real owner-file fingerprint.
  let liveSnapshot;
  try {
    liveSnapshot = await execCtx.adapter.getVergePreferencesForWrite();
  } catch (error) {
    return {
      tool,
      status: 'BLOCKED',
      mode: confirm ? 'confirm' : 'preview',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff: null,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: '',
      error: `Could not read a live Adapter hotkey snapshot: ${error instanceof Error ? error.message : String(error)}`,
      notes: ['No confirmation nonce was issued and no write was attempted'],
    };
  }
  const merged: Record<string, unknown> = { ...liveSnapshot.memoryState };
  const currentOwnerFingerprint = liveSnapshot.ownerFingerprint;

  // 4. Build hotkey diff
  const { diff: hotkeyDiff, errors: validationErrors } = buildHotkeyDiff(
    merged, mapping, enableGlobalHotkey,
  );
  if (validationErrors.length > 0) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'preview',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: validationErrors.join('; '),
      notes: [],
    };
  }

  // 5. Preview mode — create nonce and return diff
  // Per v2.3.1 §6 v1.1-C line 862-863: Hotkeys use strong confirmation nonce.
  if (!confirm) {
    const confirmation = createHotkeyConfirmation(
      mapping,
      currentOwnerFingerprint,
      enableGlobalHotkey,
      hotkeyDiff.previousMapping,
      hotkeyDiff.previousEnableGlobal,
    );
    return {
      tool,
      status: 'PREVIEW',
      mode: 'preview',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: confirmation.nonce,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: null,
      notes: [
        'Preview mode — hotkeys require strong confirmation',
        `Call again with confirm=true and the nonce to apply`,
        `Nonce expires at ${new Date(confirmation.expiresAt).toISOString()}`,
      ],
    };
  }

  // 6. Confirm mode — verify nonce
  // Per v2.3.1 §6 v1.1-C line 863: nonce must be one-time, bound to mapping
  // digest + owner fingerprint + enable status + expiry.
  if (!nonce) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: ownerFingerprint ?? '',
      error: 'Hotkeys write requires a valid nonce from preview mode',
      notes: ['Call without confirm=true first to obtain a nonce'],
    };
  }

  // The nonce itself is bound to the previewed owner fingerprint. A caller
  // may echo ownerFingerprint for diagnostics, but it is never trusted; the
  // comparison below always uses the freshly read Adapter value.
  if (ownerFingerprint && ownerFingerprint !== currentOwnerFingerprint) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: 'ownerFingerprint no longer matches the live owner file',
      notes: ['Request a fresh preview before retrying'],
    };
  }

  let confirmation: HotkeyStrongConfirmation;
  try {
    confirmation = verifyHotkeyConfirmation(
      nonce,
      mapping,
      currentOwnerFingerprint,
      enableGlobalHotkey,
    );
  } catch (err) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: err instanceof Error ? err.message : String(err),
      notes: ['Nonce verification failed — request a new preview to obtain a fresh nonce'],
    };
  }

  if (configFingerprint(hotkeyDiff.previousMapping) !== configFingerprint(confirmation.expectedCurrentMapping)
    || hotkeyDiff.previousEnableGlobal !== confirmation.expectedEnableGlobal) {
    return {
      tool,
      status: 'REJECTED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: 'Live hotkey state changed since preview',
      notes: ['Request a fresh preview before retrying'],
    };
  }

  // 7. Build expected current mapping and call Adapter
  // Per v2.3.1 §6 v1.1-B line 854: state drift detection via expected current.
  const expectedCurrentMapping = confirmation.expectedCurrentMapping;
  const expectedEnableGlobal = confirmation.expectedEnableGlobal;

  let response: AdapterHotkeysWriteResponse;
  try {
    response = await execCtx.adapter.setVergeHotkeys(
      mapping,
      enableGlobalHotkey,
      expectedCurrentMapping,
      expectedEnableGlobal,
      currentOwnerFingerprint,
    );
  } catch (err) {
    // P0-7: distinguish structured Adapter errors instead of flattening all
    // failures to UNVERIFIED (same mapping as preferences write).
    if (err instanceof ClashControlMcpError) {
      if (err.code === ErrorCode.PREFERENCES_CHANGED) {
        return {
          tool,
          status: 'REJECTED',
          mode: 'confirm',
          category: 'hotkeys',
          diff: null,
          hotkeyDiff,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: currentOwnerFingerprint,
          error: 'Adapter detected hotkeys state drift since preview — verge.yaml changed unexpectedly',
          notes: ['Re-preview is required before retrying the write'],
        };
      }
      if (err.code === ErrorCode.ADAPTER_RATE_LIMITED) {
        const details = err.details as { retryAfterMs?: number } | undefined;
        const waitMs = details?.retryAfterMs;
        const noncePreserved = restoreHotkeyConfirmation(confirmation);
        return {
          tool,
          status: 'BLOCKED',
          mode: 'confirm',
          category: 'hotkeys',
          diff: null,
          hotkeyDiff,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: currentOwnerFingerprint,
          error: 'Adapter rate limit is active',
          notes: [
            ...(waitMs !== undefined ? [`Retry after ${waitMs}ms`] : ['Retry later']),
            'Rate limit blocks the write — no state was changed',
            noncePreserved
              ? 'The same unexpired nonce remains valid for retry; a new preview is not required'
              : 'The nonce expired; request a new preview before retrying',
          ],
        };
      }
      if (err.code === ErrorCode.TRANSACTION_BUSY) {
        const noncePreserved = restoreHotkeyConfirmation(confirmation);
        return {
          tool,
          status: 'BLOCKED',
          mode: 'confirm',
          category: 'hotkeys',
          diff: null,
          hotkeyDiff,
          nonce: null,
          fieldResults: null,
          hotkeyResult: null,
          ownerFingerprint: currentOwnerFingerprint,
          error: 'Adapter is processing another mutation',
          notes: [
            'Mutation busy blocks the write — no state was changed',
            noncePreserved
              ? 'The same unexpired nonce remains valid for retry; a new preview is not required'
              : 'The nonce expired; request a new preview before retrying',
          ],
        };
      }
    }
    return {
      tool,
      status: 'UNVERIFIED',
      mode: 'confirm',
      category: 'hotkeys',
      diff: null,
      hotkeyDiff,
      nonce: null,
      fieldResults: null,
      hotkeyResult: null,
      ownerFingerprint: currentOwnerFingerprint,
      error: `Adapter call failed: ${err instanceof Error ? err.message : String(err)}`,
      notes: [],
    };
  }

  // 8. Map response to status
  const status = mapHotkeysWriteResponseToStatus(response);

  const notes: string[] = [];
  if (status === 'COMMITTED') {
    notes.push('Hotkeys verified in memory + persisted state + native registration');
  }
  if (status === 'ROLLED_BACK') {
    notes.push('Hotkey registration failed; compensating rollback succeeded — original mapping restored');
  }
  if (status === 'RECOVERY_REQUIRED') {
    notes.push('Hotkey registration failed and rollback could not be verified — manual recovery required');
  }
  if ((response.registrationFailures ?? []).length > 0) {
    notes.push(`Registration failures: ${(response.registrationFailures ?? []).join(', ')}`);
  }

  return redactValue({
    tool,
    status,
    mode: 'confirm' as const,
    category: 'hotkeys' as PreferenceCategory,
    diff: null,
    hotkeyDiff: null,
    nonce: null,
    fieldResults: null,
    hotkeyResult: {
      previousMapping: response.previousMapping ?? expectedCurrentMapping,
      desiredMapping: response.desiredMapping ?? mapping,
      expectedNativeMapping: response.expectedNativeMapping ?? {},
      registeredMapping: response.registeredMapping ?? {},
      previousEnableGlobal: response.previousEnableGlobal ?? expectedEnableGlobal,
      desiredEnableGlobal: response.desiredEnableGlobal ?? enableGlobalHotkey,
      memoryEnableGlobal: response.memoryEnableGlobal ?? false,
      persistedEnableGlobal: response.persistedEnableGlobal ?? false,
      nativeRegistrationInvoked: response.nativeRegistrationInvoked ?? false,
      guiRefreshEmitted: response.guiRefreshEmitted ?? false,
      registrationFailures: response.registrationFailures ?? [],
      rollbackInvoked: response.rollbackInvoked ?? false,
      rollbackVerified: response.rollbackVerified ?? false,
    },
    ownerFingerprint: response.ownerFingerprint ?? currentOwnerFingerprint,
    error: response.ok ? null : (response.error ?? 'Unknown error'),
    notes,
  }) as PreferenceWriteResult;
}

// ============================================================================
// Exported tool functions (called by server.ts)
// ============================================================================

export interface SetBasicParams {
  values: Record<string, unknown>;
  confirm?: boolean;
  ownerFingerprint?: string;
}

/** clash.verge.preferences.set_basic — modify Basic category preferences. */
export async function setBasicPreferences(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  params: SetBasicParams,
): Promise<PreferenceWriteResult> {
  return executePreferenceWrite(
    detection, execCtx, 'basic',
    params.values, params.confirm ?? false, params.ownerFingerprint,
  );
}

export interface ConfigureThemeParams {
  values: Record<string, unknown>;
  confirm?: boolean;
  ownerFingerprint?: string;
}

/** clash.verge.preferences.configure_theme — modify Theme category preferences. */
export async function configureTheme(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  params: ConfigureThemeParams,
): Promise<PreferenceWriteResult> {
  return executePreferenceWrite(
    detection, execCtx, 'theme',
    params.values, params.confirm ?? false, params.ownerFingerprint,
  );
}

export interface ConfigureLayoutParams {
  values: Record<string, unknown>;
  confirm?: boolean;
  ownerFingerprint?: string;
}

/** clash.verge.preferences.configure_layout — modify Layout category preferences. */
export async function configureLayout(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  params: ConfigureLayoutParams,
): Promise<PreferenceWriteResult> {
  return executePreferenceWrite(
    detection, execCtx, 'layout',
    params.values, params.confirm ?? false, params.ownerFingerprint,
  );
}

export interface ConfigureHotkeysParams {
  mapping: Record<string, string>;
  enableGlobalHotkey: boolean;
  confirm?: boolean;
  nonce?: string;
  ownerFingerprint?: string;
}

/** clash.verge.preferences.configure_hotkeys — modify hotkey mapping (strong confirmation). */
export async function configureHotkeys(
  detection: VergeDetectionResult,
  execCtx: PreferenceWriteExecutionContext,
  params: ConfigureHotkeysParams,
): Promise<PreferenceWriteResult> {
  return executeHotkeysWrite(
    detection, execCtx,
    params.mapping, params.enableGlobalHotkey,
    params.confirm ?? false, params.nonce, params.ownerFingerprint,
  );
}
