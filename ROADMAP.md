# Roadmap

The authoritative design and acceptance requirements live in
`Clash-Control-MCP-v2.3.1-Final-Implementation-Baseline-for-ZCode.md` on the
maintainer machine. This file is the public release-state summary.

## v0.1 — Environment detection and read-only audit ✅

- Clash Verge/Mihomo discovery, Controller TCP plus Unix-socket fallback.
- Settings and configuration-chain discovery without guessing owners.
- Summarized, paginated and redacted read-only tools.

## v0.2 — Runtime control ✅

- Allowlisted multi-sample delay tests.
- Verified Selector switching with rollback.
- Safe provider refresh and exact single-connection close.
- Group/provider/connection discovery supplies every required action ID.

## v0.3 — Transaction workspace and recovery foundation ✅

- In-memory preview workspace, semantic changes, schema/risk/fingerprint validation.
- Durable snapshots and transaction manifests with dual-layer locking.
- Authenticated Adapter workspace apply, real file/runtime/network/GUI health checks,
  local compensation on failure, restart resume, rollback, and read-only
  `clash.recovery.status`.
- Real Verge 2.5.1 low-risk transaction committed and restored with no pending state.

## v0.3.1 — Installation and release preparation ✅

- Dry-run-first source setup and Adapter lifecycle commands.
- Global Codex, ZCode and TRAE configuration with backups and owner-only credentials.
- Upgrade/uninstall journals, failure recovery, handshake and package-content checks.

## v0.4 — Native Verge settings Adapter ✅ (tested build only)

- Unified delay, log level, IPv6, DNS, TUN, mixed port, LAN access and automatic
  connection cleanup use native Clash Verge commands rather than generated-file edits.
- Each tool has an independent capability gate and confirmation policy.
- Real Verge 2.5.1 QA acceptance covered low-risk settings, DNS, TUN, ports,
  `allow-lan`, automatic connection cleanup, five-state evidence and restoration.
- Official/unmodified Clash Verge builds remain read-only/runtime-capable; Adapter-owned
  writes fail closed.

## v0.5 — Profiles, subscriptions and local control Adapter ✅ (tested build only)

- Six-layer Profile-chain inspection, Rules owner inspection and safe pagination.
- Real subscription refresh and leased Profile activation with verified restoration.
- Two-phase metadata, Merge YAML, YAML Override and independent Rules writes through
  the authenticated Adapter. JavaScript mutation remains deliberately unsupported.
- Persistent proxy selection synchronizes Mihomo runtime, Verge memory, persistence,
  GUI refresh and optional old-connection cleanup.
- Adapter install/upgrade/uninstall is productized, but the current QA App is unsigned
  and unnotarized.

## v1.0.0-rc.1 — Evidence-driven optimization ✅ RC candidate

- Common versioned fact/probe/finding/recommendation/action report model.
- Network, DNS, Rules, proxy-group, health-check, OpenAI, GitHub, YouTube and
  streaming diagnostics.
- Baseline-drift rejection, independent capability-gate planning and comparable
  before/after probe classification.
- Optimizers remain read-only; the calling AI invokes existing guarded tools one at
  a time and uses their original rollback path.
- Real isolated-group acceptance produced a reachable baseline, a genuine
  `REGRESSED` result through `REJECT`, verified rollback, fixture removal and an
  unchanged main `GLOBAL` selection.
- Post-A/B live acceptance used a fresh 66-tool MCP process and exercised all 12
  optimization/protocol tools against the running desktop. Reports correctly
  separated static rules from effective global routing, attributed all observed
  connections to the live `GLOBAL` chain, flagged a single-candidate policy
  group, treated runtime-only virtual Providers as non-configurable health-check
  inventory, produced zero cross-reference warnings, matched the baseline, and
  classified the repeated probe set as `NO_MATERIAL_CHANGE`. The execution plan
  remained fail-closed when preconditions were not independently verified.

## v1.1 — Verge Preferences read/write ✅ real-desktop accepted (macOS / Verge 2.5.1)

- Read-only `clash.verge.preferences.inspect` of Basic/Theme/Layout/Hotkeys from
  `verge.yaml` plus Adapter memory state; sensitive fields (css_injection, WebDAV
  credentials, system proxy, TUN, DNS, ports) listed by name only and redacted.
- Four write tools (`set_basic`/`configure_theme`/`configure_layout`/`configure_hotkeys`)
  through the authenticated Adapter; light confirmation for B/T/L (ownerFingerprint
  bound) and strong nonce-bound confirmation for Hotkeys.
- Schema keyed to real Clash Verge Rev 2.5.1 source — 13 languages, 5 tray events
  (Linux unsupported), 5 env types (IMMEDIATE), 8 start pages, 3 menu icons, 4
  notice positions, 8 public hotkey functions (no `quit`/`hide`).
- Codex v1.1 review P0/P1 rectification applied: real schema, hotkeys string[]
  round-trip, Adapter `deny_unknown_fields` DTO, real ownerFingerprint (no fixed
  `"adapter"` placeholder), compensating rollback re-verification, no fake
  COMMITTED (Preferences GUI state stays UNVERIFIED; Hotkeys require verified
  memory/file/native-registration evidence), structured
  409 CHANGED/409 BUSY/429 RATE_LIMITED error codes, complete inputSchema with
  real InMemoryTransport MCP call tests, light-confirmation fingerprint requirement.
- Write tools fail-closed behind the umbrella `settings.verge-preferences` plus
  their fine-grained write capability; inspect remains read-only with a safe file fallback.
- Real desktop acceptance passed with the installed Adapter build
  `v1.0.0-rc.1-qa-v1.1-preferences-v7` and a fresh 66-tool MCP subprocess:
  Basic language, Theme color and Layout collapse were visibly changed in the
  real GUI and restored; `start_page` stayed pending in the current WebView,
  applied after a full app restart, and returned to `/` after restoration.
- Hotkeys completed memory/file/native-registration verification and exact
  restoration. Canonical aliases and live macOS-reserved combinations such as
  `Command+Space` and `Control+Space` are rejected independently by MCP and
  Adapter. Accessibility-injected key events were not accepted by macOS as
  physical global-shortcut input, so callback triggering is not claimed from
  synthetic input; the native Tauri registration set is the acceptance evidence.
- Real 409 drift, 409 BUSY, 429 retry and a post-write persisted-state fault were
  exercised. The fault produced same-call `ROLLED_BACK`; memory, persisted bytes,
  GUI language and refresh scheduling all returned to the baseline. The final
  `verge.yaml` was byte-identical to the pre-test backup, the active Profile UID
  remained unchanged, and Controller/Adapter/mixed-proxy plus public networking
  stayed healthy.
- Upgrade now safely adopts the exact marker-free Codex table emitted by official
  configuration tooling while refusing lookalike tables with a different binary,
  entrypoint, token file or schema.

## v1.0 stable — Remaining public-release work

- Apple Developer ID signing and notarization for the Adapter App.
- GPL corresponding-source bundle and reproducible build instructions tied to each
  Adapter binary.
- Clean-machine install/upgrade/uninstall matrix and public release artifacts.
- Broader Verge/platform compatibility evidence; versions outside the tested matrix
  remain compatible or unsupported rather than silently enabled.
