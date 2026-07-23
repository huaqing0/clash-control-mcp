# Security Policy

## Secret Handling

- The MCP process receives the Controller secret through `CLASH_CONTROLLER_SECRET`;
  supported installers write it only to the selected client's private managed
  MCP configuration and never to source files or reports
- Secret is never written to source code, logs, reports, fixtures, or MCP return values
- All MCP tool outputs pass through `redactValue()` which strips:
  - Bearer tokens
  - URL query parameters (`token=`, `key=`, `api_key=`, `access_token=`,
    `refresh_token=`, `client_secret=`, `secret=`, `password=`)
  - Object keys matching sensitive names, including compound variants such as
    `client_secret`, `refreshToken`, `webdav_password`, and `subscriptionUrl`
  - The exact runtime Controller secret or Adapter token if an untrusted peer
    echoes it under an otherwise innocuous field name

## File Permissions

- `.env` is in `.gitignore` and must never be committed
- `.env.example` contains only placeholder values
- No arbitrary file system access: core tools are restricted to detected Verge
  configuration roots, while Adapter lifecycle files are restricted to the
  fixed App path and owner-only Adapter data directory. Persistent writes are
  capability-gated and journaled; v0.2-A runtime operations remain non-persistent.

## Runtime Control (v0.2-A and v0.2-B)

- Proxy selection requires `confirmed: true`, is limited to a named `Selector` group, and never changes persistent configuration
- Every selection is re-read from the controller; failed or uncertain changes trigger restoration of the previous proxy and a second verification
- A lost or timed-out PUT response is treated as ambiguous: actual controller state is reconciled before reporting success or failure
- Delay tests accept only predefined target keys, enforce integer ranges, and cancel in-flight requests at the tool deadline
- User-supplied rejected target values are not reflected in error messages
- Runtime control does not modify DNS, TUN, system proxy, ports, controller settings, or secrets
- v0.4 settings tools are present but persistent settings writes are disabled by default. Unit/Mock success never enables this capability.
- Test capability evidence is injected only through an internal code dependency and is not part of any MCP input schema.
- Setting transactions remain `PENDING_RESTART` until setting-specific GUI and observed-state evidence exists; generic health checks cannot commit them.
- Provider refresh and single-connection close require `confirmed: true`; bulk connection close is not exposed
- Provider refresh is `COMMITTED` only when an observable refresh marker changes; otherwise it is `UNVERIFIED`
- Connection close is `COMMITTED` only after the connection ID is confirmed absent; an unreadable final state is `UNVERIFIED`
- Timeout and connection-loss responses are treated as ambiguous and reconciled through a state read

## Config Transactions (v0.3+)

- v0.3-A never writes configuration files; all proposed changes remain in process memory
- Workspace target, active-profile, and generated-config fingerprints are tracked independently and revalidated
- Config paths are resolved inside the detected config root; traversal outside the allowed directory is rejected
- Diff output uses path-aware redaction for secrets, authentication data, and provider definitions
- Preview batches are atomic, and unreadable fingerprint sources fail validation closed
- All persistent modifications require: preview → validate → user approval → snapshot → apply → health check → commit/rollback
- Persistent manifests and snapshots live under `<configRoot>/.clash-control-mcp/` with owner-only permissions
- Manifests are schema-validated; IDs, target paths, snapshot paths, and hashes fail closed
- Corrupt manifests and `ROLLBACK_FAILED` activate the global Recovery gate
- `clash.capabilities.pendingTransactions` is populated from durable records
- Writes and restores use atomic replacement; unsupported lossy YAML features are rejected
- The dual lock is isolated per config root and combines an in-process mutex with an exclusive lock file
- Production transactions remain disabled until reload, GUI sync, DNS, gateway, test-URL, and desktop smoke checks are verified
- Rollback is local and does not depend on Agent follow-up calls
- `RECOVERY_REQUIRED` state disables all write operations

## High-Risk Settings

These settings require explicit user confirmation:
- DNS / TUN / system proxy
- `allow-lan` / `bind-address`
- `external-controller` / `secret`
- Subscription URL / provider URL
- Port changes
- Config directory / kernel directory
- Startup scripts

## Not Exposed as User-Controlled Passthrough

- Arbitrary shell execution
- Arbitrary file paths
- Arbitrary URL requests
- Arbitrary API endpoint passthrough
- Arbitrary IPC commands
- Direct secret return
- Bypassing transaction for config overwrite

## Reporting Vulnerabilities

Use GitHub's private vulnerability reporting / Security Advisory flow:
<https://github.com/huaqing0/clash-control-mcp/security/advisories/new>.
If private reporting is unavailable, open a public issue that requests a private
contact channel but contains no vulnerability details, exploit steps, secrets,
tokens, subscription URLs, or private configuration.

## Clash Verge Adapter boundary

The optional Clash Verge Adapter must bind only to a loopback address. Clash
Control MCP rejects non-loopback Adapter URLs, requires a token of at least 32
characters, enforces total request deadlines, and stream-limits response bodies
to 2 MiB before buffering. The supported installer stores the Adapter token only
in an owner-only `0600` credentials file and gives clients a
`CLASH_VERGE_ADAPTER_TOKEN_FILE` pointer. Raw `CLASH_VERGE_ADAPTER_TOKEN` remains
only as a legacy PoC fallback.

Before installation verification sends the real token, it requires a wrong-token
`401` response and checks with fixed `lsof`/`ps` commands that the listener is
owned by the current user and maps to
`/Applications/Clash Verge.app/Contents/MacOS/clash-verge`; it checks the same PID
again after the authenticated Profile read. This reduces cross-user fixed-port
squatting risk. It is not a sandbox against malware already running as the same
user, because that process has the same access boundary as the owner-only
credentials file.

Profile activation uses a one-time, context-bound confirmation nonce and fails
when the active Profile changes between preview and execution.

## Verge Preferences & Hotkeys (v1.1)

The v1.1 Preferences/Hotkeys tools add a constrained write surface for Clash Verge Rev GUI preferences. Per Codex v1.1 review P0/P1 rectification, the following invariants hold:

**Allowlist and DTO boundary**

- 24 schemaKeys across four categories (Basic/Theme/Layout/Hotkeys) mapped to real Clash Verge Rev 2.5.1 source (`i18n.ts`, `setting-verge-basic.tsx`, `pages/_routers.tsx`, `layout-viewer.tsx`, `hotkey-viewer.tsx`, `core/hotkey.rs`, `config/verge.rs`).
- `common_tray_icon` removed from the write allowlist (no safe icon asset and verifiable side effect).
- `quit`/`hide` are NOT in the hotkey function allowlist (native internal/system shortcuts).
- Adapter-side `VergePreferencesBody`/`HotkeysBody` use `#[serde(deny_unknown_fields)]` and independently validate types/enums/lengths/colors/fonts/menu_order/platform/prototype pollution. Invalid values return 400 REJECTED before any memory/file/OS modification.
- Sensitive fields (`css_injection`, WebDAV credentials, system proxy, TUN, DNS, ports) are listed by name only in `inspect` results and redacted through `redactValue()`.

**ownerFingerprint and state drift**

- Adapter and read-only inspect compute `ownerFingerprint` as SHA-256 over the exact `verge.yaml` bytes, truncated to 16 bytes (32 lowercase hex). The legacy fixed `"adapter"` value and JSON-object digest are not accepted for writes.
- Every POST write carries `expectedOwnerFingerprint`; Adapter re-reads `verge.yaml` and compares both the fingerprint and `expected_current` state before any mutation.
- Mismatch returns structured `409` with `errorCode: "CHANGED"` — MCP surfaces this as `PREFERENCES_CHANGED` (caller must re-preview; result is REJECTED).

**Confirmation policy**

- Basic/Theme/Layout: light confirmation (`confirm=true`) must carry the real fingerprint returned by a matching, unexpired preview for identical values. MCP performs a fresh strict Adapter read and rejects direct confirm, changed values, missing evidence, or state drift.
- Hotkeys: strong nonce-bound confirmation. Nonce binds mapping digest + ownerFingerprint + enable state + 60s expiry; one-time use; no replay; no cross-tool reuse.

**No fake COMMITTED**

- Basic/Theme/Layout return `sideEffectState: "UNVERIFIED"` while GUI-visible acknowledgement is unavailable; `NEXT_WINDOW`/`NEXT_LAUNCH` fields return a delayed status instead of `COMMITTED`.
- Hotkeys may return `sideEffectState: "VERIFIED"` because the in-process Tauri shortcut manager can verify the exact registered set. MCP still requires complete, mutually consistent memory, persisted, native, refresh, failure-list, and owner-fingerprint evidence.
- Missing or malformed success fields always map to `UNVERIFIED`; `ok=true` alone never implies `COMMITTED`.
- `registrationFailures.length > 0` on hotkey writes returns `UNVERIFIED`.

**Structured 409/429 error protocol (P0-7)**

- `409` + `errorCode: "CHANGED"` → `PREFERENCES_CHANGED` → REJECTED (state drift; caller must re-preview).
- `409` without `errorCode` → `TRANSACTION_BUSY` → BLOCKED (mutation busy).
- `429` + `retryAfterMs` → `ADAPTER_RATE_LIMITED` → BLOCKED (notes include `retryAfterMs`).
- MCP Client preserves the structured error code/body from non-2xx responses; 409/429 are never flattened to a single `TRANSACTION_BUSY` code.
- Only idempotent "reject-before-write" actions allow one bounded retry; infinite retry is forbidden.

**Compensating rollback re-verification (P0-5)**

- On any write/persist/side-effect/hotkey-registration failure, the Adapter re-reads memory and persisted state; Hotkeys also re-check the native registration set. GUI acknowledgement is not fabricated.
- `rollbackVerified` no longer relies solely on `patch_verge(...).is_ok()`.
- Unverifiable rollback returns `RECOVERY_REQUIRED` with redacted recovery evidence and manual steps.

**Hotkeys transactional safety (P0-2)**

- Adapter saves the original mapping, enable state, and verifiable OS registration set before writing.
- On partial registration failure it explicitly unregisters the new keys and restores the old set, then re-verifies.
- If the Tauri `global-shortcut` API cannot reliably enumerate or verify the OS registration set, the result is fail-closed `UNVERIFIED`/`ROLLED_BACK`/`RECOVERY_REQUIRED`, never `COMMITTED`.
- `hotkeys_vec_to_mapping`/`mapping_to_hotkeys_vec` strictly validate unknown functions, empty values, duplicates, malformed entries, and platform-unsupported functions.
- `registrationFailures` come from real registration results (never a fixed empty array); `registeredMapping` represents the actual OS registration set (not an alias of the in-memory mapping).

**Capability gates (fail-closed)**

- `clash.verge.preferences.inspect` is read-only and may use authenticated Adapter memory or fall back to local `verge.yaml`; unavailable owner bytes produce no confirmation-grade fingerprint.
- `set_basic`/`configure_theme`/`configure_layout` require authentication plus both `settings.verge-preferences` and `settings.verge-preferences-write`.
- `configure_hotkeys` requires authentication plus both `settings.verge-preferences` and `settings.verge-hotkeys-write`.
- Missing any write condition returns `BLOCKED`.

**Evidence policy**

- Mock/Fixture unit tests are automation evidence only and are NOT marked as `REAL_ENV_PASSED`.
- Real GUI visibility, OS-level hotkey registration, 409/429/rollback scenarios, and restoration are performed by Codex on a real Clash Verge desktop.
