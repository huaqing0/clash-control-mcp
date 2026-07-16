# v0.1 Implementation Scope

> Per v2.3.1 §23 execution requirement 13: "Do not pre-implement Roadmap modules."
> This document defines exactly what v0.1 includes and what it does NOT.

## Included in v0.1

### Infrastructure
- MCP stdio server skeleton
- TypeScript build pipeline
- Config loading from environment variables
- Error code system (v0.1 subset)
- Secret redaction (all outputs via `redactValue` + `normalizeError`)
- YAML parsing for Verge config files

### Mihomo API Client
- HTTP client with Bearer auth
- Unix socket fallback (TCP -> socket, only for connection failures, NOT auth)
- Timeout handling (AbortController for TCP, req.setTimeout for socket)
- 401/403 -> CONTROLLER_UNAUTHORIZED
- Timeout -> CONTROLLER_TIMEOUT
- ECONNREFUSED -> CONTROLLER_UNREACHABLE
- Socket cleanup on error/timeout (req.destroy, no residual async tasks)
- No secret in error messages or details
- Endpoints: `/version`, `/configs`, `/proxies`, `/providers/proxies`, `/providers/rules`, `/connections`, `/rules`, `/memory`, `/proxies/:name/delay`, `PUT /configs`

### Verge Detection
- App version detection (macOS)
- Config root discovery
- Portable mode detection (based on executable path)
- `profiles.yaml` parsing
- Active profile identification
- Unix socket path extraction
- Privileged service detection
- Version compatibility assessment (tested/compatible/unsupported)

### Settings Discovery
- Discover network settings from `verge.yaml`
- Discover runtime settings from `verge.yaml`
- Discover profile-level settings from active profile YAML
- Discover merge file settings
- Candidate risk classification per setting
- Candidate owner classification per setting
- All fields use candidate prefix (candidateOwner, candidateStorage, candidateRuntimeKey, candidateRisk)
- Separate present settings from unmatched definitions
- **Discovery only - no write mapping, no write_verified status**

### Tools (14 read-only)
1. `clash.capabilities` - environment capabilities + pending transactions
2. `clash.doctor` - comprehensive diagnostics
3. `clash.verge.detect` - Verge detection result
4. `clash.verge.get_settings` - Verge settings (network + runtime)
5. `clash.verge.get_directories` - config directories and paths
6. `clash.verge.get_active_profile` - active profile info
7. `clash.profiles.list` - list all profiles
8. `clash.profiles.inspect` - inspect specific profile
9. `clash.config.get_effective` - Mihomo runtime config (summary by default, section support)
10. `clash.config.get_generated` - Verge generated config (clash-verge.yaml, summary by default)
11. `clash.config.get_persistent` - persistent sources summary (profile/merge/verge settings)
12. `clash.config.audit` - configuration audit with conditional recommendations
13. `clash.runtime.get_status` - runtime status summary
14. `clash.runtime.list_proxy_groups` - policy groups (summarized)

### Payload Control
- Default summarization for all list tools
- Pagination support (limit, cursor, filter)
- maxLimit enforcement (200)
- Config tools return summary by default, not full YAML

### Audit Design
- Conditional recommendations (currentFact + potentialImpact + recommendation + applicabilityCondition)
- Sniffer field uses correct Mihomo v1.19.x field names (`sniffing` and `sniffer.enable`)
- No "must enable" directives - depends on user environment

### Stage Artifacts
- Local gitignored environment report (`ENVIRONMENT-REPORT.md` / `.json`)
- Local gitignored settings discovery report (`SETTINGS-DISCOVERY.md` / `settings-discovery.json`)
- Local gitignored API smoke report (`API-SMOKE-TEST.json`)

These generated reports may contain machine-specific runtime metadata. They are
for local acceptance only and must never be committed or attached to a public
issue without a separate redaction review.

### Tests
- Unit tests: redaction, errors, payload, capabilities, detector location resolution, and Settings Discovery
- Integration tests: real HTTP-to-Unix-socket fallback and authorization boundary
- Security regression tests: section allowlist, rejected-input reflection, provider URL blocking, and final-value redaction
- Sanitized Fixture structure tests
- 89 tests, all passing
- Cross-platform GitHub Actions workflow for macOS, Windows, and Linux

## NOT Included in v0.1

### Explicitly Forbidden
- Persistent file writes
- Verge Settings writes
- System proxy modification
- TUN modification
- DNS system-level modification
- Reload Adapter write operations
- Config transactions
- Recovery write operations
- Node switching
- Provider refresh
- Connection closing
- Any mutation of Mihomo runtime state

### Deferred to v0.2+
- Full settings write mapping with write_verified status (v0.3/v0.4)
- Config workspace and snapshots (v0.3)
- Transaction manager (v0.3)
- Lock manager (v0.3)
- Health check engine (v0.3)
- Recovery engine (v0.4+)
- Auto-optimization (v1.0)

## Verification

- ✅ TypeScript compiles without errors
- ✅ 89/89 tests pass
- ✅ API smoke test: 9 passed, 0 failed, 1 unverified (reload)
- ✅ MCP stdio startup verified (initialize + tools/list + all 14 tool calls)
- ✅ Settings discovery: 32 present, 3 unknown, 9 profile settings
- ✅ No secrets in any output file (verified via grep)
- ✅ All error messages use normalizeError + redactString
- ✅ get_persistent returns config chain summary, not raw clash-verge.yaml
- ✅ Audit uses conditional recommendations, not directives
- ✅ Sniffer field uses correct Mihomo v1.19.x names
