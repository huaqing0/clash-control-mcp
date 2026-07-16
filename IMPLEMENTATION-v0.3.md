# v0.3 Implementation Scope (A + B)

> Per v2.3.1 §6 v0.3: Low-Risk Persistent Modification
> v0.3-A: Config workspace, diff preview, validation (read-only)
> v0.3-B: Transaction execution - file write, reload, health check, rollback

## v0.3-B Tools (2 new transaction tools)

### Tools (3 new config workspace tools)

#### clash.config.create_workspace
- **Input**: None (uses Verge detection result)
- **Behavior**: Reads the merge file (or profile if no merge file exists) and creates an in-memory workspace with a snapshot of the config
- **Target file selection**:
  1. If merge file exists -> target = merge file (owner: `verge_merge`)
  2. If no merge file -> target = profile file (owner: `verge_profile`, warning)
- **Fingerprints recorded**:
  - `profileFingerprint` - hash of the active profile object (canonical JSON)
  - `targetFingerprint` - hash of the selected merge/profile target
  - `rulesetFingerprint` - hash of all rule fingerprints
  - `generatedConfigFingerprint` - hash of clash-verge.yaml (if available)
- **Workspace TTL**: 5 minutes (auto-expires)
- **Confirmation**: Auto-allowed (no confirmation needed - read-only)
- **Returns**: workspaceId, state, targetFile, targetOwner, configKeys, ruleCount, rulesetFingerprint, profileFingerprint, targetFingerprint, createdAt, expiresAt, warnings

#### clash.config.preview_change
- **Input**: `workspaceId` (required), `changes` (required, array of ConfigChange)
- **Behavior**: Applies semantic changes to the workspace's in-memory modified config and generates a diff between original and modified
- **Change types**:
  - `set`: Set a top-level key (e.g., `unified-delay`, `log-level`) - Strategic Merge model
  - `merge_section`: Deep-merge a section (e.g., `dns`, `tun`, `health-check`) - Strategic Merge model
  - `rule_add`: Add a rule with positioning (top/bottom/before/after with anchor) - fingerprint-based
  - `rule_remove`: Remove a rule by fingerprint - fingerprint-based
- **Diff output**:
  - Key changes: added/removed/modified with path and old/new values
  - Rule changes: added rules, removed rules (with fingerprint), reordered flag
  - Summary string
- **Confirmation**: Auto-allowed (no confirmation needed - preview only)
- **Returns**: workspaceId, state (PREVIEWED), diff, appliedChanges

#### clash.config.validate_change
- **Input**: `workspaceId` (required)
- **Behavior**: Validates the workspace's modified config
- **Validation checks**:
  1. YAML syntax validity (serialize + reparse)
  2. Schema validation for known sections (log-level, mode, ports, dns, tun, rules)
  3. Ruleset fingerprint consistency (detect external rule changes)
  4. Profile fingerprint consistency (detect external config changes)
  5. Risk classification (low/medium/high per change)
- **Risk levels**:
  - High: allow-lan, external-controller, secret, ports, TUN, bind-address
  - Medium: ipv6, dns, sniffer, proxy-groups
  - Low: unified-delay, log-level, rule_add, rule_remove
- **Confirmation**: Auto-allowed (no confirmation needed - validation only)
- **Returns**: workspaceId, state (VALIDATED), valid, checks[], risk, warnings

### Workspace Lifecycle

```text
create_workspace -> state: PREPARING
  ↓ (Agent calls preview_change)
preview_change  -> state: PREVIEWED (diff generated)
  ↓ (Agent calls validate_change)
validate_change -> state: VALIDATED or VALIDATION_FAILED
  ↓ (v0.3-B: apply_transaction)
```

### Workspace Data Structure

```typescript
interface Workspace {
  workspaceId: string;
  state: 'PREPARING' | 'PREVIEWED' | 'VALIDATED' | 'VALIDATION_FAILED';
  createdAt: number;
  expiresAt: number;
  configRoot: string;
  targetFile: string;
  targetOwner: CandidateOwner;
  originalContent: string;      // raw YAML
  originalConfig: Record<string, unknown>;  // parsed
  modifiedConfig: Record<string, unknown>;  // modified in-memory
  changes: AppliedChange[];
  profileFingerprint: string;
  targetFingerprint: string;
  generatedConfigFingerprint: string;
  rulesetFingerprint: string;
  warnings: string[];
}
```

### Rule Fingerprinting (per §9.3)

```text
normalizedRule = rule.trim().replace(/\s+/g, '')
ruleId = sha256(normalizedRule + ':' + occurrenceIndex).slice(0, 16)
rulesetFingerprint = sha256(allRuleIds.join('|')).slice(0, 16)
```

Rules are matched by fingerprint (normalized rule + occurrence index), not by bare index. This prevents misidentification when rules are added or removed.

### Config Fingerprinting (per §10.4)

```text
configFingerprint = sha256(canonicalJson(config)).slice(0, 16)
```

Canonical JSON uses sorted keys for stable hashing. Profile and generated config fingerprints are recorded at workspace creation and re-verified at validation time.

### Capabilities

```json
{
  "version": "0.3.0-alpha",
  "features": {
    "runtimeControl": true,
    "testProxyDelaySupported": true,
    "selectProxySupported": true,
    "refreshProxyProviderSupported": true,
    "refreshRuleProviderSupported": true,
    "closeConnectionSupported": true,
    "configWorkspace": true,
    "diffPreview": true,
    "validationEngine": true,
    "settingsWrite": false,
    "profileWrite": false,
    "transactions": false,
    "recovery": false
  }
}
```

### Tests (94 new across 5 test files)

#### rule-fingerprint.test.ts (23 tests)
- normalizeRule: trims, collapses whitespace
- ruleFingerprint: 16-char hex, stable, differs by index and rule
- rulesetFingerprint: stable, changes on add/remove/reorder
- configFingerprint: stable, order-independent, nested objects
- buildRuleIndex: correct entries, empty array
- findRuleByFingerprint: finds rule, returns null for non-existent

#### config-diff.test.ts (15 tests)
- diffKeys: added/removed/modified, nested, arrays as atomic, identical
- diffRules: added/removed/reordered/empty
- generateConfigDiff: separates keys from rules, summary string

#### workspace.test.ts (20 tests)
- create: from merge file, fallback to profile, no target, parse error
- get: existing, not found
- applyChanges: set, merge_section, rule_add (top/bottom), rule_remove, multiple, errors
- state transitions: PREPARING -> PREVIEWED -> VALIDATED
- expiration: old workspaces removed
- remove: workspace deleted

#### config-validate.test.ts (18 tests)
- Valid config passes
- Schema validation: log-level, mode, unified-delay, port, dns, tun, rules
- Risk assessment: low (unified-delay), high (allow-lan, tun), medium (dns), rule_add
- Fingerprint checks: external profile change detected, unchanged passes
- State transition: marks VALIDATED

#### config-workspace.test.ts (18 tests)
- createWorkspace: from merge, fallback to profile, not detected, fingerprints, expiry
- previewChange: set, merge_section, rule_add, multiple, empty, error
- validateChange: valid, invalid, risk assessment, error
- Full workflow: create -> preview -> validate
- Secret safety: no secrets in any output

## NOT Included in v0.3-A

### Explicitly Forbidden
- Any persistent file writes
- Any Mihomo reload trigger
- Any config transaction apply
- Any rollback execution
- Any health check execution
- Any cross-process file lock

### Deferred to v0.3-B
- `clash.config.apply_transaction` - actual file write
- `clash.config.rollback` - rollback execution
- Global config write lock (§11.1)
- Cross-process file lock (§11.2)
- Snapshot and rollback
- Mihomo reload trigger
- Health check after apply
- PENDING_RESTART state

## Verification

- ✅ TypeScript compiles without errors
- ✅ Build produces zero errors
- ✅ 262/262 tests pass (18 test files)
- ✅ Sensitive config values are path-redacted in diff and validation output
- ✅ Workspace paths are contained under the detected config root
- ✅ Preview batches are atomic and fingerprint checks fail closed
- ✅ No secrets in any output (verified via grep)
- ✅ v0.3-A does NOT modify any persistent files
- ✅ v0.3-A does NOT trigger any reload
- ✅ All workspace operations are in-memory only
- ✅ Version consistency: package.json == package-lock.json == capabilities VERSION == 0.3.0-alpha

## New Files

| File | Purpose |
|---|---|
| `src/rule-fingerprint.ts` | Rule and config fingerprinting (§9.3, §10.4) |
| `src/config-diff.ts` | Diff generation engine (key + rule diffs) |
| `src/workspace.ts` | WorkspaceManager - in-memory workspace store |
| `src/config-validate.ts` | Validation engine (YAML, schema, fingerprint, risk) |
| `src/tools/config-workspace.ts` | 3 MCP tool implementations |
| `tests/rule-fingerprint.test.ts` | 23 unit tests |
| `tests/config-diff.test.ts` | 15 unit tests |
| `tests/workspace.test.ts` | 20 integration tests |
| `tests/config-validate.test.ts` | 18 integration tests |
| `tests/config-workspace.test.ts` | 18 integration tests |

## Modified Files

| File | Change |
|---|---|
| `src/errors.ts` | Added WORKSPACE_NOT_FOUND, PROFILE_CHANGED_DURING_TRANSACTION, RULESET_CHANGED_DURING_TRANSACTION |
| `src/capabilities.ts` | Version 0.3.0-alpha, added configWorkspace/diffPreview/validationEngine flags |
| `src/server.ts` | Registered 3 new tools (schema + handler) |
| `package.json` | Version 0.3.0-alpha |
| `tests/capabilities.test.ts` | Updated feature flag assertions |
| `ROADMAP.md` | v0.3-A marked complete, v0.3-B scope defined |

---

## v0.3-B Transaction Infrastructure

### Tools

- `clash.config.apply_transaction`: low-risk, capability-gated transaction path; production writes are currently blocked.
- `clash.config.rollback`: recovery-lock restore from a validated durable snapshot.
- `clash.transaction.resume`: verify a durable `PENDING_RESTART` after Verge restart and commit only when healthy.

### Implemented safety properties

- Only low-risk v0.3 changes are eligible; large rule deletion batches are rejected.
- Fingerprints are revalidated inside a per-config-root dual lock.
- Config writes and restores use same-directory atomic replacement.
- Comments, anchors, aliases, tags, and YAML merge keys are rejected until lossless AST editing is available.
- Transaction manifests and snapshots are stored under `<configRoot>/.clash-control-mcp/` with `0700/0600` permissions.
- Manifests validate transaction IDs, schema, target containment, snapshot containment, and hashes.
- Corrupt manifests and rollback failures activate durable `RECOVERY_REQUIRED` gating.
- `PENDING_RESTART` appears in capabilities and survives process restart for resume/rollback.
- Health requests share a hard deadline and verify config hash/YAML plus an actual localhost port probe.

### Current capability status

```json
{
  "version": "0.3.1-alpha",
  "features": {
    "configWorkspace": true,
    "diffPreview": true,
    "validationEngine": true,
    "transactions": false,
    "recovery": false
  }
}
```

Production persistent writes remain blocked until the real Verge reload mechanism, GUI synchronization, DNS, gateway, allowlisted test URL, and desktop smoke tests are verified. The mock-only bypass is test infrastructure and is not exposed by MCP schemas.

### Verification

- TypeScript typecheck passes.
- 299/299 tests pass across 20 test files.
- Build and npm pack verification pass.
- Independent cross-process lock contention succeeds.
- No real Clash/Verge config or system network state is modified by the test suite.

### Still required before enabling transactions

- Real Verge Reload Adapter instead of loading a merge layer as a full Mihomo config.
- Viewer-observed desktop smoke validation of generated config and GUI synchronization.
- Production DNS, gateway, allowlisted test-URL, and GUI-state probes.
- Last Known Good and user-facing manual-recovery workflows.
