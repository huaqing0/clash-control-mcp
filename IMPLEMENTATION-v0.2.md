# v0.2-A Implementation Scope

> Per v2.3.1 §6 v0.2: Runtime Control (partial - only test_proxy_delay and select_proxy)
> This document defines exactly what v0.2-A includes and what it does NOT.

## Included in v0.2-A

### Tools (2 new runtime control tools)

#### clash.runtime.test_proxy_delay
- **Input**: `proxy` (required), `target` (optional, allowlist), `timeoutMs` (optional, 500-30000), `samples` (optional, 1-10)
- **Behavior**: Tests delay for a specific proxy with multiple samples, calculates median and jitter
- **Security**: Uses predefined delay target allowlist only (default/google_204/cloudflare_204). No arbitrary URL accepted.
- **Validation**: NaN, negative, decimal, and oversized values rejected. Proxy existence verified before testing.
- **Deadline**: Total deadline = min(samples * timeoutMs + 1s buffer, 15s). The same AbortSignal cancels the active controller request and any remaining samples.
- **Lock**: No lock (per §11.1: 延迟测试 无全局锁)
- **Confirmation**: Auto-allowed (no confirmation needed)
- **Returns**: proxy, reachable, samples[], medianDelayMs, jitterMs, error?, status? (PARTIAL on timeout)

#### clash.runtime.select_proxy
- **Input**: `group` (required), `proxy` (required), `confirmed` (required, must be true)
- **Behavior**: Switches proxy in a Selector group with FORCED verification and FORCED auto-rollback
- **Confirmation**: Light confirmation - `confirmed !== true` returns APPROVAL_REQUIRED, no PUT sent
- **Lock**: Per-group in-process lock acquired BEFORE reading previous (no race condition)
- **Verification**: Always performed (not optional). Re-reads /proxies to confirm group.now === requested
- **Rollback**: Always performed on verification failure (not optional). Restores previous, then verifies rollback succeeded.
- **States**: COMMITTED, ROLLED_BACK, ROLLBACK_FAILED
- **Uncertain response handling**: A timeout or connection loss after PUT is reconciled by re-reading actual state. Applied changes are reported COMMITTED; otherwise the previous state is verified or forcibly restored.
- **Returns**: state, group, previous, requested, current, verified, rollbackAttempted, rollbackVerified?, error?

### State Flow

```text
confirmed !== true → APPROVAL_REQUIRED (no PUT)
  ↓ confirmed === true
Acquire group lock
  ↓
Read /proxies (inside lock)
  ↓
Validate group exists, is Selector, proxy in group
  ↓
Record previous (inside lock)
  ↓
PUT /proxies/:group { name: proxy }
  ↓
Re-read /proxies, verify group.now === proxy
  ↓
├─ verified → COMMITTED
└─ !verified → PUT previous
                ↓
                Re-read /proxies, verify group.now === previous
                ↓
                ├─ rollback verified → ROLLED_BACK
                └─ rollback not verified → ROLLBACK_FAILED
  ↓
Release lock (always, via finally)
```

### Lock Design (GroupLock)

- Per-group in-process mutex
- Same group concurrent request → TRANSACTION_BUSY (no queue, no merge)
- Different groups can switch concurrently
- Lock released on: success, ROLLED_BACK, ROLLBACK_FAILED, error, timeout
- No global lock

### MihomoClient.selectProxy

- **Endpoint**: `PUT /proxies/:group` with body `{ "name": "target-proxy" }` (official Mihomo API)
- **Fallback**: TCP → Unix Socket on connection failure (CONTROLLER_UNREACHABLE/CONTROLLER_TIMEOUT)
- **No fallback on**: 401/403 (auth wrong on both channels)
- **Error mapping**: 401/403 → UNAUTHORIZED, 404 → GROUP_NOT_FOUND, 400 → PROXY_NOT_IN_GROUP

### Capabilities

```json
{
  "features": {
    "runtimeControl": true,
    "testProxyDelaySupported": true,
    "selectProxySupported": true,
    "refreshProxyProviderSupported": true,
    "refreshRuleProviderSupported": true,
    "closeConnectionSupported": true,
    "settingsWrite": false,
    "profileWrite": false,
    "transactions": false,
    "recovery": false
  }
}
```

### Tests (35 new in runtime-control.test.ts)

- PUT endpoint assertion (official path, method, body)
- COMMITTED on success
- ROLLED_BACK on verify failure
- ROLLBACK_FAILED on rollback verify failure
- No-op when already selected
- GROUP_NOT_FOUND, PROXY_NOT_SELECTABLE, PROXY_NOT_IN_GROUP errors
- APPROVAL_REQUIRED when confirmed=false or missing
- TRANSACTION_BUSY on concurrent same-group
- Different groups concurrent success
- Lock released on all paths (success, ROLLED_BACK, ROLLBACK_FAILED, error)
- Delay target allowlist: default, google_204, unknown rejected, arbitrary URL rejected
- Delay input validation: NaN, negative, below minimum, above maximum
- PROXY_NOT_FOUND for non-existent proxy
- Secret not in output

## v0.2-B Runtime Operations

- `clash.runtime.refresh_proxy_provider`: confirmed, per-provider lock, refresh-marker verification
- `clash.runtime.refresh_rule_provider`: confirmed, per-provider lock, refresh-marker verification
- `clash.runtime.close_connection`: confirmed, single connection ID only, absence verification
- Ambiguous controller responses are reconciled by reading actual state
- Results that cannot be proven use `UNVERIFIED`; they are never reported as verified commits
- Provider and connection failures use `PROVIDER_NOT_FOUND` and `CONNECTION_NOT_FOUND`

## NOT Included in v0.2

- Any persistent config modification
- Verge Settings write
- System proxy / TUN / DNS modification
- Config transactions
- Recovery
- Cross-process file lock (in-process only for v0.2)
- Arbitrary URL in delay test
- verify=false or rollbackOnFailure=false (removed - always forced)

## Verification

- ✅ TypeScript compiles without errors
- ✅ 159/159 tests pass (13 test files)
- ✅ MCP stdio startup verified
- ✅ No secrets in any output
- ✅ Runtime control only modifies Mihomo memory state, not persistent config
