# Design Document

> This document preserves the full architecture from the v2.3.1 implementation baseline.
> For current implementation status, see [IMPLEMENTATION-v0.1.md](IMPLEMENTATION-v0.1.md).

## Architecture

```text
Agent (Codex / ZCode / Claude Code)
    ↓ MCP stdio
clash-control-mcp
    ↓
Orchestration Layer
 ├─ Tool Registry
 ├─ Permission Policy
 ├─ Approval Policy
 ├─ Audit Log
 ├─ Payload Summarizer
 └─ Capability Discovery
    ↓
┌───────────────────────────┐
│       Adapter Layer       │
├───────────────────────────┤
│ Mihomo Runtime Adapter    │
│ Verge Profile Adapter     │
│ Verge Settings Adapter    │
│ Verge Reload Adapter      │
└───────────────────────────┘
    ↓
Configuration & Safety Layer
 ├─ Ownership Detector
 ├─ Settings Mapping Registry
 ├─ Config Workspace
 ├─ Semantic Patch Engine
 ├─ Strategic Merge
 ├─ JSON Patch Advanced Mode
 ├─ Validation Engine
 ├─ Transaction Manager
 ├─ Lock Manager
 ├─ Health Check Engine
 ├─ Last Known Good
 └─ Recovery Engine
    ↓
Clash Verge Rev / Mihomo
```

## Configuration Chain

```text
Remote subscription
    ↓
Verge Profile / Merge / Override / Script
    ↓
Verge generates final config (clash-verge.yaml)
    ↓
Mihomo runtime
```

## Ownership Model

| Owner | Description |
|---|---|
| `mihomo_runtime` | Mihomo API runtime state |
| `verge_profile` | Active profile YAML |
| `verge_merge` | Merge enhancement file |
| `verge_override` | Override enhancement file |
| `verge_settings` | verge.yaml app settings |
| `generated_runtime_config` | clash-verge.yaml (generated) |
| `unknown` | Cannot determine owner - write forbidden |

## Transaction Model (v0.3+)

```text
PREPARING → VALIDATING → SNAPSHOTTING → APPLYING → RELOADING
  ├─ auto reload available → HEALTH_CHECKING → COMMITTED
  └─ auto reload unavailable → PENDING_RESTART

Failure: → ROLLING_BACK → RELOADING → HEALTH_CHECKING → ROLLED_BACK
Rollback failure: → RECOVERY_REQUIRED
```

## Three-State Verification (v0.4+)

```text
desiredState: what the config file says
reportedState: what Verge/Mihomo reports
observedState: what the OS actually shows
```

Only when `observedState == desiredState` is an operation considered successful.

## Rules Modification (v0.3+)

Rules use fingerprint-based positioning, NOT Strategic Merge:

```text
ruleId = hash(normalizedRule + occurrenceIndex)
rulesetFingerprint compared before APPLYING
```

## Recovery States (v0.4+)

```text
RECOVERY_REQUIRED → MANUAL_RECOVERY → CONFIG_SAFE_BUT_RUNTIME_UNHEALTHY → RECOVERED
```

No simple `force_unlock` - recovery is layered and requires verification.

## Full Design Reference

The complete v2.3.1 implementation baseline (39 execution requirements, 16 sections) is preserved as the authoritative design reference. Key sections:

- §4: Four core adapters (Mihomo Runtime, Verge Profile, Verge Settings, Verge Reload)
- §5: Configuration ownership model
- §8: Settings management design (classification, permissions, three-state verification)
- §9: Configuration modification interfaces (semantic tools, Strategic Merge, JSON Patch, Workspace)
- §10: Transaction model with PENDING_RESTART and profile change detection
- §11: Concurrency locks (in-process mutex + cross-process file lock)
- §12: Recovery system (Last Known Good, zero-Node rollback, layered health checks)
- §14: Network optimization model (multi-metric, not just latency)
- §17: Phase 0 execution requirements
