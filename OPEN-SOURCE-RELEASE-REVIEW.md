# Clash Control MCP Open-Source Release Review

Review date: 2026-07-24

Reviewed baseline: `002b841` plus the release-candidate changes in this branch

## Conclusion

The release candidate has passed the manual security, privacy, build, test,
packaging, dependency, and live read-only Adapter gates described below. Two
confirmed security issues found during final review were fixed and covered by
regression tests.

The official Codex Security Entire Codebase Deep Scan was stopped before it
produced discovery or validation results. At the release owner's direction, it
was not restarted and is **not** represented as completed or passed. Under that
explicitly accepted limitation, the source release candidate is ready for a
GitHub review/merge workflow and an explicitly labelled pre-release on GitHub
and npm's `next` channel.

The supported end-user release requires the Adapter. The unsigned Apple Silicon
Adapter patch is an experimental release-candidate artifact; it must not be
represented as a signed, notarized, stable, or production-ready binary. A
Core-only installation remains a degraded recovery/development path, not a
supported end-user product choice.

## Confirmed Issues Fixed

### High-risk workspace apply classification

- The generic authenticated Adapter workspace-apply path previously used a
  second, weaker risk classifier than workspace validation.
- A `merge_section` operation for `dns`, `proxy-providers`, or
  `rule-providers` could therefore be classified below high risk and reach the
  persistent Adapter write path after only light confirmation.
- Both validation and apply now use one shared risk assessment. Regression
  tests prove that all three sections are rejected before any Adapter call.

### Dependency advisories

- ToolCheck's dependency warning was a valid signal, not a false positive.
  Manual reproduction identified `GHSA-frvp-7c67-39w9` in
  `@hono/node-server` and `GHSA-v2hh-gcrm-f6hx` in `fast-uri`.
- The lockfile now resolves `@hono/node-server` 2.0.11 and `fast-uri` 3.1.4.
  A package override keeps the transitive Hono dependency on its patched major
  until the MCP SDK updates its range.
- Production-only and complete dependency audits both report zero
  vulnerabilities after the update.
- The Adapter JavaScript dependency graph was upgraded and overridden where
  required; its complete `pnpm audit` now reports zero known vulnerabilities.
- The Adapter Rust graph was upgraded for Tauri origin confusion, tar PAX
  parsing, `serde_with`, `crossbeam-epoch`, `quinn-proto`, and `anyhow`
  advisories. The unused AES ZIP feature was removed to eliminate the affected
  `cmov` dependency.

### Secret and privacy handling

- Removed Controller and Adapter secret echoes from peer-controlled JSON,
  non-JSON errors, logs, and structured MCP errors.
- Added compound sensitive-key handling for access tokens, refresh tokens,
  client secrets, Controller secrets, WebDAV passwords, subscription URLs, and
  provider URLs.
- Subscription URLs and configuration-derived private health-check URLs are no
  longer returned with their host, path, query, fragment, or userinfo.
- Removed local absolute paths and machine-specific assumptions from public
  examples and documentation.

### Network and response safety

- Added streaming hard limits before buffering Controller and Adapter response
  bodies.
- Added total request deadlines, including Unix-socket requests and response
  body reads.
- Rejected empty or invalid JSON where a structured Controller response is
  required.
- Added strict bounded integer parsing for request and Adapter timeouts.
- Restricted Controller URLs to HTTP/HTTPS origins without userinfo, path,
  query, or fragment.

### Adapter authentication and listener identity

- Verification now challenges the fixed loopback endpoint with an invalid token
  before using the real token.
- It then verifies the listener UID, PID, executable path, and executable text
  mapping against the inspected Clash Verge App.
- The real token is sent only after that identity check, and the listener PID is
  checked again after the authenticated health and Profile reads.

### Installer and lifecycle reliability

- Legacy client configuration writes now use strict owner/mode/no-follow reads,
  atomic writes, private backups, compare-and-swap checks, and exact ownership
  parsing.
- Install and upgrade rollback now verifies installed and original hashes,
  preserves concurrent user changes, attempts all recovery work, and reports
  `RECOVERY_REQUIRED` when any client restore is incomplete.
- Upgrade reuses the exact verified client set and exact recorded client paths.
  It cannot silently narrow the set and orphan old secret-bearing MCP entries.
- Custom TRAE paths remain bound to the verified acceptance journal even when
  later environment discovery changes.
- A verified install lineage is required for upgrades; unverified legacy
  manifests are not automatically trusted or migrated.

### Release and documentation

- Added a full Chinese README and bidirectional language links.
- Added npm installation and generic MCP client configuration.
- Documented supported platforms and versions, security boundaries, Adapter
  install/upgrade/verify/uninstall, recovery, and common failures.
- Corrected security-reporting guidance to use GitHub private vulnerability
  reporting.
- Removed machine-only design references and marked historical progress files
  as historical snapshots.
- Added a clean prepack build and a dependency-free format check.
- Kept a single useful macOS CI job with no schedule, matrix, or full-client
  build.
- Expanded CI path filters to cover packaged manifests, schemas, documentation,
  metadata, and configuration examples.
- Made the Adapter mandatory in the supported installation flow and removed the
  public Core-only setup choice.
- Restricted this release candidate's npm metadata to macOS on Apple Silicon
  and documented the exact supported Clash Verge Rev 2.5.1 baseline.
- Kept npm installation non-destructive: the package installs the CLI, while
  the user explicitly downloads and runs the exact version-pinned transactional
  Adapter patch installer.

## Deep Scan False Positives

None were classified: the official Deep Scan did not finish and produced no
official findings to validate. Manual review candidates and ToolCheck output
are reported separately and are not relabelled as Deep Scan results.

## Manual Review False Positives and Accepted Public Metadata

- `huaqing0` is the intentional public GitHub repository/source identity, not a
  credential.
- Reserved domains, synthetic credentials, and synthetic proxy data in fixtures
  are test data.
- The fixed Controller and Adapter loopback endpoints are configured operator
  authority, not user-controlled arbitrary HTTP passthrough.
- Source maps contain no `sourcesContent`, absolute source paths, or non-empty
  `sourceRoot`.

## Known Limitations

- A same-user malicious process can still interfere with local processes or
  race checks after gaining equivalent local account access. Listener identity
  verification reduces port-squatting exposure but is not a same-user sandbox.
- Legacy Adapter installations without a `VERIFIED` acceptance lineage require
  restoration from a trusted official-App backup followed by a fresh install.
- The public Adapter release candidate is ad-hoc signed, not Developer ID
  signed, and not notarized. macOS may display security warnings, and this is
  not a stable production distribution.
- The release candidate is limited to macOS on Apple Silicon, the official
  Clash Verge Rev 2.5.1 App, and Node.js 20.19 or newer.
- The official Codex Security Deep Scan remains incomplete by explicit release
  decision. No claim of official entire-codebase scan coverage is made.
- `@hono/node-server` is temporarily pinned through an npm override to a
  patched 2.x release. This should be revisited when the MCP SDK adopts a
  patched dependency range.
- Published `package.json` retains development scripts whose source-only inputs
  are not all included in the runtime tarball. Runtime entrypoints and lifecycle
  CLI dependencies are complete; this is a low-priority package-polish item.
- RustSec still reports two `quick-xml` advisories in lockfile dependencies that
  are reached only through Windows notification and Linux Wayland crates; target
  graph checks confirm neither version is built for `aarch64-apple-darwin`.
- RustSec informational warnings remain for a Linux-only `glib`, an unused
  vulnerable `lru::IterMut` API in a transitive timer crate, and a build-only
  legacy `rand`. The cross-platform lock also retains several unmaintained
  transitive crates, primarily from GTK3/Linux and parser/build tooling. These
  are not confirmed vulnerabilities in the supported macOS artifact and remain
  upstream dependency-maintenance limitations.

## Verification Evidence

| Gate | Result |
|---|---|
| Format check | Passed |
| TypeScript typecheck | Passed |
| Clean build | Passed |
| Full serial test suite | 52 files, 1332 tests passed |
| Focused risk/dependency compatibility tests | 3 files, 108 tests passed |
| npm audit, production dependencies | 0 vulnerabilities |
| npm audit, all dependencies | 0 vulnerabilities |
| `git diff --check` | Passed |
| Actual `npm pack` | 277 files |
| Tarball size | 497,503 bytes |
| Unpacked size | 2,329,220 bytes |
| Tarball SHA-256 | `5f7585504010bae0401de74f91daf9ac36e5cbd0d65966c8e9cfda72946bef7c` |
| Current tree gitleaks scan | 0 findings |
| Actual extracted package gitleaks scan | 0 findings |
| Full Git history gitleaks scan | 0 findings across the reviewed MCP and Adapter histories |
| Developer-specific path/disk-name scan | 0 package and 0 history matches |
| Package symlinks or writable files | None |
| Missing packaged relative imports | None |
| Required runtime and CLI entries | Present |
| Forbidden tests/fixtures/backups/CI files in package | None |
| Isolated production dependency install | 95 packages installed successfully |
| Packaged Adapter CLI help | Passed from an isolated global tarball install |
| Packaged MCP startup without Secret | Failed closed with the documented error |
| Packaged MCP startup with synthetic Secret | Clean exit on stdin EOF |
| Live Adapter read-only verification | Passed in explicit unsigned-QA mode; listener identity verified, Profile read and MCP handshake succeeded; no files modified |
| Adapter JavaScript audit | 0 known vulnerabilities |
| Adapter Rust audit | Supported macOS target has no applicable known vulnerability; platform-only and informational lockfile warnings documented above |
| Adapter TypeScript/lint/format/web build | Passed |
| Adapter Rust format/tests | Passed; 139 tests passed and 1 documentation test intentionally ignored |
| Optimized Adapter App build | Passed for macOS Apple Silicon |
| Isolated patch reconstruction | Passed from the verified official 2.5.1 App; `/Applications` was not modified |
| Adapter patch ZIP | Structure and internal hashes verified; SHA-256 `c82f0601d827f1a046eb72053c8a0d7ab59302166ff9cd8ab459dc9c446da04f` |
| GitHub private vulnerability reporting | Enabled |
| GitHub Actions versions | `actions/checkout@v7.0.0`, `actions/setup-node@v7.0.0` |

## Remaining User Decisions

1. Authenticate npm on this Mac before publishing `1.0.0-rc.1` to the `next`
   channel; GitHub authentication is already available.
2. Decide later whether a signed/notarized Adapter is required before promoting
   the release candidate to the stable npm channel.
3. If official Codex Security coverage is required later, run a new Entire
   Codebase Deep Scan and manually validate its completed findings.

At the time this report was updated, no npm publish, GitHub Release, merge, or
destructive real App install/uninstall had been performed during this review.
