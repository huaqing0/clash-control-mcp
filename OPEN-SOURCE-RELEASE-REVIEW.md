# Clash Control MCP Open-Source Release Review

Review date: 2026-07-24

Reviewed baseline: `6b87b930697086c52fd6ac60830c48de84760350`

## Conclusion

The release candidate has passed the manual security, privacy, build, test,
packaging, dependency, and live read-only Adapter gates described below. Two
confirmed security issues found during final review were fixed and covered by
regression tests.

The official Codex Security Entire Codebase Deep Scan was stopped before it
produced discovery or validation results. At the release owner's direction, it
was not restarted and is **not** represented as completed or passed. Under that
explicitly accepted limitation, the source release candidate is ready for a
GitHub review/merge workflow. Creating a GitHub Release, publishing to npm, and
shipping a signed/notarized Adapter remain separate actions.

The unsigned Apple Silicon Adapter patch remains a clearly labelled local QA
artifact. It should not be represented as a signed or notarized production
binary.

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
- The unsigned patch flow is intentionally limited to local QA and has no
  external signing/notarization trust anchor.
- The official Codex Security Deep Scan remains incomplete by explicit release
  decision. No claim of official entire-codebase scan coverage is made.
- `@hono/node-server` is temporarily pinned through an npm override to a
  patched 2.x release. This should be revisited when the MCP SDK adopts a
  patched dependency range.
- Published `package.json` retains development scripts whose source-only inputs
  are not all included in the runtime tarball. Runtime entrypoints and lifecycle
  CLI dependencies are complete; this is a low-priority package-polish item.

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
| Actual `npm pack` | 278 files |
| Tarball size | 501,425 bytes |
| Unpacked size | 2,343,775 bytes |
| Tarball SHA-256 | `72a0b51625c470f0689eb23b895b47feabc5bf1c00976dd237dda909ff2c93cf` |
| Current tree gitleaks scan | 0 findings |
| Actual extracted package gitleaks scan | 0 findings |
| Full Git history gitleaks scan | 0 findings across 4 commits |
| Developer-specific path/disk-name scan | 0 package and 0 history matches |
| Package symlinks or writable files | None |
| Missing packaged relative imports | None |
| Required runtime and CLI entries | Present |
| Forbidden tests/fixtures/backups/CI files in package | None |
| Isolated production dependency install | 95 packages installed successfully |
| Packaged lifecycle command help | 7 of 7 commands passed |
| Packaged MCP startup without Secret | Failed closed with the documented error |
| Packaged MCP startup with synthetic Secret | Clean exit on stdin EOF |
| Live Adapter read-only verification | Passed in explicit unsigned-QA mode; listener identity verified, Profile read and MCP handshake succeeded; no files modified |
| GitHub private vulnerability reporting | Enabled |
| GitHub Actions versions | `actions/checkout@v7.0.0`, `actions/setup-node@v7.0.0` |

## Remaining User Decisions

1. Review and merge the GitHub pull request if the source changes are accepted.
2. Decide whether the unsigned QA patch remains a separate pre-release artifact
   or is replaced by a signed/notarized distribution.
3. Decide separately whether to create a GitHub Release/tag and publish the npm
   package.
4. If official Codex Security coverage is required later, run a new Entire
   Codebase Deep Scan and manually validate its completed findings.

No npm publish, GitHub Release, merge, or destructive real App
install/uninstall was performed during this review.
