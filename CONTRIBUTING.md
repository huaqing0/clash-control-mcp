# Contributing

## Development Setup

```bash
git clone https://github.com/huaqing0/clash-control-mcp.git
cd clash-control-mcp
npm install
npm run check:format
npm run typecheck
npm run build
npm test -- --no-file-parallelism
```

## Running Smoke Test

```bash
# Set env vars
export CLASH_CONTROLLER_URL=http://127.0.0.1:9097
export CLASH_CONTROLLER_SECRET=your-secret

# Run
npm run smoke-test
```

## Project Structure

```text
src/
  index.ts              # Entry point
  server.ts             # MCP server (tool registration)
  config.ts             # Config loading from env
  errors.ts             # Error codes and types
  redaction.ts          # Secret redaction
  capabilities.ts       # Capability aggregation
  mihomo-client.ts      # Mihomo API client
  verge-detector.ts     # Verge environment detection
  settings-discovery.ts # Settings discovery (depends on verge-detector)
  payload.ts            # Payload summarization and pagination
  mihomo/types.ts       # Mihomo API type definitions
  tools/                # MCP tool implementations
    status.ts
    proxies.ts
    profiles.ts
    settings.ts
    audit.ts
    doctor.ts
    detect.ts
scripts/
  adapter-*.mjs          # Adapter install, verification, transaction and patch lifecycle
  check-format.mjs       # Dependency-free formatting gate
  smoke-test-controller.ts
  generate-artifacts.ts
tests/
  *.test.ts
```

## Dependency Rules

- `settings-discovery.ts` depends on `verge-detector.ts` (never reverse)
- `tools/*.ts` depend on `mihomo-client.ts` and/or `verge-detector.ts`
- `capabilities.ts` aggregates from all modules
- No circular dependencies

## Security Rules

- Never commit `.env` or any file containing secrets
- Never log secrets, tokens, or subscription URLs
- All MCP outputs must pass through `redactValue()`
- The process receives secrets from environment variables or an owner-only
  Adapter credentials file; installers may write the Controller secret only to
  the selected client's private MCP environment configuration
- See [SECURITY.md](SECURITY.md)

## Testing

- Write unit tests for all new modules
- Use vitest (`npm test`)
- Mock Mihomo API in tests (never depend on live proxy for CI)
- Redact all fixture data before committing

## GitHub Actions policy

The repository runs one `macos-15` validation job for changes to code, tests,
packaged metadata, and release documentation on `main` pushes and pull requests;
it also supports manual dispatch. The job performs format, type, build, serial
test, and npm package-content checks. It has no schedule, build matrix, or full
Clash Verge client build. Real-desktop Adapter acceptance remains an explicit
local maintainer step.

## Version Compatibility

- Test against specific Verge Rev versions
- Update `TESTED_VERSIONS` in `verge-detector.ts` when CI covers new versions
- Unknown versions default to read-only

## License

MIT
