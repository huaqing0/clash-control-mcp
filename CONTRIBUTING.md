# Contributing

## Development Setup

```bash
git clone https://github.com/huaqing0/clash-control-mcp.git
cd clash-control-mcp
npm install
npm run build
npm test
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
- Secret only from environment variables
- See [SECURITY.md](SECURITY.md)

## Testing

- Write unit tests for all new modules
- Use vitest (`npm test`)
- Mock Mihomo API in tests (never depend on live proxy for CI)
- Redact all fixture data before committing

## GitHub Actions policy

The repository workflow is manual-only. It runs one standard Linux validation
job and does not schedule builds, create platform installers, or run a build
matrix. Platform-specific and real-desktop acceptance remains an explicit local
maintainer step.

## Version Compatibility

- Test against specific Verge Rev versions
- Update `TESTED_VERSIONS` in `verge-detector.ts` when CI covers new versions
- Unknown versions default to read-only

## License

MIT
