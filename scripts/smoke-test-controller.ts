/**
 * API Smoke Test Script
 *
 * Per v2.3.1 §17.1: validate all Mihomo controller endpoints before
 * building v0.1 tools on top of them.
 *
 * Run: npm run smoke-test
 * Output: API-SMOKE-TEST.json
 */

import { writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { redactString } from '../src/redaction.js';
import { readResponseTextLimited } from '../src/http-response.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SECRET = process.env.CLASH_CONTROLLER_SECRET!;
const BASE = (process.env.CLASH_CONTROLLER_URL ?? 'http://127.0.0.1:9097').replace(/\/$/, '');
const SOCKET = process.env.CLASH_CONTROLLER_SOCKET;

if (!SECRET) {
  console.error('CLASH_CONTROLLER_SECRET is required. Set it via the process environment.');
  process.exit(1);
}

interface EndpointResult {
  endpoint: string;
  method: string;
  url: string;
  status: 'pass' | 'fail' | 'unverified' | 'skipped';
  httpStatus?: number;
  responseTimeMs?: number;
  error?: string;
  summary?: string;
}

const results: EndpointResult[] = [];

function safeText(value: unknown): string {
  const text = value instanceof Error ? value.message : String(value);
  return redactString(text.split(SECRET).join('***'));
}

async function testEndpoint(
  name: string,
  method: string,
  path: string,
  summarize?: (data: unknown) => string
): Promise<void> {
  const url = `${BASE}${path}`;
  const reportUrl = name === 'delay_test' ? '/proxies/:name/delay' : url;
  const start = Date.now();
  const isStreaming = path === '/memory' || path === '/traffic' || path === '/logs';
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(url, {
      method,
      headers: { Authorization: `Bearer ${SECRET}`, Accept: 'application/json' },
      signal: controller.signal,
    });
    const elapsed = Date.now() - start;

    let text: string;
    if (isStreaming) {
      // Read first chunk only, then abort the stream
      const reader = res.body?.getReader();
      if (reader) {
        const { value } = await reader.read();
        text = value ? new TextDecoder().decode(value) : '';
        controller.abort();
      } else {
        text = '';
      }
    } else {
      text = await readResponseTextLimited(res, 16 * 1024 * 1024, 'Controller response');
    }
    if (!res.ok) {
      results.push({
        endpoint: name,
        method,
        url: reportUrl,
        status: 'fail',
        httpStatus: res.status,
        responseTimeMs: elapsed,
        error: `Mihomo controller returned HTTP ${res.status}`,
      });
      return;
    }

    let summary: string | undefined;
    if (isStreaming) {
      summary = `(streaming, first ${text.length} bytes OK)`;
    } else if (summarize) {
      try {
        summary = summarize(JSON.parse(text));
      } catch {
        summary = `(non-JSON response, ${text.length} bytes)`;
      }
    }

    results.push({
      endpoint: name,
      method,
      url: reportUrl,
      status: 'pass',
      httpStatus: res.status,
      responseTimeMs: elapsed,
      summary,
    });
  } catch (err) {
    const elapsed = Date.now() - start;
    results.push({
      endpoint: name,
      method,
      url: reportUrl,
      status: 'fail',
      responseTimeMs: elapsed,
      error: safeText(err),
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function testDelayEndpoint(): Promise<void> {
  // First, find a proxy to test
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(`${BASE}/proxies`, {
      headers: { Authorization: `Bearer ${SECRET}` },
      signal: controller.signal,
    });
    const text = await readResponseTextLimited(res, 16 * 1024 * 1024, 'Controller response');
    const data = JSON.parse(text) as { proxies: Record<string, { type: string }> };
    let testProxy: string | null = null;
    for (const [name, p] of Object.entries(data.proxies)) {
      if (!['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Direct', 'Reject', 'Compatible', 'Pass'].includes(p.type)) {
        testProxy = name;
        break;
      }
    }
    if (!testProxy) {
      results.push({
        endpoint: 'delay_test',
        method: 'GET',
        url: '/proxies/:name/delay',
        status: 'skipped',
        error: 'No testable proxy found',
      });
      return;
    }
    // testEndpoint enforces an independent 5-second client deadline.
    await testEndpoint(
      'delay_test',
      'GET',
      `/proxies/${encodeURIComponent(testProxy)}/delay?url=https://www.gstatic.com/generate_204&timeout=5000`,
      (data) => JSON.stringify(data)
    );
  } catch (err) {
    results.push({
      endpoint: 'delay_test',
      method: 'GET',
      url: '/proxies/:name/delay',
      status: 'fail',
      error: safeText(err),
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function main(): Promise<void> {
  console.log('=== Clash Control MCP - API Smoke Test ===\n');
  console.log(`Controller: ${BASE}`);
  console.log(`Socket: ${SOCKET ?? '(not configured)'}\n`);

  await testEndpoint('version', 'GET', '/version', (d) => `Mihomo ${(d as { version?: string }).version ?? '?'}`);
  await testEndpoint('configs', 'GET', '/configs', (d) => {
    const c = d as Record<string, unknown>;
    return `mode=${c.mode}, mixed-port=${c['mixed-port']}, tun=${typeof c.tun === 'object' ? 'yes' : 'no'}`;
  });
  await testEndpoint('proxies', 'GET', '/proxies', (d) => {
    const p = (d as { proxies: Record<string, unknown> }).proxies;
    return `${Object.keys(p).length} proxies`;
  });
  await testEndpoint('providers_proxies', 'GET', '/providers/proxies', (d) => {
    const p = (d as { providers: Record<string, unknown> }).providers;
    return `${Object.keys(p).length} proxy providers`;
  });
  await testEndpoint('providers_rules', 'GET', '/providers/rules', (d) => {
    const p = (d as { providers: Record<string, unknown> }).providers;
    return `${Object.keys(p).length} rule providers`;
  });
  await testEndpoint('connections', 'GET', '/connections', (d) => {
    const c = d as { connections: unknown[]; downloadTotal: number; uploadTotal: number };
    return `${c.connections.length} connections, up=${c.uploadTotal}, down=${c.downloadTotal}`;
  });
  await testEndpoint('rules', 'GET', '/rules', (d) => {
    const r = (d as { rules: unknown[] }).rules;
    return `${r.length} rules`;
  });
  // /memory is a streaming SSE endpoint - skip JSON parsing, just check connectivity
  await testEndpoint('memory', 'GET', '/memory');
  await testDelayEndpoint();

  // Reload endpoint: NOT tested because triggering PUT /configs?force=true causes
  // a real config reload that may disrupt current connections. We cannot verify
  // it without side effects, so it stays unverified.
  results.push({
    endpoint: 'reload_configs',
    method: 'PUT',
    url: '/configs?force=true',
    status: 'unverified',
    summary: 'Not tested: a side-effect-free probe is unavailable. PUT /configs?force=true triggers a real reload.',
  });

  // Print results
  let pass = 0;
  let fail = 0;
  let unverified = 0;
  let skipped = 0;
  for (const r of results) {
    let icon = '❓';
    if (r.status === 'pass') icon = '✅';
    else if (r.status === 'fail') icon = '❌';
    else if (r.status === 'skipped') icon = '⏭️';
    const time = r.responseTimeMs ? `${r.responseTimeMs}ms` : '';
    console.log(`${icon} ${r.endpoint.padEnd(20)} ${r.method.padEnd(5)} ${r.httpStatus ?? ''} ${time}`);
    if (r.summary) console.log(`   ${r.summary}`);
    if (r.error) console.log(`   ERROR: ${r.error}`);
    if (r.status === 'pass') pass++;
    else if (r.status === 'fail') fail++;
    else if (r.status === 'unverified') unverified++;
    else if (r.status === 'skipped') skipped++;
  }

  console.log(`\n${pass} passed, ${fail} failed, ${unverified} unverified, ${skipped} skipped out of ${results.length} endpoints\n`);

  // Write JSON output
  const outputPath = resolve(__dirname, '..', '..', 'API-SMOKE-TEST.json');
  writeFileSync(outputPath, JSON.stringify({ timestamp: new Date().toISOString(), controller: BASE, results }, null, 2));
  console.log(`Results written to: ${outputPath}`);

  // Exit 0 if no failures (unverified is OK - it's honest)
  process.exit(fail > 0 ? 1 : 0);
}

main();
