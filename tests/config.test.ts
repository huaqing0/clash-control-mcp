import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/adapter-credentials.js', () => ({
  resolveAdapterConfig: () => null,
}));

import { loadConfig } from '../src/config.js';

const ORIGINAL_ENV = { ...process.env };

afterEach(() => {
  process.env = { ...ORIGINAL_ENV };
});

describe('loadConfig', () => {
  it('strictly parses the Controller timeout', () => {
    process.env.CLASH_CONTROLLER_SECRET = 'test-secret';
    process.env.CLASH_REQUEST_TIMEOUT_MS = '12000';
    expect(loadConfig().requestTimeoutMs).toBe(12_000);

    process.env.CLASH_REQUEST_TIMEOUT_MS = '12junk';
    expect(() => loadConfig()).toThrow(/CLASH_REQUEST_TIMEOUT_MS/);

    process.env.CLASH_REQUEST_TIMEOUT_MS = 'not-a-number';
    expect(() => loadConfig()).toThrow(/CLASH_REQUEST_TIMEOUT_MS/);
  });

  it('rejects unsafe Controller URL shapes without forbidding explicit remote origins', () => {
    process.env.CLASH_CONTROLLER_SECRET = 'test-secret';
    process.env.CLASH_CONTROLLER_URL = 'https://controller.example.invalid';
    expect(loadConfig().controllerUrl).toBe('https://controller.example.invalid');

    process.env.CLASH_CONTROLLER_URL = 'https://user:pass@controller.example.invalid';
    expect(() => loadConfig()).toThrow(/without credentials/);

    process.env.CLASH_CONTROLLER_URL = 'https://controller.example.invalid/private?token=value';
    expect(() => loadConfig()).toThrow(/without credentials/);
  });
});
