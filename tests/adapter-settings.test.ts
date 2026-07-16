import { describe, expect, it } from 'vitest';
import { setAutoCloseConnection } from '../src/tools/adapter-settings.js';
import type { VergeDetectionResult } from '../src/verge-detector.js';

const detection = {
  configRoot: '/tmp/clash-verge',
} as VergeDetectionResult;

describe('Adapter-backed Verge settings', () => {
  it('requires light confirmation for auto-close connection', async () => {
    await expect(setAutoCloseConnection(detection, { value: true, confirmed: false }, null))
      .rejects.toMatchObject({ code: 'APPROVAL_REQUIRED' });
  });

  it('fails closed without the verified Adapter capability', async () => {
    await expect(setAutoCloseConnection(detection, { value: true, confirmed: true }, null))
      .resolves.toMatchObject({ status: 'BLOCKED', verified: false });
  });

  it('commits only after Verge memory and persistence are verified', async () => {
    const adapter = {
      setAutoCloseConnection: async (value: boolean) => ({
        ok: true,
        setting: 'auto-close-connection',
        previous: false,
        desiredState: value,
        memoryState: value,
        persistedState: value,
        guiRefreshEmitted: true,
        verified: true,
      }),
    };
    await expect(setAutoCloseConnection(detection, { value: true, confirmed: true }, adapter))
      .resolves.toMatchObject({
        status: 'COMMITTED',
        memoryState: true,
        persistedState: true,
        guiRefreshEmitted: true,
        verified: true,
      });
  });
});
