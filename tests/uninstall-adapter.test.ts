import { describe, expect, it, vi } from 'vitest';
import { verifyRestoredOfficialEnvironment } from '../scripts/uninstall-adapter.mjs';

const targetApp = '/Applications/Clash Verge.app';
const expectedAppHash = 'a'.repeat(64);
const expectedProfileUid = 'profile-a';
const controller = { controllerUrl: 'http://127.0.0.1:9097', controllerSecret: 'private' };

function passingChecks() {
  return {
    inspectApp: vi.fn(async () => ({
      detected: true,
      appPath: targetApp,
      isAdapterBuild: false,
      supported: true,
      running: true,
      bundleHash: expectedAppHash,
    })),
    readProfile: vi.fn(async () => ({ verified: true, uid: expectedProfileUid })),
    verifyController: vi.fn(async () => true),
    verifyNetwork: vi.fn(async () => true),
  };
}

describe('uninstall official App verification', () => {
  it('accepts only after App identity, Profile, Controller and network checks pass', async () => {
    const checks = passingChecks();
    await expect(verifyRestoredOfficialEnvironment({
      targetApp,
      expectedAppHash,
      expectedProfileUid,
      controller,
      timeoutMs: 50,
      checks,
    })).resolves.toBe(true);
    expect(checks.inspectApp).toHaveBeenCalledTimes(2);
    expect(checks.readProfile).toHaveBeenCalledOnce();
    expect(checks.verifyController).toHaveBeenCalledWith(controller);
    expect(checks.verifyNetwork).toHaveBeenCalledWith(controller);
  });

  it('does not accept an Adapter build as a restored official App', async () => {
    const checks = passingChecks();
    checks.inspectApp.mockResolvedValue({
      detected: true,
      appPath: targetApp,
      isAdapterBuild: true,
      supported: true,
      running: true,
      bundleHash: expectedAppHash,
    });
    await expect(verifyRestoredOfficialEnvironment({
      targetApp,
      expectedAppHash,
      expectedProfileUid,
      controller,
      timeoutMs: 1,
      checks,
    })).rejects.toThrow(/official Clash Verge/);
  });

  it('does not commit when the Profile or network state cannot be verified', async () => {
    const checks = passingChecks();
    checks.verifyNetwork.mockResolvedValue(false);
    await expect(verifyRestoredOfficialEnvironment({
      targetApp,
      expectedAppHash,
      expectedProfileUid,
      controller,
      timeoutMs: 1,
      checks,
    })).rejects.toThrow(/network probe failed/);
  });

  it('does not accept when the restored official App process is not running', async () => {
    const checks = passingChecks();
    checks.inspectApp.mockResolvedValue({
      detected: true,
      appPath: targetApp,
      isAdapterBuild: false,
      supported: true,
      running: false,
      bundleHash: expectedAppHash,
    });
    await expect(verifyRestoredOfficialEnvironment({
      targetApp,
      expectedAppHash,
      expectedProfileUid,
      controller,
      timeoutMs: 1,
      checks,
    })).rejects.toThrow(/official Clash Verge/);
    expect(checks.verifyController).not.toHaveBeenCalled();
  });
});
