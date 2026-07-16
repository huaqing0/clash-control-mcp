import { join } from 'node:path';
import { ClashControlMcpError, ErrorCode } from '../errors.js';
import type { VergeAdapterClient } from '../verge-adapter-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';

export interface AutoCloseConnectionParams {
  value: boolean;
  confirmed: boolean;
}

export interface AutoCloseConnectionResult {
  setting: 'auto_close_connection';
  status: 'COMMITTED' | 'BLOCKED';
  toolVerificationLevel: 'REAL_ENV_PASSED' | 'BLOCKED_BY_CAPABILITY_GATE';
  owner: 'verge_app';
  targetFile: string;
  previous?: boolean;
  desiredState: boolean;
  memoryState?: boolean;
  persistedState?: boolean;
  guiRefreshEmitted?: boolean;
  verified: boolean;
  error?: { code: string; message: string };
}

export async function setAutoCloseConnection(
  detection: VergeDetectionResult,
  params: AutoCloseConnectionParams,
  adapter: Pick<VergeAdapterClient, 'setAutoCloseConnection'> | null,
): Promise<AutoCloseConnectionResult> {
  if (typeof params.value !== 'boolean') {
    throw new ClashControlMcpError(
      ErrorCode.CONFIG_SCHEMA_ERROR,
      'auto_close_connection must be a boolean',
      false,
    );
  }
  if (params.confirmed !== true) {
    throw new ClashControlMcpError(
      ErrorCode.APPROVAL_REQUIRED,
      'Changing auto_close_connection requires confirmation. Set confirmed=true to proceed.',
      true,
    );
  }
  const targetFile = join(detection.configRoot ?? '', 'verge.yaml');
  if (!adapter) {
    return {
      setting: 'auto_close_connection',
      status: 'BLOCKED',
      toolVerificationLevel: 'BLOCKED_BY_CAPABILITY_GATE',
      owner: 'verge_app',
      targetFile,
      desiredState: params.value,
      verified: false,
      error: {
        code: ErrorCode.OPERATION_NOT_ALLOWED,
        message: 'A verified Clash Verge Adapter with settings.auto-close-connection is required.',
      },
    };
  }

  const result = await adapter.setAutoCloseConnection(params.value);
  const verified = result.ok === true
    && result.verified === true
    && result.memoryState === params.value
    && result.persistedState === params.value;
  if (!verified) {
    throw new ClashControlMcpError(
      ErrorCode.TRANSACTION_FAILED,
      'Clash Verge did not verify auto_close_connection in memory and verge.yaml.',
      true,
    );
  }
  return {
    setting: 'auto_close_connection',
    status: 'COMMITTED',
    toolVerificationLevel: 'REAL_ENV_PASSED',
    owner: 'verge_app',
    targetFile,
    previous: result.previous,
    desiredState: params.value,
    memoryState: result.memoryState,
    persistedState: result.persistedState,
    guiRefreshEmitted: result.guiRefreshEmitted,
    verified: true,
  };
}
