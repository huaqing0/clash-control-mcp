/**
 * ClashControlConfig — MCP Server 启动配置
 *
 * Secret 只通过环境变量或凭据文件提供，绝不写入源码、日志或返回值。
 * v0.5-D.2: Adapter Token 优先从凭据文件读取，环境变量作为向后兼容。
 */

import { resolveAdapterConfig } from './adapter-credentials.js';

export interface ClashControlConfig {
  controllerUrl: string;
  controllerSecret: string;
  controllerSocket?: string;
  requestTimeoutMs: number;
  vergeAdapter?: {
    url: string;
    token: string;
    timeoutMs: number;
    protocolVersion?: string;
  };
  payload: {
    defaultLimit: number;
    maxLimit: number;
    summarizeByDefault: boolean;
  };
}

const DEFAULT_CONFIG = {
  controllerUrl: 'http://127.0.0.1:9097',
  requestTimeoutMs: 5000,
  payload: {
    defaultLimit: 50,
    maxLimit: 200,
    summarizeByDefault: true,
  },
};

/**
 * Load config from environment variables and credentials file.
 * Fails fast if secret is missing — the MCP cannot function without it.
 *
 * v0.5-D.2: Adapter 配置优先从凭据文件读取（CLASH_VERGE_ADAPTER_TOKEN_FILE
 * 或默认路径），回退到环境变量 CLASH_VERGE_ADAPTER_TOKEN。
 */
export function loadConfig(): ClashControlConfig {
  const controllerUrl = process.env.CLASH_CONTROLLER_URL ?? DEFAULT_CONFIG.controllerUrl;
  const controllerSecret = process.env.CLASH_CONTROLLER_SECRET;

  if (!controllerSecret) {
    throw new Error(
      'CLASH_CONTROLLER_SECRET is required. Set it via environment variable or .env file. ' +
        'See .env.example for details.'
    );
  }

  const controllerSocket = process.env.CLASH_CONTROLLER_SOCKET;
  const requestTimeoutMs = process.env.CLASH_REQUEST_TIMEOUT_MS
    ? parseInt(process.env.CLASH_REQUEST_TIMEOUT_MS, 10)
    : DEFAULT_CONFIG.requestTimeoutMs;

  // v0.5-D.2: Adapter 配置优先凭据文件，回退环境变量
  const adapterConfig = resolveAdapterConfig();

  return {
    controllerUrl,
    controllerSecret,
    controllerSocket,
    requestTimeoutMs,
    vergeAdapter: adapterConfig ?? undefined,
    payload: DEFAULT_CONFIG.payload,
  };
}
