/**
 * 探针预算管理器 — 所有网络探针必须通过预算管理器执行。
 *
 * Per v2.3.1 §6 v1.0 通用证据模型：
 *   所有网络探针必须有总预算、单项超时、并发上限、响应大小上限和取消路径。
 *   默认使用预定义安全目标；任意 URL 探测继续禁止。
 *
 * v1.0 整改 P0-1：
 *   - 大响应体到达上限后停止继续读取但不报错，仍按状态码判断成功
 *   - 重定向 host 只允许严格相等或合法子域名匹配，删除 includes()
 *   - DNS 探针增加 per-item timeout 和取消信号
 *   - 增加传输路径证据字段（transportPath），无法证明路径时返回限制
 */

import type { ProbeBudget, ProbeResult, ProbeErrorType, ProbeTransportPath } from './types.js';
import { redactString } from '../redaction.js';
import { request } from 'node:https';
import { request as httpRequest } from 'node:http';
import { Resolver } from 'node:dns/promises';

/** 探针传输路径证据 — 报告中必须明确给出 */
export type TransportPath = ProbeTransportPath;

/** 服务探针的扩展结果：携带状态码与重定向目标以便调用方逐层分类失败位置 */
export interface ServiceProbeResult extends ProbeResult {
  /** HTTP 状态码（若收到 HTTP 响应） */
  statusCode?: number;
  /** 重定向 Location 头（脱敏后，仅 host） */
  redirectLocation?: string;
  /** 传输路径证据（v1.0 整改 P0-1） */
  transportPath?: TransportPath;
}

/** 创建探针预算管理器 */
export function createProbeBudget(opts?: {
  totalBudgetMs?: number;
  perItemTimeoutMs?: number;
  maxConcurrency?: number;
  maxResponseBytes?: number;
  /** Mihomo 代理端口（用于显式走代理探针和路径推断） */
  mihomoProxyPort?: number;
  /** 系统代理是否启用（用于路径推断） */
  systemProxyEnabled?: boolean;
  /** TUN 是否启用（用于路径推断） */
  tunEnabled?: boolean;
}): ProbeBudget & {
  executeHttpProbe: (target: string, label: string) => Promise<ProbeResult>;
  executeDnsProbe: (domain: string, label: string, qtype?: 'A' | 'AAAA', sampleIndex?: number) => Promise<ProbeResult>;
  executeTcpProbe: (host: string, port: number, label: string) => Promise<ProbeResult>;
  executeServiceHttpProbe: (
    target: string,
    label: string,
    serviceOpts: {
      method: 'GET' | 'HEAD';
      successStatusCodes: number[];
      allowRedirectTo?: string[];
      timeoutMs?: number;
      maxResponseBytes?: number;
    },
  ) => Promise<ServiceProbeResult>;
  isExhausted: () => boolean;
  cancel: (reason: string) => void;
} {
  const totalBudgetMs = opts?.totalBudgetMs ?? 30_000;
  const perItemTimeoutMs = opts?.perItemTimeoutMs ?? 5_000;
  const maxConcurrency = opts?.maxConcurrency ?? 4;
  const maxResponseBytes = opts?.maxResponseBytes ?? 1024;
  const mihomoProxyPort = opts?.mihomoProxyPort;
  const systemProxyEnabled = opts?.systemProxyEnabled ?? false;
  const tunEnabled = opts?.tunEnabled ?? false;

  // v1.0 整改 P1-1: schema/runtime 双重边界校验，防止负数、NaN、过大值
  const MAX_TOTAL_BUDGET_MS = 300_000; // 5 分钟上限
  const MAX_PER_ITEM_TIMEOUT_MS = 60_000; // 1 分钟单项超时上限
  const MAX_CONCURRENCY = 16;
  const MAX_RESPONSE_BYTES = 1_048_576; // 1MB 响应上限

  function validatePositiveFinite(value: number, name: string, max: number, defaultVal: number): number {
    if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0 || value > max) {
      return defaultVal;
    }
    return value;
  }

  // v1.0 整改 P1-1: totalBudgetMs 允许 0（表示已耗尽），但不允许负数/NaN/过大
  function validateNonNegativeFinite(value: number, name: string, max: number, defaultVal: number): number {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > max) {
      return defaultVal;
    }
    return value;
  }

  const safeTotalBudgetMs = validateNonNegativeFinite(totalBudgetMs, 'totalBudgetMs', MAX_TOTAL_BUDGET_MS, 30_000);
  const safePerItemTimeoutMs = validatePositiveFinite(perItemTimeoutMs, 'perItemTimeoutMs', MAX_PER_ITEM_TIMEOUT_MS, 5_000);
  const safeMaxResponseBytes = validatePositiveFinite(maxResponseBytes, 'maxResponseBytes', MAX_RESPONSE_BYTES, 1024);
  const safeMaxConcurrency = (typeof maxConcurrency === 'number' && Number.isInteger(maxConcurrency) && maxConcurrency > 0 && maxConcurrency <= MAX_CONCURRENCY)
    ? maxConcurrency
    : 4;

  const state: ProbeBudget = {
    totalBudgetMs: safeTotalBudgetMs,
    perItemTimeoutMs: safePerItemTimeoutMs,
    maxConcurrency: safeMaxConcurrency,
    maxResponseBytes: safeMaxResponseBytes,
    remainingMs: safeTotalBudgetMs,
    probesExecuted: 0,
    cancelled: false,
  };

  let activeCount = 0;
  const activeCancellers = new Set<() => void>();

  function isExhausted(): boolean {
    return state.cancelled || state.remainingMs <= 0;
  }

  function cancel(reason: string): void {
    state.cancelled = true;
    void reason;
    for (const cancelActive of [...activeCancellers]) {
      cancelActive();
    }
  }

  function stoppedError(): Pick<ProbeResult, 'errorType' | 'errorMessage'> {
    return state.cancelled
      ? { errorType: 'CANCELLED', errorMessage: 'Probe cancelled' }
      : { errorType: 'BUDGET_EXHAUSTED', errorMessage: 'Probe budget exhausted' };
  }

  /** 等待并发槽位 */
  async function waitForSlot(): Promise<void> {
    while (activeCount >= safeMaxConcurrency) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      if (isExhausted()) return;
    }
    activeCount++;
  }

  function releaseSlot(): void {
    activeCount--;
  }

  /**
   * 推断探针传输路径（v1.0 整改 P0-1）。
   *
   * Node http/https 请求默认走系统代理或直连。如果没有显式设置 agent 指向 Mihomo，
   * 探针流量可能不经过 Clash。此函数根据已知信息推断路径：
   *   - 显式走 Mihomo 代理端口 → explicit_mihomo_proxy
   *   - 系统代理启用且未显式走 Mihomo → system_proxy
   *   - TUN 启用且无系统代理 → mihomo_tun（TUN 拦截所有流量）
   *   - 以上都不适用 → direct 或 unknown
   *
   * 注意：这是基于配置的推断，不是流量级证据。调用方必须在 limitations 中说明。
   */
  function inferTransportPath(explicitProxyUsed: boolean): TransportPath {
    if (explicitProxyUsed && mihomoProxyPort) return 'explicit_mihomo_proxy';
    if (tunEnabled) return 'mihomo_tun';
    // Node's native http/https client does not honor macOS system proxy
    // settings without an explicit Agent. A configured system proxy is
    // therefore context, not evidence that this socket used it.
    void systemProxyEnabled;
    return 'direct';
  }

  /**
   * 严格匹配重定向 host（v1.0 整改 P0-1）。
   * 只允许严格相等或合法子域名匹配，删除 includes()。
   *   - "evil-example.com" 不匹配 "example.com"
   *   - "sub.example.com" 匹配 "example.com"
   *   - "example.com" 匹配 "example.com"
   */
  function isRedirectAllowed(redirectHost: string, allowedHosts: string[]): boolean {
    return allowedHosts.some((h) => {
      if (redirectHost === h) return true;
      // 合法子域名：redirectHost 必须以 ".h" 结尾
      if (redirectHost.endsWith(`.${h}`)) return true;
      return false;
    });
  }

  /** 执行 HTTP 204 探针（仅预定义安全目标） */
  async function executeHttpProbe(target: string, label: string): Promise<ProbeResult> {
    const id = `probe_http_${label}_${state.probesExecuted}`;
    if (isExhausted()) {
      return {
        id,
        target: redactString(target),
        category: 'http',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        method: 'GET',
        timeoutMs: safePerItemTimeoutMs,
        transportPath: inferTransportPath(false),
      };
    }

    await waitForSlot();
    if (isExhausted()) {
      releaseSlot();
      return {
        id,
        target: redactString(target),
        category: 'http',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        method: 'GET',
        timeoutMs: safePerItemTimeoutMs,
        transportPath: inferTransportPath(false),
      };
    }

    const startTime = Date.now();
    let timeoutHandle: NodeJS.Timeout | null = null;

    try {
      const result = await new Promise<ProbeResult>((resolve) => {
        const url = new URL(target);
        const isHttps = url.protocol === 'https:';
        const reqModule = isHttps ? request : httpRequest;

        const req = reqModule(url, {
          method: 'GET',
          timeout: safePerItemTimeoutMs,
          headers: { 'User-Agent': 'clash-control-mcp/1.0-diagnostic' },
        }, (res) => {
          // 读取响应体，但限制大小。
          // v1.0 整改 P0-1: 到达上限后停止继续读取但不报错，
          // 仍按状态码判断成功（204 响应不需要正文）。
          let bodyBytes = 0;
          let truncated = false;
          res.on('data', (chunk: Buffer) => {
            bodyBytes += chunk.length;
            if (bodyBytes > safeMaxResponseBytes) {
              truncated = true;
              // 停止读取更多数据，但不 destroy 连接（避免触发 error）
              res.removeAllListeners('data');
              res.resume(); // drain remaining data without buffering
            }
          });
          res.on('end', () => {
            const durationMs = Date.now() - startTime;
            const success = res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 300;
            resolve({
              id,
              target: redactString(target),
              category: 'http',
              success,
              durationMs,
              samples: 1,
              resultSummary: `HTTP ${res.statusCode ?? 'unknown'}${truncated ? ' (body truncated)' : ''}`,
              errorType: success ? undefined : 'HTTP_NOT_MATCHED',
              errorMessage: success ? undefined : `Unexpected status: ${res.statusCode}`,
            });
          });
          res.on('error', (err) => {
            // 只在真正网络错误时报错，截断不再触发此回调
            const durationMs = Date.now() - startTime;
            resolve({
              id,
              target: redactString(target),
              category: 'http',
              success: false,
              durationMs,
              samples: 1,
              errorType: 'HTTP_NOT_MATCHED',
              errorMessage: redactString(err.message),
            });
          });
        });
        const cancelRequest = () => req.destroy(new Error('Probe cancelled'));
        activeCancellers.add(cancelRequest);
        req.once('close', () => activeCancellers.delete(cancelRequest));

        req.on('timeout', () => {
          req.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType: 'TIMEOUT',
            errorMessage: `Request timed out after ${safePerItemTimeoutMs}ms`,
          });
        });

        req.on('error', (err) => {
          const durationMs = Date.now() - startTime;
          // v1.0 整改 P1-2: 按错误码分类，不使用模糊 REQUEST_ERROR 兜底
          const code = (err as NodeJS.ErrnoException).code;
          let errorType: ProbeErrorType = state.cancelled ? 'CANCELLED' : 'TCP_FAILURE';
          if (state.cancelled) {
            errorType = 'CANCELLED';
          } else if (code === 'ENOTFOUND') {
            errorType = 'DNS_FAILURE';
          } else if (code === 'ETIMEDOUT') {
            errorType = 'TIMEOUT';
          } else if (code === 'EPROTO' || code === 'ECONNRESET' || code === 'EDEPTHZERO' || code?.startsWith('SSL') || code?.startsWith('ERR_TLS')) {
            errorType = 'TLS_FAILURE';
          } else if (code === 'ECONNREFUSED' || code === 'EPIPE' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH') {
            errorType = 'TCP_FAILURE';
          }
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType,
            errorMessage: redactString(err.message),
          });
        });

        timeoutHandle = setTimeout(() => {
          req.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType: 'TIMEOUT',
            errorMessage: `Budget deadline exceeded`,
          });
        }, Math.min(safePerItemTimeoutMs, state.remainingMs));

        req.end();
      });

      const elapsed = Date.now() - startTime;
      state.remainingMs -= elapsed;
      state.probesExecuted++;
      return {
        ...result,
        identityLabel: label,
        method: 'GET',
        timeoutMs: safePerItemTimeoutMs,
        transportPath: inferTransportPath(false),
      };
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      releaseSlot();
    }
  }

  /** 执行 DNS 解析探针 */
  async function executeDnsProbe(
    domain: string,
    label: string,
    qtype: 'A' | 'AAAA' = 'A',
    sampleIndex: number = 1,
  ): Promise<ProbeResult> {
    const id = `probe_dns_${label}_${state.probesExecuted}`;
    if (isExhausted()) {
      return {
        id,
        target: domain,
        category: 'dns',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        qtype,
        sampleIndex,
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    }

    await waitForSlot();
    if (isExhausted()) {
      releaseSlot();
      return {
        id,
        target: domain,
        category: 'dns',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        qtype,
        sampleIndex,
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    }

    const startTime = Date.now();
    // v1.0 整改 P0-1: DNS 探针必须有 per-item timeout 和取消信号
    // dnsPromises.Resolver 没有 setTimeout 方法，使用 Promise.race + resolver.cancel() 实现超时
    const resolver = new Resolver();
    const cancelResolver = () => resolver.cancel();
    activeCancellers.add(cancelResolver);
    const dnsTimeout = Math.min(safePerItemTimeoutMs, state.remainingMs > 0 ? state.remainingMs : safePerItemTimeoutMs);

    let timeoutHandle: NodeJS.Timeout | null = null;
    let timedOut = false;
    try {
      const records = await Promise.race<Promise<string[]>>([
        resolver.resolve(domain, qtype),
        new Promise<string[]>((_, reject) => {
          timeoutHandle = setTimeout(() => {
            timedOut = true;
            resolver.cancel();
            reject(new Error(`DNS query timed out after ${dnsTimeout}ms`));
          }, dnsTimeout);
        }),
      ]);
      if (timeoutHandle) clearTimeout(timeoutHandle);
      const durationMs = Date.now() - startTime;
      state.remainingMs -= durationMs;
      state.probesExecuted++;
      return {
        id,
        target: domain,
        category: 'dns',
        success: true,
        durationMs,
        samples: 1,
        resultSummary: `${qtype} records: ${records.length > 0 ? records[0] : 'empty'}`,
        qtype,
        sampleIndex,
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    } catch (err) {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      const durationMs = Date.now() - startTime;
      state.remainingMs -= durationMs;
      state.probesExecuted++;
      const errMsg = err instanceof Error ? err.message : String(err);
      const code = (err as NodeJS.ErrnoException).code;

      // v1.0 整改 P1-2: 区分超时、取消和解析失败，使用 ProbeErrorType 互斥枚举
      let errorType: ProbeErrorType = 'DNS_FAILURE';
      if (timedOut) {
        errorType = 'TIMEOUT';
      } else if (state.cancelled) {
        errorType = 'CANCELLED';
      } else if (code === 'ENOTFOUND') {
        errorType = 'DNS_FAILURE';
      } else if (code === 'ETIMEOUT' || errMsg.includes('timeout')) {
        errorType = 'TIMEOUT';
      }

      return {
        id,
        target: domain,
        category: 'dns',
        success: false,
        durationMs,
        samples: 1,
        errorType,
        errorMessage: redactString(errMsg),
        qtype,
        sampleIndex,
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    } finally {
      activeCancellers.delete(cancelResolver);
      releaseSlot();
    }
  }

  /** 执行 TCP 端口探针 */
  async function executeTcpProbe(host: string, port: number, label: string): Promise<ProbeResult> {
    const id = `probe_tcp_${label}_${state.probesExecuted}`;
    if (isExhausted()) {
      return {
        id,
        target: `${host}:${port}`,
        category: 'tcp',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    }

    await waitForSlot();
    if (isExhausted()) {
      releaseSlot();
      return {
        id,
        target: `${host}:${port}`,
        category: 'tcp',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        timeoutMs: safePerItemTimeoutMs,
      };
    }

    const startTime = Date.now();
    const { createConnection } = await import('node:net');

    try {
      const result = await new Promise<ProbeResult>((resolve) => {
        const socket = createConnection({ host, port });
        const cancelSocket = () => socket.destroy(new Error('Probe cancelled'));
        activeCancellers.add(cancelSocket);
        socket.once('close', () => activeCancellers.delete(cancelSocket));
        const timeout = setTimeout(() => {
          socket.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: `${host}:${port}`,
            category: 'tcp',
            success: false,
            durationMs,
            samples: 1,
            errorType: 'TIMEOUT',
            errorMessage: `TCP connect timed out after ${safePerItemTimeoutMs}ms`,
          });
        }, safePerItemTimeoutMs);

        socket.on('connect', () => {
          clearTimeout(timeout);
          socket.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: `${host}:${port}`,
            category: 'tcp',
            success: true,
            durationMs,
            samples: 1,
            resultSummary: 'connected',
          });
        });

        socket.on('error', (err) => {
          clearTimeout(timeout);
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: `${host}:${port}`,
            category: 'tcp',
            success: false,
            durationMs,
            samples: 1,
            errorType: state.cancelled ? 'CANCELLED' : 'TCP_FAILURE',
            errorMessage: redactString(err.message),
          });
        });
      });

      const elapsed = Date.now() - startTime;
      state.remainingMs -= elapsed;
      state.probesExecuted++;
      return { ...result, identityLabel: label, timeoutMs: safePerItemTimeoutMs };
    } finally {
      releaseSlot();
    }
  }

  /**
   * 执行服务探针 — 按 Service Manifest 的成功条件评估，不沿用 2xx 通用规则。
   *
   * Per v2.3.1 §6 v1.0-C：
   *   - 登录失败、区域限制、HTTP 401/403、DRM 状态不判定为网络故障
   *   - 区分 DNS、TCP、TLS、HTTP、规则匹配、代理组选择和节点质量逐层报告
   *
   * 此方法返回扩展的 ServiceProbeResult（含 statusCode/redirectLocation），
   * 以便调用方根据 manifest 的 allowRedirectTo 判断重定向是否可接受，
   * 并根据 errorType 分类失败层（DNS/TCP/TLS/timeout）。
   */
  async function executeServiceHttpProbe(
    target: string,
    label: string,
    serviceOpts: {
      method: 'GET' | 'HEAD';
      successStatusCodes: number[];
      allowRedirectTo?: string[];
      timeoutMs?: number;
      maxResponseBytes?: number;
    },
  ): Promise<ServiceProbeResult> {
    const id = `probe_service_${label}_${state.probesExecuted}`;
    if (isExhausted()) {
      return {
        id,
        target: redactString(target),
        category: 'http',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        method: serviceOpts.method,
        timeoutMs: validatePositiveFinite(
          serviceOpts.timeoutMs ?? safePerItemTimeoutMs,
          'serviceOpts.timeoutMs',
          MAX_PER_ITEM_TIMEOUT_MS,
          safePerItemTimeoutMs,
        ),
        transportPath: inferTransportPath(false),
      };
    }

    await waitForSlot();
    if (isExhausted()) {
      releaseSlot();
      return {
        id,
        target: redactString(target),
        category: 'http',
        success: false,
        durationMs: 0,
        samples: 0,
        ...stoppedError(),
        identityLabel: label,
        method: serviceOpts.method,
        timeoutMs: validatePositiveFinite(
          serviceOpts.timeoutMs ?? safePerItemTimeoutMs,
          'serviceOpts.timeoutMs',
          MAX_PER_ITEM_TIMEOUT_MS,
          safePerItemTimeoutMs,
        ),
        transportPath: inferTransportPath(false),
      };
    }

    const itemTimeout = validatePositiveFinite(
      serviceOpts.timeoutMs ?? safePerItemTimeoutMs,
      'serviceOpts.timeoutMs',
      MAX_PER_ITEM_TIMEOUT_MS,
      safePerItemTimeoutMs,
    );
    const itemMaxBytes = validatePositiveFinite(
      serviceOpts.maxResponseBytes ?? safeMaxResponseBytes,
      'serviceOpts.maxResponseBytes',
      MAX_RESPONSE_BYTES,
      safeMaxResponseBytes,
    );
    const startTime = Date.now();
    let timeoutHandle: NodeJS.Timeout | null = null;

    try {
      const result = await new Promise<ServiceProbeResult>((resolve) => {
        const url = new URL(target);
        const isHttps = url.protocol === 'https:';
        const reqModule = isHttps ? request : httpRequest;

        const req = reqModule(url, {
          method: serviceOpts.method,
          timeout: itemTimeout,
          headers: { 'User-Agent': 'clash-control-mcp/1.0-service-probe' },
        }, (res) => {
          // v1.0 整改 P0-1: 到达上限后停止继续读取但不报错，
          // 仍按状态码和 manifest 成功条件判断。
          let bodyBytes = 0;
          let truncated = false;
          res.on('data', (chunk: Buffer) => {
            bodyBytes += chunk.length;
            if (bodyBytes > itemMaxBytes) {
              truncated = true;
              // 停止读取更多数据，但不 destroy 连接（避免触发 error）
              res.removeAllListeners('data');
              res.resume(); // drain remaining data without buffering
            }
          });
          res.on('end', () => {
            const durationMs = Date.now() - startTime;
            const statusCode = res.statusCode ?? 0;
            // 检查 Location 头（用于重定向判断）
            const locationHeader = res.headers['location'] as string | undefined;
            let redirectLocation: string | undefined;
            if (locationHeader) {
              try {
                const locUrl = new URL(locationHeader, target);
                redirectLocation = locUrl.host; // 仅保留 host，脱敏路径
              } catch {
                redirectLocation = redactString(locationHeader);
              }
            }

            // 按 manifest 成功条件评估
            const statusMatched = serviceOpts.successStatusCodes.includes(statusCode);
            // v1.0 整改 P0-1: 重定向 host 严格匹配，删除 includes()
            let redirectAllowed = true;
            if (statusCode >= 300 && statusCode < 400 && redirectLocation) {
              if (serviceOpts.allowRedirectTo && serviceOpts.allowRedirectTo.length > 0) {
                redirectAllowed = isRedirectAllowed(redirectLocation, serviceOpts.allowRedirectTo);
              }
            }
            const success = statusMatched && redirectAllowed;
            const transportPath = inferTransportPath(false);

            resolve({
              id,
              target: redactString(target),
              category: 'http',
              success,
              durationMs,
              samples: 1,
              statusCode,
              redirectLocation,
              transportPath,
              resultSummary: `HTTP ${statusCode}${redirectLocation ? ` -> ${redirectLocation}` : ''}${truncated ? ' (body truncated)' : ''} [${transportPath}]`,
              errorType: success ? undefined : 'HTTP_NOT_MATCHED',
              errorMessage: success ? undefined : `Status ${statusCode} not in [${serviceOpts.successStatusCodes.join(',')}]${!redirectAllowed ? ` or redirect to ${redirectLocation} not allowed` : ''}`,
            });
          });
          res.on('error', (err) => {
            // 只在真正网络错误时报错，截断不再触发此回调
            const durationMs = Date.now() - startTime;
            resolve({
              id,
              target: redactString(target),
              category: 'http',
              success: false,
              durationMs,
              samples: 1,
              errorType: 'HTTP_NOT_MATCHED',
              errorMessage: redactString(err.message),
            });
          });
        });
        const cancelRequest = () => req.destroy(new Error('Probe cancelled'));
        activeCancellers.add(cancelRequest);
        req.once('close', () => activeCancellers.delete(cancelRequest));

        req.on('timeout', () => {
          req.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType: 'TIMEOUT',
            errorMessage: `Request timed out after ${itemTimeout}ms`,
          });
        });

        req.on('error', (err) => {
          const durationMs = Date.now() - startTime;
          // v1.0 整改 P1-2: 根据 error code 分类失败层，不使用模糊兜底
          // 所有连接级错误归类为 TCP_FAILURE（ECONNREFUSED/ECONNRESET/ETIMEDOUT 等）
          let errorType: ProbeErrorType = state.cancelled ? 'CANCELLED' : 'TCP_FAILURE';
          const msg = err.message;
          const code = (err as NodeJS.ErrnoException).code;
          if (state.cancelled) {
            errorType = 'CANCELLED';
          } else if (code === 'ENOTFOUND' || msg.includes('getaddrinfo') || msg.includes('ENOTFOUND')) {
            errorType = 'DNS_FAILURE';
          } else if (code === 'ECONNREFUSED' || msg.includes('ECONNREFUSED')) {
            errorType = 'TCP_FAILURE';
          } else if (code === 'ECONNRESET' || msg.includes('ECONNRESET')) {
            errorType = 'TCP_FAILURE';
          } else if (msg.includes('CERT') || msg.includes('SSL') || msg.includes('TLS') || code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' || code === 'CERT_HAS_EXPIRED') {
            errorType = 'TLS_FAILURE';
          }
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType,
            errorMessage: redactString(msg),
          });
        });

        timeoutHandle = setTimeout(() => {
          req.destroy();
          const durationMs = Date.now() - startTime;
          resolve({
            id,
            target: redactString(target),
            category: 'http',
            success: false,
            durationMs,
            samples: 1,
            errorType: 'TIMEOUT',
            errorMessage: 'Budget deadline exceeded',
          });
        }, Math.min(itemTimeout, state.remainingMs));

        req.end();
      });

      const elapsed = Date.now() - startTime;
      state.remainingMs -= elapsed;
      state.probesExecuted++;
      return {
        ...result,
        identityLabel: label,
        method: serviceOpts.method,
        timeoutMs: itemTimeout,
        transportPath: result.transportPath ?? inferTransportPath(false),
      };
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      releaseSlot();
    }
  }

  // Attach methods directly to the state object so callers see live values
  // for probesExecuted / remainingMs / cancelled. (Returning { ...state, ...methods }
  // would snapshot the numbers at creation time.)
  const budget = state as ProbeBudget & {
    executeHttpProbe: typeof executeHttpProbe;
    executeDnsProbe: typeof executeDnsProbe;
    executeTcpProbe: typeof executeTcpProbe;
    executeServiceHttpProbe: typeof executeServiceHttpProbe;
    isExhausted: typeof isExhausted;
    cancel: typeof cancel;
  };
  budget.executeHttpProbe = executeHttpProbe;
  budget.executeDnsProbe = executeDnsProbe;
  budget.executeTcpProbe = executeTcpProbe;
  budget.executeServiceHttpProbe = executeServiceHttpProbe;
  budget.isExhausted = isExhausted;
  budget.cancel = cancel;
  return budget;
}
