/**
 * Mihomo External Controller API client.
 *
 * Supports TCP fallback to Unix socket per v2.3.1 §4.1.
 * All responses are returned raw; summarization happens in the tool layer.
 *
 * Security:
 * - Authorization header uses Bearer token, never logged or returned in errors
 * - 401 -> CONTROLLER_UNAUTHORIZED
 * - 403 -> CONTROLLER_UNAUTHORIZED (secret may have insufficient permissions)
 * - Timeout -> CONTROLLER_TIMEOUT (AbortController properly cancels)
 * - ECONNREFUSED -> CONTROLLER_UNREACHABLE
 * - Socket path may appear in error messages (it's not a secret)
 * - No secret, token, or auth header ever enters error messages or details
 */

import type { ClashControlConfig } from './config.js';
import { ErrorCode, ClashControlMcpError, fromFetchError, type ErrorCodeType } from './errors.js';
import { readResponseTextLimited } from './http-response.js';
import { redactValueWithSecrets } from './redaction.js';
import type {
  MihomoVersion,
  MihomoProxiesResponse,
  MihomoConfig,
  MihomoProxyProvidersResponse,
  MihomoRuleProvidersResponse,
  MihomoRulesResponse,
  MihomoConnectionsResponse,
  MihomoDelayResult,
} from './mihomo/types.js';

const MAX_MIHOMO_RESPONSE_BYTES = 16 * 1024 * 1024;

export interface MihomoRequestOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

export class MihomoClient {
  private readonly baseUrl: string;
  private readonly secret: string;
  private readonly timeoutMs: number;
  private readonly socketPath?: string;

  constructor(config: ClashControlConfig) {
    this.baseUrl = config.controllerUrl.replace(/\/$/, '');
    this.secret = config.controllerSecret;
    this.timeoutMs = config.requestTimeoutMs;
    this.socketPath = config.controllerSocket;
  }

  /**
   * Perform a GET request to the Mihomo controller API.
   * Falls back to Unix socket if TCP fails with UNREACHABLE or TIMEOUT.
   * Does NOT fall back for AUTH errors (wrong secret is wrong on both channels).
   */
  private async get<T>(path: string, options: MihomoRequestOptions = {}): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.secret}`,
      Accept: 'application/json',
    };

    try {
      return await this.fetchJson<T>(url, headers, options);
    } catch (err: unknown) {
      // Only fall back to socket for connection-level failures, NOT auth failures
      if (this.socketPath && err instanceof ClashControlMcpError) {
        if (err.code === ErrorCode.CONTROLLER_UNREACHABLE || err.code === ErrorCode.CONTROLLER_TIMEOUT) {
          return await this.getViaSocket<T>(path, headers, options);
        }
      }
      throw err;
    }
  }

  private async fetchJson<T>(
    url: string,
    headers: Record<string, string>,
    options: MihomoRequestOptions
  ): Promise<T> {
    const controller = new AbortController();
    const requestTimeoutMs = options.timeoutMs ?? this.timeoutMs;
    const onExternalAbort = () => controller.abort();
    if (options.signal?.aborted) controller.abort();
    else options.signal?.addEventListener('abort', onExternalAbort, { once: true });
    const timeout = setTimeout(() => controller.abort(), requestTimeoutMs);

    try {
      const response = await fetch(url, { headers, signal: controller.signal });
      return await this.handleResponse<T>(response, url);
    } catch (cause) {
      if (cause instanceof ClashControlMcpError) throw cause;
      throw fromFetchError(url, cause);
    } finally {
      // Always clear timeout to prevent lingering timer
      clearTimeout(timeout);
      options.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  /**
   * Fetch via Unix socket using Node's http module.
   * Properly cleans up on timeout/error to prevent residual async tasks.
   */
  private async getViaSocket<T>(
    path: string,
    headers: Record<string, string>,
    requestOptions: MihomoRequestOptions
  ): Promise<T> {
    if (!this.socketPath) {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNREACHABLE,
        'Cannot connect to Mihomo controller via TCP and no socket path configured',
        true
      );
    }

    const http = await import('node:http');
    const httpOptions = {
      socketPath: this.socketPath,
      path,
      method: 'GET' as const,
      headers: {
        ...headers,
        Host: 'localhost',
      },
    };

    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let deadline: ReturnType<typeof setTimeout> | null = null;
      const requestTimeoutMs = requestOptions.timeoutMs ?? this.timeoutMs;

      const removeAbortListener = () => {
        requestOptions.signal?.removeEventListener('abort', onExternalAbort);
      };
      const clearDeadline = () => {
        if (deadline) clearTimeout(deadline);
        deadline = null;
      };

      const fail = (error: ClashControlMcpError, destroy = false) => {
        if (settled) return;
        settled = true;
        clearDeadline();
        removeAbortListener();
        if (destroy) {
          try { req.destroy(); } catch { /* already destroyed */ }
        }
        reject(error);
      };

      const succeed = (value: T) => {
        if (settled) return;
        settled = true;
        clearDeadline();
        removeAbortListener();
        resolve(value);
      };

      const onExternalAbort = () => {
        fail(new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'Socket request cancelled by tool deadline', true), true);
      };

      const req = http.request(httpOptions, (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += buffer.length;
          if (totalBytes > MAX_MIHOMO_RESPONSE_BYTES) {
            try { res.destroy(); } catch { /* already destroyed */ }
            fail(
              new ClashControlMcpError(
                ErrorCode.PAYLOAD_LIMIT_EXCEEDED,
                'Mihomo response exceeds the 16 MiB limit',
                true,
              ),
              true,
            );
            return;
          }
          chunks.push(buffer);
        });
        res.on('end', () => {
          if (settled) return;

          // Check HTTP status from socket response
          if (res.statusCode === 401 || res.statusCode === 403) {
            fail(
              new ClashControlMcpError(
                ErrorCode.CONTROLLER_UNAUTHORIZED,
                'Mihomo controller rejected the secret (socket auth failed)',
                true
              )
            );
            return;
          }
          if (res.statusCode === 404) {
            fail(
              new ClashControlMcpError(
                ErrorCode.OPERATION_NOT_ALLOWED,
                `Endpoint not found via socket: ${path}`,
                false
              )
            );
            return;
          }
          if (res.statusCode && res.statusCode >= 400) {
            fail(
              new ClashControlMcpError(
                ErrorCode.CONTROLLER_UNREACHABLE,
                `Mihomo controller returned HTTP ${res.statusCode} via socket`,
                true
              )
            );
            return;
          }

          try {
            const data = Buffer.concat(chunks, totalBytes).toString('utf8');
            succeed(redactValueWithSecrets(JSON.parse(data), [this.secret]) as T);
          } catch {
            fail(
              new ClashControlMcpError(
                ErrorCode.CONTROLLER_UNREACHABLE,
                'Mihomo returned invalid JSON via socket',
                true
              )
            );
          }
        });
      });

      req.on('error', () => {
        fail(
          new ClashControlMcpError(
            ErrorCode.CONTROLLER_UNREACHABLE,
            'Cannot connect to Mihomo unix socket',
            true
          ),
          true
        );
      });

      deadline = setTimeout(() => {
        fail(
          new ClashControlMcpError(
            ErrorCode.CONTROLLER_TIMEOUT,
            'Socket request timed out',
            true
          ),
          true
        );
      }, requestTimeoutMs);

      if (requestOptions.signal?.aborted) {
        onExternalAbort();
        return;
      }
      requestOptions.signal?.addEventListener('abort', onExternalAbort, { once: true });

      req.end();
    });
  }

  private async handleResponse<T>(response: Response, url: string): Promise<T> {
    // 401 and 403 both indicate auth issues - map to UNAUTHORIZED
    if (response.status === 401 || response.status === 403) {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNAUTHORIZED,
        'Mihomo controller rejected the secret (auth failed)',
        true
      );
    }
    if (response.status === 404) {
      throw new ClashControlMcpError(
        ErrorCode.OPERATION_NOT_ALLOWED,
        `Endpoint not found: ${pathFromUrl(url)}`,
        false
      );
    }
    if (!response.ok) {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNREACHABLE,
        `Mihomo controller returned HTTP ${response.status}`,
        true
      );
    }

    let text: string;
    try {
      text = await readResponseTextLimited(
        response,
        MAX_MIHOMO_RESPONSE_BYTES,
        'Mihomo response',
      );
    } catch (error) {
      if (error instanceof Error && error.message.includes('exceeds')) {
        throw new ClashControlMcpError(
          ErrorCode.PAYLOAD_LIMIT_EXCEEDED,
          'Mihomo response exceeds the 16 MiB limit',
          true,
        );
      }
      throw error;
    }
    try {
      return redactValueWithSecrets(JSON.parse(text), [this.secret]) as T;
    } catch {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNREACHABLE,
        'Mihomo returned non-JSON response',
        true
      );
    }
  }

  // --- Public API ---

  async getVersion(options: MihomoRequestOptions = {}): Promise<MihomoVersion> {
    return this.get<MihomoVersion>('/version', options);
  }

  async getConfigs(options: MihomoRequestOptions = {}): Promise<MihomoConfig> {
    return this.get<MihomoConfig>('/configs', options);
  }

  async getProxies(options: MihomoRequestOptions = {}): Promise<MihomoProxiesResponse> {
    return this.get<MihomoProxiesResponse>('/proxies', options);
  }

  async getProxyProviders(): Promise<MihomoProxyProvidersResponse> {
    return this.get<MihomoProxyProvidersResponse>('/providers/proxies');
  }

  async getRuleProviders(): Promise<MihomoRuleProvidersResponse> {
    return this.get<MihomoRuleProvidersResponse>('/providers/rules');
  }

  async getRules(): Promise<MihomoRulesResponse> {
    return this.get<MihomoRulesResponse>('/rules');
  }

  async getConnections(): Promise<MihomoConnectionsResponse> {
    return this.get<MihomoConnectionsResponse>('/connections');
  }

  /**
   * Test delay for a specific proxy.
   * GET /proxies/:name/delay?url=...&timeout=...
   */
  async getProxyDelay(
    name: string,
    testUrl = 'https://www.gstatic.com/generate_204',
    timeout = 5000,
    signal?: AbortSignal
  ): Promise<MihomoDelayResult> {
    const encodedName = encodeURIComponent(name);
    const encodedUrl = encodeURIComponent(testUrl);
    const path = `/proxies/${encodedName}/delay?url=${encodedUrl}&timeout=${timeout}`;
    return this.get<MihomoDelayResult>(path, { timeoutMs: timeout + 500, signal });
  }

  /**
   * Select a proxy in a Selector group.
   *
   * Official Mihomo API: PUT /proxies/:group
   * Body: { "name": "target-proxy" }
   *
   * Per P0: uses correct endpoint (not /name).
   * Per P1: supports TCP -> Unix Socket fallback for connection failures.
   * 401/403 do NOT fallback (auth is wrong on both channels).
   */
  async selectProxy(groupName: string, proxyName: string): Promise<void> {
    const path = `/proxies/${encodeURIComponent(groupName)}`;
    const body = JSON.stringify({ name: proxyName });
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.secret}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    try {
      await this.putJson(url, path, headers, body);
    } catch (err: unknown) {
      if (this.socketPath && err instanceof ClashControlMcpError) {
        if (err.code === ErrorCode.CONTROLLER_UNREACHABLE || err.code === ErrorCode.CONTROLLER_TIMEOUT) {
          await this.putViaSocket(path, headers, body);
          return;
        }
      }
      throw err;
    }
  }

  /**
   * PUT request via TCP fetch.
   */
  private async putJson(
    url: string,
    _path: string,
    headers: Record<string, string>,
    body: string,
    notFoundCode: ErrorCodeType = ErrorCode.GROUP_NOT_FOUND,
    badRequestCode: ErrorCodeType = ErrorCode.PROXY_NOT_IN_GROUP
  ): Promise<void> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(url, {
        method: 'PUT',
        headers,
        body,
        signal: controller.signal,
      });
      this.handlePutResponse(response, url, notFoundCode, badRequestCode);
    } catch (cause) {
      if (cause instanceof ClashControlMcpError) throw cause;
      throw fromFetchError(url, cause);
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * PUT request via Unix Socket (fallback for TCP connection failures).
   */
  private async putViaSocket(
    path: string,
    headers: Record<string, string>,
    body: string,
    notFoundCode: ErrorCodeType = ErrorCode.GROUP_NOT_FOUND,
    badRequestCode: ErrorCodeType = ErrorCode.PROXY_NOT_IN_GROUP
  ): Promise<void> {
    if (!this.socketPath) {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNREACHABLE,
        'Cannot connect to Mihomo controller via TCP and no socket path configured',
        true
      );
    }

    const http = await import('node:http');
    const options = {
      socketPath: this.socketPath,
      path,
      method: 'PUT' as const,
      headers: { ...headers, Host: 'localhost' },
    };

    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let deadline: ReturnType<typeof setTimeout> | null = null;

      const finish = (error?: ClashControlMcpError, destroy = false) => {
        if (settled) return;
        settled = true;
        if (deadline) clearTimeout(deadline);
        deadline = null;
        if (destroy) {
          try { req.destroy(); } catch { /* already destroyed */ }
        }
        if (error) reject(error);
        else resolve();
      };

      const req = http.request(options, (res) => {
        res.on('data', () => {});
        res.on('end', () => {
          if (settled) return;
          if (res.statusCode === 401 || res.statusCode === 403) {
            finish(new ClashControlMcpError(ErrorCode.CONTROLLER_UNAUTHORIZED, 'Mihomo controller rejected the secret (socket auth failed)', true));
          } else if (res.statusCode === 404) {
            finish(new ClashControlMcpError(notFoundCode, 'Requested resource not found', false));
          } else if (res.statusCode === 400) {
            finish(new ClashControlMcpError(badRequestCode, 'Controller rejected the request', false));
          } else if (res.statusCode && res.statusCode >= 400) {
            finish(new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Mihomo returned HTTP ${res.statusCode} via socket`, true));
          } else {
            finish();
          }
        });
      });

      req.on('error', () => {
        finish(new ClashControlMcpError(ErrorCode.CONTROLLER_UNREACHABLE, 'Cannot connect to Mihomo unix socket for PUT', true), true);
      });

      deadline = setTimeout(() => {
        finish(new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'Socket PUT request timed out', true), true);
      }, this.timeoutMs);

      req.write(body);
      req.end();
    });
  }

  private handlePutResponse(
    response: Response,
    url: string,
    notFoundCode: ErrorCodeType = ErrorCode.GROUP_NOT_FOUND,
    badRequestCode: ErrorCodeType = ErrorCode.PROXY_NOT_IN_GROUP
  ): void {
    if (response.status === 401 || response.status === 403) {
      throw new ClashControlMcpError(ErrorCode.CONTROLLER_UNAUTHORIZED, 'Mihomo controller rejected the secret (auth failed)', true);
    }
    if (response.status === 404) {
      throw new ClashControlMcpError(notFoundCode, 'Requested resource not found', false);
    }
    if (response.status === 400) {
      throw new ClashControlMcpError(badRequestCode, 'Controller rejected the request', false);
    }
    if (!response.ok) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `Mihomo returned HTTP ${response.status} for proxy selection`, true);
    }
  }

  // --- v0.3-B: Config reload ---

  /**
   * Reload Mihomo config from file.
   * Official Mihomo API: PUT /configs?force=true
   * Body: { "path": "<config-file-path>" }
   *
   * Per v2.3.1 §4.4: Verge Reload Adapter needs to trigger reload.
   * Per v2.3.1 §10.1: RELOADING state in transaction model.
   *
   * If the reload fails or the controller is unreachable, the caller
   * should handle the PENDING_RESTART state (§10.1).
   */
  async reloadConfig(configPath: string): Promise<void> {
    const path = '/configs?force=true';
    const body = JSON.stringify({ path: configPath });
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.secret}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    try {
      await this.putJson(url, path, headers, body, ErrorCode.OPERATION_NOT_ALLOWED, ErrorCode.CONFIG_SCHEMA_ERROR);
    } catch (err: unknown) {
      // For reload, connection failures are not fatal - the config was written,
      // the user can restart Verge manually (PENDING_RESTART per §10.1)
      if (this.socketPath && err instanceof ClashControlMcpError) {
        if (err.code === ErrorCode.CONTROLLER_UNREACHABLE || err.code === ErrorCode.CONTROLLER_TIMEOUT) {
          try {
            await this.putViaSocket(path, headers, body, ErrorCode.OPERATION_NOT_ALLOWED, ErrorCode.CONFIG_SCHEMA_ERROR);
            return;
          } catch {
            // Socket also failed - re-throw the original error
          }
        }
      }
      throw err;
    }
  }

  // --- v0.2-B: Provider refresh and connection close ---

  /**
   * Refresh a proxy provider.
   * Official Mihomo API: PUT /providers/proxies/:name
   *
   * Per §11.1: per-provider lock (not global).
   */
  async refreshProxyProvider(name: string): Promise<void> {
    const path = `/providers/proxies/${encodeURIComponent(name)}`;
    await this.putWithFallback(path);
  }

  /**
   * Refresh a rule provider.
   * Official Mihomo API: PUT /providers/rules/:name
   *
   * Per §11.1: per-provider lock (not global).
   */
  async refreshRuleProvider(name: string): Promise<void> {
    const path = `/providers/rules/${encodeURIComponent(name)}`;
    await this.putWithFallback(path);
  }

  /**
   * Close a specific connection by ID.
   * Official Mihomo API: DELETE /connections/:id
   *
   * Per §15: light confirmation.
   * Per v2.3.1: close all connections is NOT supported (强制确认 level).
   */
  async closeConnection(connectionId: string): Promise<void> {
    const path = `/connections/${encodeURIComponent(connectionId)}`;
    await this.deleteWithFallback(path);
  }

  /**
   * Generic PUT with TCP -> Unix Socket fallback.
   * Only used for specific, allowlisted endpoints.
   */
  private async putWithFallback(path: string): Promise<void> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.secret}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    };

    try {
      await this.putJson(url, path, headers, '', ErrorCode.PROVIDER_NOT_FOUND, ErrorCode.OPERATION_NOT_ALLOWED);
    } catch (err: unknown) {
      if (this.socketPath && err instanceof ClashControlMcpError) {
        if (err.code === ErrorCode.CONTROLLER_UNREACHABLE || err.code === ErrorCode.CONTROLLER_TIMEOUT) {
          await this.putViaSocket(path, headers, '', ErrorCode.PROVIDER_NOT_FOUND, ErrorCode.OPERATION_NOT_ALLOWED);
          return;
        }
      }
      throw err;
    }
  }

  /**
   * Generic DELETE with TCP -> Unix Socket fallback.
   * Only used for the specific connection close endpoint.
   */
  private async deleteWithFallback(path: string): Promise<void> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.secret}`,
      Accept: 'application/json',
    };

    try {
      await this.deleteJson(url);
    } catch (err: unknown) {
      if (this.socketPath && err instanceof ClashControlMcpError) {
        if (err.code === ErrorCode.CONTROLLER_UNREACHABLE || err.code === ErrorCode.CONTROLLER_TIMEOUT) {
          await this.deleteViaSocket(path, headers);
          return;
        }
      }
      throw err;
    }
  }

  private async deleteJson(url: string): Promise<void> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await fetch(url, {
        method: 'DELETE',
        headers: {
          Authorization: `Bearer ${this.secret}`,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
      this.handleDeleteResponse(response);
    } catch (cause) {
      if (cause instanceof ClashControlMcpError) throw cause;
      throw fromFetchError(url, cause);
    } finally {
      clearTimeout(timeout);
    }
  }

  private async deleteViaSocket(path: string, headers: Record<string, string>): Promise<void> {
    if (!this.socketPath) {
      throw new ClashControlMcpError(
        ErrorCode.CONTROLLER_UNREACHABLE,
        'Cannot connect to Mihomo controller via TCP and no socket path configured',
        true
      );
    }

    const http = await import('node:http');
    const options = {
      socketPath: this.socketPath,
      path,
      method: 'DELETE' as const,
      headers: { ...headers, Host: 'localhost' },
    };

    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let deadline: ReturnType<typeof setTimeout> | null = null;

      const finish = (error?: ClashControlMcpError, destroy = false) => {
        if (settled) return;
        settled = true;
        if (deadline) clearTimeout(deadline);
        deadline = null;
        if (destroy) {
          try { req.destroy(); } catch { /* already destroyed */ }
        }
        if (error) reject(error);
        else resolve();
      };

      const req = http.request(options, (res) => {
        res.on('data', () => {});
        res.on('end', () => {
          if (settled) return;
          if (res.statusCode === 401 || res.statusCode === 403) {
            finish(new ClashControlMcpError(ErrorCode.CONTROLLER_UNAUTHORIZED, 'Auth failed via socket', true));
          } else if (res.statusCode === 404) {
            finish(new ClashControlMcpError(ErrorCode.CONNECTION_NOT_FOUND, 'Connection not found', false));
          } else if (res.statusCode && res.statusCode >= 400) {
            finish(new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `HTTP ${res.statusCode} via socket`, true));
          } else {
            finish();
          }
        });
      });

      req.on('error', () => {
        finish(new ClashControlMcpError(ErrorCode.CONTROLLER_UNREACHABLE, 'Socket DELETE failed', true), true);
      });

      deadline = setTimeout(() => {
        finish(new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'Socket DELETE timed out', true), true);
      }, this.timeoutMs);

      req.end();
    });
  }

  private handleDeleteResponse(response: Response): void {
    if (response.status === 401 || response.status === 403) {
      throw new ClashControlMcpError(ErrorCode.CONTROLLER_UNAUTHORIZED, 'Auth failed', true);
    }
    if (response.status === 404) {
      throw new ClashControlMcpError(ErrorCode.CONNECTION_NOT_FOUND, 'Connection not found', false);
    }
    if (!response.ok) {
      throw new ClashControlMcpError(ErrorCode.OPERATION_NOT_ALLOWED, `HTTP ${response.status}`, true);
    }
  }
}

/**
 * Extract the path from a full URL for safe error messages.
 * Only returns the path portion, never the host or query params with secrets.
 */
function pathFromUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.pathname;
  } catch {
    return '(unknown path)';
  }
}
