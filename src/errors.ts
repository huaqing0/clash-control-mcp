/**
 * Error codes and structured error type for clash-control-mcp.
 * Aligned with v2.3.1 §16 error codes through the v0.2-A runtime subset.
 */

import { redactString, redactValue } from './redaction.js';

export const ErrorCode = {
  CONTROLLER_UNREACHABLE: 'CONTROLLER_UNREACHABLE',
  CONTROLLER_UNAUTHORIZED: 'CONTROLLER_UNAUTHORIZED',
  CONTROLLER_TIMEOUT: 'CONTROLLER_TIMEOUT',
  VERGE_NOT_DETECTED: 'VERGE_NOT_DETECTED',
  VERGE_VERSION_UNSUPPORTED: 'VERGE_VERSION_UNSUPPORTED',
  SETTINGS_MAPPING_UNKNOWN: 'SETTINGS_MAPPING_UNKNOWN',
  OWNERSHIP_UNKNOWN: 'OWNERSHIP_UNKNOWN',
  RELOAD_METHOD_UNKNOWN: 'RELOAD_METHOD_UNKNOWN',
  PROFILE_NOT_FOUND: 'PROFILE_NOT_FOUND',
  GROUP_NOT_FOUND: 'GROUP_NOT_FOUND',
  PROXY_NOT_FOUND: 'PROXY_NOT_FOUND',
  PROXY_NOT_IN_GROUP: 'PROXY_NOT_IN_GROUP',
  PROXY_NOT_SELECTABLE: 'PROXY_NOT_SELECTABLE',
  TRANSACTION_BUSY: 'TRANSACTION_BUSY',
  TRANSACTION_FAILED: 'TRANSACTION_FAILED',
  CONFIG_RELOAD_FAILED: 'CONFIG_RELOAD_FAILED',
  HEALTH_CHECK_FAILED: 'HEALTH_CHECK_FAILED',
  ROLLBACK_FAILED: 'ROLLBACK_FAILED',
  PENDING_RESTART: 'PENDING_RESTART',
  RECOVERY_REQUIRED: 'RECOVERY_REQUIRED',
  RUNTIME_SWITCH_VERIFICATION_FAILED: 'RUNTIME_SWITCH_VERIFICATION_FAILED',
  PROVIDER_NOT_FOUND: 'PROVIDER_NOT_FOUND',
  CONNECTION_NOT_FOUND: 'CONNECTION_NOT_FOUND',
  CONFIG_PARSE_ERROR: 'CONFIG_PARSE_ERROR',
  CONFIG_SCHEMA_ERROR: 'CONFIG_SCHEMA_ERROR',
  WORKSPACE_NOT_FOUND: 'WORKSPACE_NOT_FOUND',
  PROFILE_CHANGED_DURING_TRANSACTION: 'PROFILE_CHANGED_DURING_TRANSACTION',
  RULESET_CHANGED_DURING_TRANSACTION: 'RULESET_CHANGED_DURING_TRANSACTION',
  // v0.5-B: profile persistent write error codes
  OWNER_NOT_FOUND: 'OWNER_NOT_FOUND',
  NOT_SUPPORTED: 'NOT_SUPPORTED',
  BLOCKED_BY_CAPABILITY_GATE: 'BLOCKED_BY_CAPABILITY_GATE',
  NONCE_EXPIRED: 'NONCE_EXPIRED',
  NONCE_INVALID: 'NONCE_INVALID',
  OPERATION_NOT_ALLOWED: 'OPERATION_NOT_ALLOWED',
  PAYLOAD_LIMIT_EXCEEDED: 'PAYLOAD_LIMIT_EXCEEDED',
  APPROVAL_REQUIRED: 'APPROVAL_REQUIRED',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
  // v1.1-C: structured Adapter error codes (P0-7)
  // 409 state drift -- expected_current/expected_current_mapping no longer
  // matches the live verge.yaml; the caller must re-preview before retrying.
  PREFERENCES_CHANGED: 'PREFERENCES_CHANGED',
  // 429 rate limited -- Adapter throttled the write; caller should back off
  // using the provided retryAfterMs instead of retrying immediately.
  ADAPTER_RATE_LIMITED: 'ADAPTER_RATE_LIMITED',
} as const;

export type ErrorCodeType = (typeof ErrorCode)[keyof typeof ErrorCode];

export interface ClashControlError {
  code: string;
  message: string;
  recoverable: boolean;
  details?: unknown;
}

export class ClashControlMcpError extends Error {
  readonly code: string;
  readonly recoverable: boolean;
  readonly details?: unknown;

  constructor(code: ErrorCodeType, message: string, recoverable = true, details?: unknown) {
    super(message);
    this.name = 'ClashControlMcpError';
    this.code = code;
    this.recoverable = recoverable;
    this.details = details;
  }

  toJSON(): ClashControlError {
    return redactValue({
      code: this.code,
      message: this.message,
      recoverable: this.recoverable,
      ...(this.details ? { details: this.details } : {}),
    }) as ClashControlError;
  }
}

/**
 * Connection error codes that indicate TCP-level failure.
 * These should trigger Unix socket fallback.
 */
const CONNECTION_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ENOENT',
  'EPIPE',
  'ECONNABORTED',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'EAI_AGAIN',
]);

/**
 * Walk the error cause chain to find a Node.js system error code.
 * Node fetch() wraps ECONNREFUSED in TypeError with cause.cause.
 */
function findSystemErrorCode(err: unknown): string | null {
  let current: unknown = err;
  let depth = 0;
  while (current && depth < 5) {
    if (current instanceof Error) {
      const code = (current as Error & { code?: string }).code;
      if (code && CONNECTION_ERROR_CODES.has(code)) {
        return code;
      }
      current = (current as Error & { cause?: unknown }).cause;
    } else if (typeof current === 'object' && current !== null) {
      const code = (current as Record<string, unknown>).code;
      if (typeof code === 'string' && CONNECTION_ERROR_CODES.has(code)) {
        return code;
      }
      current = (current as Record<string, unknown>).cause;
    } else {
      break;
    }
    depth++;
  }
  return null;
}

/**
 * Walk the error cause chain to find a message that indicates connection failure.
 */
function findConnectionMessage(err: unknown): string | null {
  let current: unknown = err;
  let depth = 0;
  while (current && depth < 5) {
    if (current instanceof Error) {
      const msg = current.message;
      if (msg.includes('ECONNREFUSED') || msg.includes('fetch failed') ||
          msg.includes('ECONNRESET') || msg.includes('EHOSTUNREACH') ||
          msg.includes('ENETUNREACH') || msg.includes('ENOENT') ||
          msg.includes('connect ECONNREFUSED') || msg.includes('Failed to fetch')) {
        return msg;
      }
      current = (current as Error & { cause?: unknown }).cause;
    } else {
      break;
    }
    depth++;
  }
  return null;
}

/**
 * Create an error from a fetch failure.
 * All messages are redacted to prevent leaking secrets, paths, or tokens.
 * Properly traverses Node.js cause chain to identify connection vs timeout errors.
 */
export function fromFetchError(url: string, cause: unknown): ClashControlMcpError {
  const safeMessage = (c: unknown): string => {
    if (c instanceof Error) return redactString(c.message);
    return redactString(String(c));
  };

  // Check for timeout/abort at any level in the cause chain
  let current: unknown = cause;
  let depth = 0;
  while (current && depth < 5) {
    if (current instanceof Error) {
      if (current.name === 'AbortError' || current.message.includes('timeout') || current.message.includes('timed out') || current.message.includes('aborted')) {
        return new ClashControlMcpError(ErrorCode.CONTROLLER_TIMEOUT, 'Mihomo controller request timed out', true);
      }
    }
    current = (current as Error & { cause?: unknown })?.cause;
    depth++;
  }

  // Check for connection errors via system error code in cause chain
  const sysCode = findSystemErrorCode(cause);
  if (sysCode) {
    return new ClashControlMcpError(
      ErrorCode.CONTROLLER_UNREACHABLE,
      'Cannot connect to the configured Mihomo controller',
      true,
      { systemError: sysCode }
    );
  }

  // Check for connection-related messages in cause chain
  const connMsg = findConnectionMessage(cause);
  if (connMsg) {
    return new ClashControlMcpError(
      ErrorCode.CONTROLLER_UNREACHABLE,
      'Cannot connect to the configured Mihomo controller',
      true
    );
  }

  return new ClashControlMcpError(
    ErrorCode.INTERNAL_ERROR,
    'Unexpected Mihomo controller request error',
    false,
    { cause: safeMessage(cause) }
  );
}

/**
 * Normalize any error into a safe redacted string.
 * Never leaks file paths, subscription URLs, secrets, or YAML content.
 */
export function normalizeError(err: unknown): string {
  if (err instanceof Error) return redactString(err.message);
  if (typeof err === 'string') return redactString(err);
  return redactString(String(err ?? 'unknown error'));
}
