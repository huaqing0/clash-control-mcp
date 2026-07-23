/**
 * Redaction utilities — strip secrets, tokens, and subscription URLs from any
 * value before it enters logs, reports, or MCP return payloads.
 *
 * Per v2.3.1 §23 execution requirement 39:
 *   Secret must not enter source code, logs, reports, fixtures,
 *   MCP return values, or the Git repository.
 */

/** Patterns to redact. Keys are labels for logging; values are regex. */
const REDACTION_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string }> = [
  // Bearer tokens in URLs or headers
  { label: 'bearer_token', regex: /Bearer\s+[^\s"'<>]+/gi, replacement: 'Bearer ***' },
  // URL userinfo credentials
  { label: 'url_userinfo', regex: /(https?:\/\/)[^\s/@:]+:[^\s/@]+@/gi, replacement: '$1***:***@' },
  // subscription URLs with token params (specific param redaction)
  { label: 'sub_token', regex: /(?<=[?&\s]|^)token=[^&\s]+/gi, replacement: 'token=***' },
  { label: 'sub_key', regex: /(?<=[?&\s]|^)key=[^&\s]+/gi, replacement: 'key=***' },
  // general API keys, secrets, passwords in URLs or error messages
  {
    label: 'api_key',
    regex: /(?<=[?&\s]|^)((?:api_key|apikey|access_token|refresh_token|client_secret|secret|password|passwd)=)[^&\s]+/gi,
    replacement: '$1***',
  },
  // v1.0 整改 P1-5: node credential URL schemes — redact everything after scheme://
  { label: 'node_credential_url', regex: /\b(ss|vmess|trojan|hysteria2?|vless|tuic|shadowsocks|socks5):\/\/[^\s"'<>]+/gi, replacement: '$1://***' },
  // v1.0 整改 P1-5: local sensitive paths — redact user home directory paths
  { label: 'local_path_macos', regex: /\/Users\/[^/\s"'<>]+/g, replacement: '/Users/***' },
  { label: 'local_path_linux', regex: /\/home\/[^/\s"'<>]+/g, replacement: '/home/***' },
  { label: 'local_path_windows', regex: /[Cc]:\\Users\\[^\\\s"'<>]+/g, replacement: 'C:\\Users\\***' },
];

/**
 * Redact sensitive data from a string.
 * Returns the redacted string; does not mutate the input.
 */
export function redactString(input: string): string {
  let result = input;
  for (const { regex, replacement } of REDACTION_PATTERNS) {
    result = result.replace(regex, replacement);
  }
  return result;
}

/**
 * Render a configuration-derived URL without exposing its host, path, query,
 * fragment, or userinfo. Callers may separately preserve exact allowlisted
 * public URLs when those values are useful evidence.
 */
export function redactUrlForDisplay(input: string): string {
  try {
    const url = new URL(input);
    if (url.protocol === 'http:' || url.protocol === 'https:') {
      return `${url.protocol}//***`;
    }
  } catch {
    // Fall through to the fail-closed placeholder.
  }
  return '***';
}

/**
 * Deep-redact an object: recursively walk and redact all string values.
 * Also redacts known sensitive keys entirely.
 */
const SENSITIVE_KEYS = new Set([
  'secret',
  'token',
  'password',
  'passwd',
  'apikey',
  'api_key',
  'authorization',
  'authorizationheader',
  'bearer',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'controllersecret',
  'webdavpassword',
  'subscriptionurl',
  'providerurl',
]);

export function redactValue<T>(value: T): T {
  if (typeof value === 'string') {
    return redactString(value) as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item)) as unknown as T;
  }
  if (value !== null && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveKey(key)) {
        result[key] = '***';
      } else {
        result[key] = redactValue(val);
      }
    }
    return result as unknown as T;
  }
  return value;
}

/**
 * Redact values while also removing exact runtime-only secrets that may have
 * been echoed by an untrusted Controller or Adapter under an otherwise
 * innocuous field name.
 */
export function redactValueWithSecrets<T>(value: T, secrets: readonly string[]): T {
  const usableSecrets = secrets.filter((secret) => secret.length > 0);
  const removeExactSecrets = (current: unknown): unknown => {
    if (typeof current === 'string') {
      let result = current;
      for (const secret of usableSecrets) {
        result = result.split(secret).join('***');
      }
      return result;
    }
    if (Array.isArray(current)) return current.map(removeExactSecrets);
    if (current !== null && typeof current === 'object') {
      return Object.fromEntries(
        Object.entries(current as Record<string, unknown>)
          .map(([key, entry]) => [key, removeExactSecrets(entry)]),
      );
    }
    return current;
  };
  return redactValue(removeExactSecrets(value)) as T;
}

/** Configuration paths whose values must never be returned in a diff. */
export function isSensitiveConfigPath(path: string): boolean {
  const segments = path.toLowerCase().split(/[.\[\]]+/).filter(Boolean);
  if (segments.some((segment) => isSensitiveKey(segment))) return true;
  return segments.includes('proxy-providers') || segments.includes('rule-providers');
}

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[^a-z0-9]/g, ''));
}

/**
 * Check if a string contains any redactable patterns.
 * Used by tests and audit to verify no leaks occurred.
 */
export function hasSensitiveData(input: string): boolean {
  for (const { regex } of REDACTION_PATTERNS) {
    if (regex.test(input)) {
      // reset lastIndex for global regex
      regex.lastIndex = 0;
      return true;
    }
  }
  return false;
}
