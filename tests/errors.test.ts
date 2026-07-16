import { describe, it, expect } from 'vitest';
import { ErrorCode, ClashControlMcpError, fromFetchError, normalizeError } from '../src/errors.js';

describe('errors', () => {
  describe('ClashControlMcpError', () => {
    it('creates with code, message, and recoverable flag', () => {
      const err = new ClashControlMcpError(ErrorCode.CONTROLLER_UNREACHABLE, 'Cannot connect', true);
      expect(err.code).toBe('CONTROLLER_UNREACHABLE');
      expect(err.message).toBe('Cannot connect');
      expect(err.recoverable).toBe(true);
    });

    it('toJSON returns structured error', () => {
      const err = new ClashControlMcpError(ErrorCode.CONTROLLER_UNAUTHORIZED, 'Bad secret', true);
      const json = err.toJSON();
      expect(json.code).toBe('CONTROLLER_UNAUTHORIZED');
      expect(json.message).toBe('Bad secret');
      expect(json.recoverable).toBe(true);
    });

    it('includes details when provided', () => {
      const err = new ClashControlMcpError(ErrorCode.INTERNAL_ERROR, 'Something broke', false, { cause: 'xyz' });
      const json = err.toJSON();
      expect(json.details).toEqual({ cause: 'xyz' });
    });
  });

  describe('fromFetchError', () => {
    it('creates timeout error from AbortError', () => {
      const abortErr = new Error('The operation was aborted');
      abortErr.name = 'AbortError';
      const result = fromFetchError('http://localhost:9097/version', abortErr);
      expect(result.code).toBe(ErrorCode.CONTROLLER_TIMEOUT);
      expect(result.recoverable).toBe(true);
    });

    it('creates unreachable error from ECONNREFUSED', () => {
      const connErr = new Error('fetch failed: ECONNREFUSED');
      const result = fromFetchError('http://localhost:9097/version', connErr);
      expect(result.code).toBe(ErrorCode.CONTROLLER_UNREACHABLE);
    });

    it('creates internal error from unknown cause', () => {
      const result = fromFetchError('http://localhost:9097/version', 'unknown error');
      expect(result.code).toBe(ErrorCode.INTERNAL_ERROR);
      expect(result.recoverable).toBe(false);
    });

    it('does not leak secrets in error details', () => {
      const testSecret = 'Bearer test-secret-token-xyz';
      const errWithSecret = new Error(`${testSecret} failed`);
      const result = fromFetchError('http://localhost:9097/version', errWithSecret);
      const json = JSON.stringify(result);
      expect(json).not.toContain('test-secret-token');
      expect(json).toContain('***');
    });
  });

  describe('normalizeError', () => {
    it('redacts Error messages', () => {
      const err = new Error('Failed to read /Users/secret/.config with token=abc123');
      const result = normalizeError(err);
      expect(result).not.toContain('abc123');
      expect(result).toContain('***');
    });

    it('redacts string errors', () => {
      const result = normalizeError('token=secret123 failed');
      expect(result).not.toContain('secret123');
    });

    it('handles unknown error types', () => {
      const result = normalizeError({ weird: 'object' });
      expect(result).toBe('[object Object]');
    });

    it('handles null', () => {
      const result = normalizeError(null);
      expect(result).toBe('unknown error');
    });
  });

  describe('ErrorCode', () => {
    it('has all required v0.1 error codes', () => {
      expect(ErrorCode.CONTROLLER_UNREACHABLE).toBe('CONTROLLER_UNREACHABLE');
      expect(ErrorCode.CONTROLLER_UNAUTHORIZED).toBe('CONTROLLER_UNAUTHORIZED');
      expect(ErrorCode.CONTROLLER_TIMEOUT).toBe('CONTROLLER_TIMEOUT');
      expect(ErrorCode.VERGE_NOT_DETECTED).toBe('VERGE_NOT_DETECTED');
      expect(ErrorCode.PROFILE_NOT_FOUND).toBe('PROFILE_NOT_FOUND');
      expect(ErrorCode.GROUP_NOT_FOUND).toBe('GROUP_NOT_FOUND');
      expect(ErrorCode.OPERATION_NOT_ALLOWED).toBe('OPERATION_NOT_ALLOWED');
      expect(ErrorCode.PAYLOAD_LIMIT_EXCEEDED).toBe('PAYLOAD_LIMIT_EXCEEDED');
    });
  });
});
