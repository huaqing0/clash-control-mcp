import { describe, expect, it } from 'vitest';
import { toErrorResult, toResult } from '../src/server.js';

describe('MCP tool error result', () => {
  it('sets the protocol-level isError flag', () => {
    const result = toErrorResult({
      error: { code: 'CONFIRMATION_REQUIRED', message: 'Confirmation required' },
    });

    expect(result.isError).toBe(true);
    expect(result.content).toHaveLength(1);
    expect(result.content[0]).toMatchObject({ type: 'text' });
  });

  it('redacts sensitive values in error payloads', () => {
    const result = toErrorResult({ error: { secret: 'do-not-leak' } });
    const text = result.content[0]?.type === 'text' ? result.content[0].text : '';

    expect(text).not.toContain('do-not-leak');
    expect(text).toContain('***');
  });
});

describe('MCP structured status mapping', () => {
  it.each(['FAILED', 'TIMEOUT', 'RATE_LIMITED', 'BUSY'])(
    'marks %s results as protocol-level errors',
    (status) => {
      const result = toResult({ status, error: { code: status, message: 'not successful' } });
      expect(result.isError).toBe(true);
    },
  );

  it.each(['FAILED', 'UNVERIFIED', 'ROLLBACK_FAILED'])(
    'marks runtime state %s results as protocol-level errors',
    (state) => {
      const result = toResult({ state, error: { code: state, message: 'not successful' } });
      expect(result.isError).toBe(true);
    },
  );

  it('does not mark NOT_APPLICABLE as a protocol error', () => {
    const result = toResult({ status: 'NOT_APPLICABLE', error: { code: 'OPERATION_NOT_ALLOWED' } });
    expect(result.isError).not.toBe(true);
  });
});
