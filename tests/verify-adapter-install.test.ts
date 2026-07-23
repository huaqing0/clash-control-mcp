import { describe, expect, it } from 'vitest';
import {
  parseListenerPids,
  parseProcessIdentity,
} from '../scripts/verify-adapter-install.mjs';

describe('Adapter listener identity parsing', () => {
  it('requires one stable numeric listener PID', () => {
    expect(parseListenerPids('p3333\np3333\n')).toEqual([3333]);
    expect(parseListenerPids('p3333\np4444\n')).toEqual([3333, 4444]);
    expect(parseListenerPids('cclash-verge\nn127.0.0.1:33331\n')).toEqual([]);
  });

  it('parses the current uid and executable path without truncating spaces', () => {
    expect(parseProcessIdentity(
      '  501 /Applications/Clash Verge.app/Contents/MacOS/clash-verge\n',
    )).toEqual({
      uid: 501,
      executable: '/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
    });
    expect(() => parseProcessIdentity('not-a-process')).toThrow(/cannot parse/);
  });
});
