import { describe, expect, it } from 'vitest';
import { parseLanBindingOutput, parseSystemDnsServers } from '../src/system-verifiers.js';

describe('LAN binding output parser', () => {
  it('detects an all-interface macOS netstat listener', () => {
    const output = 'tcp46 0 0 *.7897 *.* LISTEN 0 0 131072 131072 verge-mihomo:1';
    expect(parseLanBindingOutput(output, 7897)).toEqual({
      boundToAll: true,
      boundToLocal: false,
    });
  });

  it('detects a localhost lsof listener', () => {
    const output = 'mihomo 1 user 10u IPv4 0t0 TCP 127.0.0.1:7897 (LISTEN)';
    expect(parseLanBindingOutput(output, 7897)).toEqual({
      boundToAll: false,
      boundToLocal: true,
    });
  });

  it('ignores established connections and listeners on another port', () => {
    const output = [
      'tcp4 0 0 127.0.0.1.7897 127.0.0.1.50000 ESTABLISHED',
      'tcp46 0 0 *.7898 *.* LISTEN',
    ].join('\n');
    expect(parseLanBindingOutput(output, 7897)).toEqual({
      boundToAll: false,
      boundToLocal: false,
    });
  });
});

describe('macOS DNS output parser', () => {
  it('accepts the current scutil format with whitespace before the colon', () => {
    expect(parseSystemDnsServers([
      'resolver #1',
      '  nameserver[0] : 114.114.114.114',
      '  nameserver[1] : 2001:4860:4860::8888',
    ].join('\n'))).toEqual(['114.114.114.114', '2001:4860:4860::8888']);
  });

  it('keeps compatibility with the compact legacy format', () => {
    expect(parseSystemDnsServers('nameserver[0]: 1.1.1.1')).toEqual(['1.1.1.1']);
  });
});
