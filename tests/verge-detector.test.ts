import { describe, expect, it } from 'vitest';
import { resolveVergeLocation } from '../src/verge-detector.js';

describe('resolveVergeLocation', () => {
  it('returns the only detected standard config root', () => {
    expect(resolveVergeLocation(['/Applications/Clash Verge.app'], ['/config/standard'], '/fallback')).toEqual({
      ambiguous: false,
      configRoot: '/config/standard',
    });
  });

  it('returns a portable root when it is the only detected root', () => {
    expect(resolveVergeLocation(['/Applications/Clash Verge.app'], ['/portable/data'], '/portable/data')).toEqual({
      ambiguous: false,
      configRoot: '/portable/data',
    });
  });

  it('stops on multiple installations', () => {
    expect(resolveVergeLocation(['/Applications/Clash Verge.app', '/Users/example/Applications/Clash Verge.app'], ['/config'], '/fallback')).toEqual({
      ambiguous: true,
      configRoot: null,
    });
  });

  it('stops on multiple config roots', () => {
    expect(resolveVergeLocation(['/Applications/Clash Verge.app'], ['/config/standard', '/portable/data'], '/fallback')).toEqual({
      ambiguous: true,
      configRoot: null,
    });
  });

  it('deduplicates identical candidates', () => {
    expect(resolveVergeLocation(['/app', '/app'], ['/config', '/config'], '/fallback')).toEqual({
      ambiguous: false,
      configRoot: '/config',
    });
  });
});
