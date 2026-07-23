import { describe, it, expect } from 'vitest';
import {
  redactString,
  redactUrlForDisplay,
  redactValue,
  redactValueWithSecrets,
  hasSensitiveData,
} from '../src/redaction.js';

describe('redaction', () => {
  describe('redactString', () => {
    it('redacts Bearer tokens', () => {
      const input = 'Authorization: Bearer abc123-secret';
      const result = redactString(input);
      expect(result).toBe('Authorization: Bearer ***');
    });

    it('redacts Bearer tokens containing +, /, and =', () => {
      const input = 'Authorization: Bearer abc+def/ghi==';
      const result = redactString(input);
      expect(result).toBe('Authorization: Bearer ***');
    });

    it('redacts URL userinfo credentials', () => {
      const input = 'https://private-user:private-password@example.invalid/path';
      const result = redactString(input);
      expect(result).toBe('https://***:***@example.invalid/path');
    });

    it('redacts subscription token params', () => {
      const input = 'https://example.com/sub?token=secret123';
      const result = redactString(input);
      expect(result).toContain('token=***');
      expect(result).not.toContain('secret123');
    });

    it('redacts API key params', () => {
      const input = 'https://api.example.com?api_key=mykey123';
      const result = redactString(input);
      expect(result).toContain('api_key=***');
    });

    it('does not modify clean strings', () => {
      const input = 'https://example.com/proxies';
      const result = redactString(input);
      expect(result).toBe(input);
    });
  });

  describe('redactValue', () => {
    it('redacts sensitive keys in objects', () => {
      const input = {
        host: '127.0.0.1',
        secret: 'my-secret-value',
        port: 9097,
      };
      const result = redactValue(input);
      expect(result.secret).toBe('***');
      expect(result.host).toBe('127.0.0.1');
      expect(result.port).toBe(9097);
    });

    it('redacts nested objects', () => {
      const input = {
        config: {
          'external-controller': '127.0.0.1:9097',
          secret: 'nested-secret',
        },
      };
      const result = redactValue(input);
      expect(result.config.secret).toBe('***');
      expect(result.config['external-controller']).toBe('127.0.0.1:9097');
    });

    it('redacts strings in arrays', () => {
      const input = ['Bearer token123', 'normal-string'];
      const result = redactValue(input);
      expect(result[0]).toBe('Bearer ***');
      expect(result[1]).toBe('normal-string');
    });

    it('handles null and undefined', () => {
      expect(redactValue(null)).toBeNull();
      expect(redactValue(undefined)).toBeUndefined();
    });

    it('redacts compound sensitive keys without hiding token file paths', () => {
      const result = redactValue({
        client_secret: 'client-value',
        refreshToken: 'refresh-value',
        webdav_password: 'webdav-value',
        subscriptionUrl: 'https://private.example.invalid/credential-path',
        tokenFile: '/tmp/credentials.json',
      });
      expect(result.client_secret).toBe('***');
      expect(result.refreshToken).toBe('***');
      expect(result.webdav_password).toBe('***');
      expect(result.subscriptionUrl).toBe('***');
      expect(result.tokenFile).toBe('/tmp/credentials.json');
    });

    it('removes exact runtime secrets echoed under innocuous keys', () => {
      const exactSecret = 'exact-runtime-secret-value';
      const result = redactValueWithSecrets({
        error: `remote peer echoed ${exactSecret}`,
        nested: [{ message: exactSecret }],
      }, [exactSecret]);
      expect(JSON.stringify(result)).not.toContain(exactSecret);
    });
  });

  describe('redactUrlForDisplay', () => {
    it('hides the host, path, query, fragment, and userinfo of configured URLs', () => {
      const result = redactUrlForDisplay(
        'https://user:password@private.example.invalid/secret/path?token=value#fragment',
      );
      expect(result).toBe('https://***');
      expect(result).not.toContain('private.example.invalid');
      expect(result).not.toContain('secret');
      expect(result).not.toContain('value');
    });

    it('fails closed for non-HTTP and malformed values', () => {
      expect(redactUrlForDisplay('file:///Users/alice/private')).toBe('***');
      expect(redactUrlForDisplay('not a URL')).toBe('***');
    });
  });

  describe('hasSensitiveData', () => {
    it('detects Bearer tokens', () => {
      expect(hasSensitiveData('Authorization: Bearer xyz')).toBe(true);
    });

    it('detects token params', () => {
      expect(hasSensitiveData('https://example.com?token=abc')).toBe(true);
    });

    it('returns false for clean strings', () => {
      expect(hasSensitiveData('https://example.com/version')).toBe(false);
    });
  });

  // v1.0 整改 P1-5: 节点凭据 URL 与本地敏感路径脱敏回归测试
  describe('P1-5: node credential URLs and local paths', () => {
    it('redacts ss:// node credential URLs', () => {
      const input = 'ss://aGVsbG86d29ybGQ=@example.invalid:8388';
      const result = redactString(input);
      expect(result).toBe('ss://***');
      expect(result).not.toContain('aGVsbG86d29ybGQ=');
    });

    it('redacts vmess:// node credential URLs', () => {
      const input = 'vmess://eyJ2IjoiMiIsInBzIjoidGVzdCJ9@example.invalid:443';
      const result = redactString(input);
      expect(result).toBe('vmess://***');
    });

    it('redacts trojan:// node credential URLs', () => {
      const input = 'trojan://password123@example.invalid:443';
      const result = redactString(input);
      expect(result).toBe('trojan://***');
      expect(result).not.toContain('password123');
    });

    it('redacts vless:// node credential URLs', () => {
      const input = 'vless://uuid-abc-123@example.invalid:443?type=tcp';
      const result = redactString(input);
      expect(result).toBe('vless://***');
    });

    it('redacts hysteria2:// node credential URLs', () => {
      const input = 'hysteria2://secret-pass@example.invalid:443';
      const result = redactString(input);
      expect(result).toBe('hysteria2://***');
    });

    it('redacts tuic:// node credential URLs', () => {
      const input = 'tuic://user:pass@example.invalid:443';
      const result = redactString(input);
      expect(result).toBe('tuic://***');
    });

    it('redacts macOS local user paths', () => {
      const input = '配置文件位于 /Users/alice/.config/clash/config.yaml';
      const result = redactString(input);
      expect(result).toBe('配置文件位于 /Users/***/.config/clash/config.yaml');
      expect(result).not.toContain('alice');
    });

    it('redacts Linux local user paths', () => {
      const input = 'Config at /home/bob/.config/clash/config.yaml';
      const result = redactString(input);
      expect(result).toContain('/home/***');
      expect(result).not.toContain('bob');
    });

    it('redacts Windows local user paths', () => {
      const input = 'Config at C:\\Users\\carol\\.config\\clash\\config.yaml';
      const result = redactString(input);
      expect(result).toContain('C:\\Users\\***');
      expect(result).not.toContain('carol');
    });

    it('detects node credential URLs via hasSensitiveData', () => {
      expect(hasSensitiveData('ss://secret@host:port')).toBe(true);
      expect(hasSensitiveData('vmess://base64@host:port')).toBe(true);
    });

    it('detects local user paths via hasSensitiveData', () => {
      expect(hasSensitiveData('/Users/someone/secret')).toBe(true);
      expect(hasSensitiveData('/home/user/secret')).toBe(true);
    });
  });
});
