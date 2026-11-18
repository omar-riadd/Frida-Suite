import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  category,
  EventEnvelopeSchema,
  hookArgs,
  parseArgs,
} from '../../src/lib/schema';

describe('EventEnvelopeSchema', () => {
  it('validates a complete event envelope', () => {
    const raw = {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:03.123+00:00',
      session_id: '3a1f318a-43dd-44cb-892a-bbaf4515fd68',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: { opmode: 'ENCRYPT', transformation: 'AES/CBC/PKCS5Padding' },
      result_summary: 'Cipher initialized',
      stack_trace: ['com.example.bank.Crypto.encrypt(Crypto.java:42)'],
      truncated: ['args.input_hex'],
      extra_future_field: 'allowed',
    };

    const parsed = EventEnvelopeSchema.parse(raw);
    expect(parsed.schema_version).toBe(1);
    expect(parsed.hook).toBe('crypto.cipher_init');
    expect(parsed.session_id).toBe('3a1f318a-43dd-44cb-892a-bbaf4515fd68');
    expect((parsed as Record<string, unknown>).extra_future_field).toBe('allowed');
  });

  it('allows optional fields to be omitted', () => {
    const raw = {
      timestamp: '2026-11-02T10:15:03.123+00:00',
      session_id: 'legacy-session-001',
      hook: 'crypto.cipher_init',
    };

    const parsed = EventEnvelopeSchema.parse(raw);
    expect(parsed.timestamp).toBe('2026-11-02T10:15:03.123+00:00');
    expect(parsed.schema_version).toBeUndefined();
    expect(parsed.args).toEqual({});
  });

  it('rejects an envelope missing timestamp', () => {
    const raw = {
      session_id: 'id-123',
      hook: 'crypto.cipher_init',
    };
    expect(() => EventEnvelopeSchema.parse(raw)).toThrow();
  });

  it('rejects an envelope missing session_id', () => {
    const raw = {
      timestamp: '2026-11-02T10:15:03.123+00:00',
      hook: 'crypto.cipher_init',
    };
    expect(() => EventEnvelopeSchema.parse(raw)).toThrow();
  });

  it('rejects an envelope missing hook', () => {
    const raw = {
      timestamp: '2026-11-02T10:15:03.123+00:00',
      session_id: 'id-123',
    };
    expect(() => EventEnvelopeSchema.parse(raw)).toThrow();
  });
});

describe('category()', () => {
  it('extracts the category prefix before the first dot', () => {
    expect(category('crypto.cipher_init')).toBe('crypto');
    expect(category('tamper.root_check')).toBe('tamper');
    expect(category('session.start')).toBe('session');
    expect(category('custom.algo.nested')).toBe('custom');
  });

  it('falls back to "other" when no prefix dot exists or hook is empty', () => {
    expect(category('nohook')).toBe('other');
    expect(category('.startsWithDot')).toBe('other');
    expect(category('')).toBe('other');
  });
});

describe('parseArgs() and hookArgs registry', () => {
  it('contains all canonical hook definitions', () => {
    expect(hookArgs['session.start']).toBeDefined();
    expect(hookArgs['session.end']).toBeDefined();
    expect(hookArgs['session.suppressed']).toBeDefined();
    expect(hookArgs['session.note']).toBeDefined();
    expect(hookArgs['crypto.cipher_init']).toBeDefined();
    expect(hookArgs['crypto.cipher_dofinal']).toBeDefined();
    expect(hookArgs['crypto.mac_dofinal']).toBeDefined();
    expect(hookArgs['crypto.digest_digest']).toBeDefined();
    expect(hookArgs['crypto.keygen_generatekey']).toBeDefined();
    expect(hookArgs['crypto.native_evp_update']).toBeDefined();
    expect(hookArgs['tamper.root_check']).toBeDefined();
    expect(hookArgs['tamper.debugger_check']).toBeDefined();
    expect(hookArgs['tamper.emulator_check']).toBeDefined();
    expect(hookArgs['tamper.ssl_pinning']).toBeDefined();
  });

  it('validates session.start arguments', () => {
    const valid = {
      package: 'com.example.bank',
      device_id: 'emulator-5554',
      mode: 'attach',
      framework: 'dalvik',
      tool_version: '0.1.0',
      frida_version: '17.21.0',
      limits: { max_events_per_hook: 500, max_logged_bytes: 512 },
      log_raw_keys: true,
      enabled_hooks: ['cipher'],
    };
    const res = parseArgs('session.start', valid);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect((res.data as typeof valid).package).toBe('com.example.bank');
    }
  });

  it('validates crypto.cipher_init arguments with valid opmode', () => {
    const valid = {
      transformation: 'AES/CBC/PKCS5Padding',
      opmode: 'ENCRYPT',
      key_hex: '00112233',
    };
    const res = parseArgs('crypto.cipher_init', valid);
    expect(res.ok).toBe(true);
  });

  it('rejects crypto.cipher_init arguments with invalid opmode', () => {
    const invalid = {
      opmode: 'INVALID_OPMODE',
    };
    const res = parseArgs('crypto.cipher_init', invalid);
    expect(res.ok).toBe(false);
  });

  it('validates tamper.ssl_pinning arguments (runtime & static)', () => {
    const runtime = {
      mechanism: 'okhttp_certificatepinner',
      hostname: 'api.bank.com',
      source: 'runtime',
    };
    expect(parseArgs('tamper.ssl_pinning', runtime).ok).toBe(true);

    const staticFinding = {
      mechanism: 'network_security_config',
      source: 'static',
    };
    expect(parseArgs('tamper.ssl_pinning', staticFinding).ok).toBe(true);
  });

  it('returns ok: false for unknown hook names', () => {
    const res = parseArgs('unregistered.hook', { some: 'value' });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.message).toContain('Unknown or unmodeled hook');
    }
  });
});

describe('Generated fixtures validation', () => {
  const fixturesDir = path.resolve(__dirname, '../../fixtures');

  function readLines(filename: string): string[] {
    const filePath = path.join(fixturesDir, filename);
    const content = fs.readFileSync(filePath, 'utf8');
    return content.trim().split('\n').filter((l) => l.trim().length > 0);
  }

  it('validates all lines in small.jsonl', () => {
    const lines = readLines('small.jsonl');
    expect(lines.length).toBeGreaterThanOrEqual(35);

    let foundTruncated = false;
    let foundSuppressed = false;
    let foundNote = false;

    for (const line of lines) {
      const json = JSON.parse(line);
      const parsed = EventEnvelopeSchema.parse(json);

      if (parsed.hook in hookArgs) {
        const argsResult = parseArgs(parsed.hook, parsed.args);
        expect(argsResult.ok).toBe(true);
      }

      if (parsed.truncated && parsed.truncated.length > 0) {
        foundTruncated = true;
      }
      if (parsed.hook === 'session.suppressed') {
        foundSuppressed = true;
      }
      if (parsed.hook === 'session.note') {
        foundNote = true;
      }
    }

    expect(foundTruncated).toBe(true);
    expect(foundSuppressed).toBe(true);
    expect(foundNote).toBe(true);
  });

  it('validates flutter.jsonl', () => {
    const lines = readLines('flutter.jsonl');
    expect(lines.length).toBe(3);

    for (const line of lines) {
      const json = JSON.parse(line);
      const parsed = EventEnvelopeSchema.parse(json);
      const argsResult = parseArgs(parsed.hook, parsed.args);
      expect(argsResult.ok).toBe(true);
    }
  });

  it('validates unknown-hook.jsonl against envelope schema', () => {
    const lines = readLines('unknown-hook.jsonl');
    expect(lines.length).toBe(4);

    for (const line of lines) {
      const json = JSON.parse(line);
      const parsed = EventEnvelopeSchema.parse(json);
      expect(parsed.session_id).toBeDefined();
    }
  });

  it('validates old-format.jsonl without schema_version or session.* markers', () => {
    const lines = readLines('old-format.jsonl');
    expect(lines.length).toBe(3);

    for (const line of lines) {
      const json = JSON.parse(line);
      const parsed = EventEnvelopeSchema.parse(json);
      expect(parsed.schema_version).toBeUndefined();
      expect(parsed.hook.startsWith('session.')).toBe(false);
    }
  });

  it('identifies exactly 5 errors in malformed.jsonl', () => {
    const lines = readLines('malformed.jsonl');
    let errors = 0;

    for (const line of lines) {
      try {
        const json = JSON.parse(line);
        if (typeof json !== 'object' || json === null || Array.isArray(json)) {
          errors++;
          continue;
        }
        EventEnvelopeSchema.parse(json);
      } catch {
        errors++;
      }
    }

    expect(errors).toBe(5);
  });
});

describe('schemas for the KDF, signature, keystore, random and AEAD hooks', () => {
  // Shapes match what hooks/crypto.js and hooks/crypto_native.js emit (see tests/test_crypto_*.py).
  const samples: Record<string, unknown> = {
    'crypto.kdf_generatesecret': {
      algorithm: 'PBKDF2WithHmacSHA1', iteration_count: 1000, key_length_bits: 256,
      salt_len: 2, salt_hex: 'abcd', password_len: 7, derived_key_hex: '[redacted]', key_fingerprint: '0a1b2c3d',
    },
    'crypto.signature_init': { algorithm: 'SHA256withRSA', mode: 'SIGN', key_algorithm: 'RSA' },
    'crypto.signature_sign': { algorithm: 'SHA256withRSA', signature_len: 256 },
    'crypto.signature_verify': { algorithm: 'SHA256withRSA', verified: true },
    'crypto.keypair_generate': { algorithm: 'RSA', key_bits: 2048, provider: 'AndroidOpenSSL' },
    'crypto.keystore_getinstance': { type: 'AndroidKeyStore' },
    'crypto.keystore_access': { operation: 'getKey', alias: 'k1', type: 'AndroidKeyStore', key_algorithm: 'AES', found: true },
    'crypto.keystore_keyspec': {
      alias: 'auth_key', purposes: ['ENCRYPT', 'DECRYPT'], key_size: 256, block_modes: ['GCM'],
      paddings: ['NoPadding'], digests: [], user_auth_required: false, strongbox_backed: false,
    },
    'crypto.securerandom_seed': { method: 'setSeed', seed_len: 8, seed_hex: '[redacted]' },
    'crypto.cipher_update_aad': { input_len: 12, input_hex: '00' },
    'crypto.native_aead': {
      function: 'EVP_AEAD_CTX_seal', library: 'libcrypto.so', direction: 'seal', len: 3,
      nonce_hex: '01'.repeat(12), ad_len: 5, data_hex: '686921', ok: true, output_len: 19, output_hex: 'c1c2',
    },
    'crypto.cipher_init': { opmode: 'UNKNOWN', transformation: 'AES/GCM/NoPadding', tag_len_bits: 128 },
  };

  for (const [hook, args] of Object.entries(samples)) {
    it(`accepts ${hook}`, () => {
      expect(parseArgs(hook, args).ok).toBe(true);
    });
  }

  it('rejects a malformed signature_init mode', () => {
    expect(parseArgs('crypto.signature_init', { algorithm: 'x', mode: 'BOTH' }).ok).toBe(false);
  });
});

describe('cipher_init opmode pattern', () => {
  it.each(['ENCRYPT', 'UNWRAP', 'UNKNOWN', 'OPMODE_7'])('accepts %s', (opmode) => {
    expect(parseArgs('crypto.cipher_init', { opmode }).ok).toBe(true);
  });
  it.each(['INVALID_OPMODE', 'OPMODE_', 'encrypt'])('rejects %s', (opmode) => {
    expect(parseArgs('crypto.cipher_init', { opmode }).ok).toBe(false);
  });
});
