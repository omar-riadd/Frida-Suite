import { describe, expect, it } from 'vitest';
import { DEFAULT_FILTERS, filterEvents } from '../../src/lib/filter';
import type { ParsedEvent } from '../../src/lib/parse';

describe('filterEvents()', () => {
  const sampleEvents: ParsedEvent[] = [
    {
      id: 1,
      timestamp: '2026-11-02T10:15:00.000+00:00',
      session_id: 's-1',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: { opmode: 'ENCRYPT', transformation: 'AES/CBC/PKCS5Padding' },
      result_summary: 'Cipher.init(ENCRYPT)',
    },
    {
      id: 2,
      timestamp: '2026-11-02T10:15:01.000+00:00',
      session_id: 's-1',
      hook: 'crypto.digest_digest',
      class: 'java.security.MessageDigest',
      method: 'digest',
      args: { algorithm: 'SHA-256' },
      result_summary: 'Digest computed',
    },
    {
      id: 3,
      timestamp: '2026-11-02T10:15:02.000+00:00',
      session_id: 's-1',
      hook: 'tamper.root_check',
      class: 'java.io.File',
      method: 'exists',
      args: { technique: 'file_exists', path: '/system/xbin/su' },
      result_summary: 'Root check: /system/xbin/su',
    },
    {
      id: 4,
      timestamp: '2026-11-02T10:15:03.000+00:00',
      session_id: 's-1',
      hook: 'tamper.ssl_pinning',
      class: 'okhttp3.CertificatePinner',
      method: 'check',
      args: { mechanism: 'okhttp_certificatepinner', hostname: 'api.bank.com' },
      result_summary: 'OkHttp pinning check',
    },
  ];

  it('returns all events when no filters are active', () => {
    const result = filterEvents(sampleEvents, DEFAULT_FILTERS);
    expect(result).toHaveLength(4);
  });

  it('filters by category list', () => {
    const cryptoOnly = filterEvents(sampleEvents, {
      ...DEFAULT_FILTERS,
      categories: ['crypto'],
    });
    expect(cryptoOnly).toHaveLength(2);
    expect(cryptoOnly.map((e) => e.id)).toEqual([1, 2]);

    const tamperOnly = filterEvents(sampleEvents, {
      ...DEFAULT_FILTERS,
      categories: ['tamper'],
    });
    expect(tamperOnly).toHaveLength(2);
    expect(tamperOnly.map((e) => e.id)).toEqual([3, 4]);
  });

  it('filters by specific hook list', () => {
    const result = filterEvents(sampleEvents, {
      ...DEFAULT_FILTERS,
      hooks: ['crypto.cipher_init', 'tamper.ssl_pinning'],
    });
    expect(result).toHaveLength(2);
    expect(result.map((e) => e.id)).toEqual([1, 4]);
  });

  it('filters by case-insensitive text matching hook, class, method, and summary', () => {
    // Matches class
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: 'messagedigest' }),
    ).toHaveLength(1);

    // Matches method
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: 'EXISTS' }),
    ).toHaveLength(1);

    // Matches result summary
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: 'pinning check' }),
    ).toHaveLength(1);
  });

  it('filters by matching text inside args values', () => {
    // Matches path in tamper args
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: '/system/xbin/su' }),
    ).toHaveLength(1);

    // Matches transformation
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: 'PKCS5Padding' }),
    ).toHaveLength(1);

    // Matches hostname
    expect(
      filterEvents(sampleEvents, { ...DEFAULT_FILTERS, text: 'api.bank.com' }),
    ).toHaveLength(1);
  });

  it('matches text that only appears inside stack_trace frames', () => {
    const withStacks: ParsedEvent[] = [
      ...sampleEvents,
      {
        id: 5,
        timestamp: '2026-11-02T10:15:04.000+00:00',
        session_id: 's-1',
        hook: 'crypto.cipher_do_final',
        class: 'javax.crypto.Cipher',
        method: 'doFinal',
        args: {},
        stack_trace: [
          'javax.crypto.Cipher.doFinal(Cipher.java:2056)',
          'com.example.bank.CryptoHelper.encryptPin(CryptoHelper.java:42)',
        ],
      },
      {
        id: 6,
        timestamp: '2026-11-02T10:15:05.000+00:00',
        session_id: 's-1',
        hook: 'crypto.cipher_do_final',
        args: {},
        stack_trace: [],
      },
    ];

    const result = filterEvents(withStacks, { ...DEFAULT_FILTERS, text: 'cryptohelper.encryptpin' });
    expect(result.map((e) => e.id)).toEqual([5]);

    // An empty stack trace never matches on its own
    expect(
      filterEvents(withStacks, { ...DEFAULT_FILTERS, text: 'no-such-frame' }),
    ).toHaveLength(0);
  });

  it('combines text, categories, and hooks with AND logic', () => {
    const result = filterEvents(sampleEvents, {
      text: 'Cipher',
      categories: ['crypto'],
      hooks: ['crypto.cipher_init'],
    });
    expect(result).toHaveLength(1);
    expect(result[0].id).toBe(1);

    // Text matches, but category excludes
    const noMatch = filterEvents(sampleEvents, {
      text: 'Cipher',
      categories: ['tamper'],
      hooks: [],
    });
    expect(noMatch).toHaveLength(0);
  });

  it('filters 50,000 synthetic events under 100ms budget', () => {
    const largeEvents: ParsedEvent[] = [];
    for (let i = 1; i <= 50000; i++) {
      largeEvents.push({
        id: i,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 's-perf',
        hook: i % 2 === 0 ? 'crypto.cipher_update' : 'tamper.root_check',
        class: i % 2 === 0 ? 'javax.crypto.Cipher' : 'java.io.File',
        method: i % 2 === 0 ? 'update' : 'exists',
        args: i % 2 === 0 ? { transformation: 'AES/CBC/PKCS5Padding' } : { path: '/su' },
        result_summary: `Event #${i}`,
      });
    }

    const t0 = performance.now();
    const result = filterEvents(largeEvents, {
      text: 'PKCS5',
      categories: ['crypto'],
      hooks: [],
    });
    const elapsed = performance.now() - t0;

    expect(result.length).toBe(25000);
    expect(elapsed).toBeLessThan(100);
  });
});
