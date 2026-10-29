import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseLines, type ParsedEvent } from '../../src/lib/parse';
import { deriveStats, extractSessionMeta } from '../../src/lib/stats';

describe('extractSessionMeta()', () => {
  it('extracts metadata from session.start and session.end events', () => {
    const events: ParsedEvent[] = [
      {
        id: 1,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 's-1',
        hook: 'session.start',
        args: {
          package: 'com.example.bank',
          device_id: 'emulator-5554',
          mode: 'attach',
          framework: 'dalvik',
          tool_version: '0.1.0',
          frida_version: '17.21.0',
          limits: { max_events_per_hook: 500, max_logged_bytes: 512 },
          log_raw_keys: true,
          enabled_hooks: ['cipher', 'mac'],
        },
      },
      {
        id: 2,
        timestamp: '2026-11-02T10:15:10.000+00:00',
        session_id: 's-1',
        hook: 'session.end',
        args: {
          reason: 'normal',
          events_written: 0,
        },
      },
    ];

    const meta = extractSessionMeta('test.jsonl', events);
    expect(meta.package).toBe('com.example.bank');
    expect(meta.device_id).toBe('emulator-5554');
    expect(meta.mode).toBe('attach');
    expect(meta.framework).toBe('dalvik');
    expect(meta.tool_version).toBe('0.1.0');
    expect(meta.frida_version).toBe('17.21.0');
    expect(meta.limits?.max_events_per_hook).toBe(500);
    expect(meta.log_raw_keys).toBe(true);
    expect(meta.disabled_hooks).toContain('root_check');
    expect(meta.disabled_hooks).toContain('ssl_pinning');
    expect(meta.interrupted).toBe(false);
    expect(meta.damaged).toBe(false);
    expect(meta.multipleSessions).toBe(false);
  });

  it('infers package name from filename when session.start is absent', () => {
    const events: ParsedEvent[] = [
      {
        id: 1,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 'legacy-id',
        hook: 'crypto.cipher_init',
        args: { opmode: 'ENCRYPT' },
      },
    ];

    const meta = extractSessionMeta('com.insecurebankv2_20261102-101500.jsonl', events);
    expect(meta.package).toBe('com.insecurebankv2');
    expect(meta.framework).toBe('unknown');
    expect(meta.interrupted).toBe(false); // No false warning for legacy formats
  });

  it('flags interrupted sessions correctly', () => {
    const startedOnly: ParsedEvent[] = [
      {
        id: 1,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 's-1',
        hook: 'session.start',
        args: { package: 'com.example.bank' },
      },
    ];
    expect(extractSessionMeta('sess.jsonl', startedOnly).interrupted).toBe(true);

    const explicitInterrupted: ParsedEvent[] = [
      ...startedOnly,
      {
        id: 2,
        timestamp: '2026-11-02T10:15:05.000+00:00',
        session_id: 's-1',
        hook: 'session.end',
        args: { reason: 'interrupted', events_written: 0 },
      },
    ];
    expect(extractSessionMeta('sess.jsonl', explicitInterrupted).interrupted).toBe(true);
  });

  it('flags damaged sessions and multiple session IDs', () => {
    const events: ParsedEvent[] = [
      {
        id: 1,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 'session-A',
        hook: 'crypto.cipher_init',
        args: {},
      },
      {
        id: 2,
        timestamp: '2026-11-02T10:15:01.000+00:00',
        session_id: 'session-B',
        hook: 'session.end',
        args: { reason: 'normal', events_written: 50 }, // Disagrees with actual non-session count (1)
      },
    ];

    const meta = extractSessionMeta('sess.jsonl', events);
    expect(meta.damaged).toBe(true);
    expect(meta.multipleSessions).toBe(true);
  });
});

describe('deriveStats()', () => {
  it('correctly aggregates stats on small.jsonl fixture', () => {
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    const content = fs.readFileSync(fixturePath, 'utf8');
    const { events } = parseLines(content.split('\n'), 1);

    const stats = deriveStats(events);

    // Non-session events count
    expect(stats.total_events).toBeGreaterThanOrEqual(30);
    expect(stats.counts_by_category.crypto).toBeGreaterThan(0);
    expect(stats.counts_by_category.tamper).toBeGreaterThan(0);
    expect(stats.counts_by_category.session).toBeUndefined();

    // Distinct algorithms extracted and sorted
    expect(stats.distinct_algorithms).toContain('AES/CBC/PKCS5Padding');
    expect(stats.distinct_algorithms).toContain('HmacSHA256');
    expect(stats.distinct_algorithms).toContain('SHA-256');
    expect(stats.distinct_algorithms).toEqual([...stats.distinct_algorithms].sort());

    // Capped hooks
    expect(stats.capped_hooks).toHaveLength(1);
    expect(stats.capped_hooks[0].hook).toBe('crypto.cipher_update');
    expect(stats.capped_hooks[0].limit).toBe(500);
    expect(stats.capped_hooks_names.has('crypto.cipher_update')).toBe(true);

    // Tool notes
    expect(stats.tool_notes.length).toBeGreaterThanOrEqual(1);
    expect(stats.tool_notes[0].code).toBe('native_crypto_absent');

    // Tamper checks have proper keys
    const rootCheck = stats.tamper_checks.find((t) => t.hook === 'tamper.root_check');
    expect(rootCheck?.technique).toBeDefined();

    const emuCheck = stats.tamper_checks.find((t) => t.hook === 'tamper.emulator_check');
    expect(emuCheck?.field).toBe('FINGERPRINT');

    const sslCheck = stats.tamper_checks.find((t) => t.hook === 'tamper.ssl_pinning');
    expect(sslCheck?.mechanism).toBeDefined();
  });
});
