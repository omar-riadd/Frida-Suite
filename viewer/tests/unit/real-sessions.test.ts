import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseLines } from '../../src/lib/parse';
import { EventEnvelopeSchema } from '../../src/lib/schema';

describe('Real Session Validation & Sanitization Guard', () => {
  const sampleSessionPath = path.resolve(__dirname, '../../src/assets/sample-session.jsonl');
  const realFixturesDir = path.resolve(__dirname, '../../fixtures/real');

  // Allowed synthetic repeating hex patterns for lab/demo sessions
  const SYNTHETIC_HEX_PATTERN =
    /^(?:(?:deadbeef)+(?:dead)?|(?:feedface)+|(?:00112233445566778899aabbccddeeff)+|(?:0102030405060708090a0b0c(?:0d0e0f10)?)+|(?:1234567890abcdef)+|(?:0123456789abcdef)+|(?:fedcba9876543210)+|(?:61)+|(?:62)+|(?:abcdef)+)$/i;

  describe('Committed Sample Session Sanitization Guard', () => {
    it('exists and adheres to the <= 300 event budget', () => {
      expect(fs.existsSync(sampleSessionPath)).toBe(true);
      const lines = fs
        .readFileSync(sampleSessionPath, 'utf8')
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean);

      expect(lines.length).toBeGreaterThan(0);
      expect(lines.length).toBeLessThanOrEqual(300);
    });

    it('passes base event schema with 0 parse errors', () => {
      const content = fs.readFileSync(sampleSessionPath, 'utf8');
      const lines = content.split('\n');
      const { events, errors } = parseLines(lines, 1);

      expect(errors).toHaveLength(0);
      expect(events.length).toBeGreaterThan(0);

      // Verify each event conforms to EventEnvelopeSchema
      for (const ev of events) {
        const parsed = EventEnvelopeSchema.safeParse(ev);
        expect(parsed.success).toBe(true);
      }
    });

    it('ensures device_id is sanitized to emulator-5554', () => {
      const content = fs.readFileSync(sampleSessionPath, 'utf8');
      const lines = content.split('\n');
      const { events } = parseLines(lines, 1);

      const startEvent = events.find((e) => e.hook === 'session.start');
      expect(startEvent).toBeDefined();
      expect(startEvent?.args?.device_id).toBe('emulator-5554');
    });

    it('ensures all *_hex fields strictly use synthetic fake patterns', () => {
      const content = fs.readFileSync(sampleSessionPath, 'utf8');
      const lines = content.split('\n');
      const { events } = parseLines(lines, 1);

      let hexFieldCount = 0;

      for (const ev of events) {
        if (!ev.args || typeof ev.args !== 'object') continue;
        for (const [key, value] of Object.entries(ev.args)) {
          if (key.endsWith('_hex') && typeof value === 'string') {
            hexFieldCount++;
            const isSynthetic = SYNTHETIC_HEX_PATTERN.test(value);
            expect(
              isSynthetic,
              `Field "${key}" with value "${value.slice(0, 32)}..." in hook "${ev.hook}" must match synthetic patterns`,
            ).toBe(true);
          }
        }
      }

      // Assert that we actively verified multiple hex fields
      expect(hexFieldCount).toBeGreaterThanOrEqual(10);
    });
  });

  describe('Dynamic Real Session Scanner (viewer/fixtures/real/)', () => {
    const hasRealDir = fs.existsSync(realFixturesDir);
    const realFiles = hasRealDir
      ? fs.readdirSync(realFixturesDir).filter((f) => f.endsWith('.jsonl'))
      : [];

    it.runIf(hasRealDir && realFiles.length > 0)(
      'validates all real sessions in fixtures/real with 0 schema errors',
      () => {
        for (const file of realFiles) {
          const filePath = path.join(realFixturesDir, file);
          const content = fs.readFileSync(filePath, 'utf8');
          const lines = content.split('\n');
          const { events, errors } = parseLines(lines, 1);

          expect(
            errors,
            `File ${file} should have zero parse errors`,
          ).toHaveLength(0);
          expect(events.length).toBeGreaterThan(0);

          for (const ev of events) {
            expect(typeof ev.hook).toBe('string');
            expect(ev.hook.length).toBeGreaterThan(0);
          }
        }
      },
    );

    it.skipIf(hasRealDir && realFiles.length > 0)(
      'skips real fixtures test when viewer/fixtures/real/ is empty or absent',
      () => {
        // Optional lab directory is clean and gitignored
        expect(true).toBe(true);
      },
    );
  });
});
