import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseLines } from '../../src/lib/parse';
import { deriveStats } from '../../src/lib/stats';

describe('PCR-009 Shared Contract Verification', () => {
  const examplePath = path.resolve(__dirname, '../../../docs/examples/session-example.jsonl');
  const expectedPath = path.resolve(__dirname, '../../../docs/examples/expected-summary.json');

  const filesExist = fs.existsSync(examplePath) && fs.existsSync(expectedPath);

  it.runIf(filesExist)(
    'derives statistics matching docs/examples/expected-summary.json exactly',
    () => {
      const logContent = fs.readFileSync(examplePath, 'utf8');
      const expectedContent = fs.readFileSync(expectedPath, 'utf8');

      const lines = logContent.split('\n');
      const { events, errors } = parseLines(lines, 1);

      // Contract fixture must have 0 syntax/schema errors
      expect(errors).toHaveLength(0);

      const stats = deriveStats(events);
      const expected = JSON.parse(expectedContent);

      expect(stats.total_events).toBe(expected.total_events);
      expect(stats.counts_by_category).toEqual(expected.counts_by_category);
      expect(stats.counts_by_hook).toEqual(expected.counts_by_hook);
      expect(stats.distinct_algorithms).toEqual(expected.distinct_algorithms);
      expect(stats.tamper_checks).toEqual(expected.tamper_checks);
      expect(stats.capped_hooks).toEqual(expected.capped_hooks);
      expect(stats.tool_notes).toEqual(expected.tool_notes);
    },
  );

  it.skipIf(filesExist)('skips contract test with notice when example files are missing', () => {
    console.warn(
      'PCR-009 contract test skipped: docs/examples/session-example.jsonl or expected-summary.json is not present.',
    );
  });
});
