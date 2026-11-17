import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  checkFatal,
  parseLines,
  parseStream,
  sortEvents,
  type ParsedEvent,
} from '../../src/lib/parse';

describe('parseLines()', () => {
  it('parses valid JSON lines and assigns line numbers as IDs', () => {
    const lines = [
      JSON.stringify({
        schema_version: 1,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 'sess-1',
        hook: 'session.start',
        args: {},
      }),
      JSON.stringify({
        schema_version: 1,
        timestamp: '2026-11-02T10:15:01.000+00:00',
        session_id: 'sess-1',
        hook: 'crypto.cipher_init',
        args: { opmode: 'ENCRYPT' },
      }),
    ];

    const { events, errors } = parseLines(lines, 10);
    expect(errors).toHaveLength(0);
    expect(events).toHaveLength(2);
    expect(events[0].id).toBe(10);
    expect(events[0].hook).toBe('session.start');
    expect(events[1].id).toBe(11);
    expect(events[1].hook).toBe('crypto.cipher_init');
  });

  it('skips empty and whitespace-only lines while incrementing line counter', () => {
    const lines = [
      '',
      '   ',
      JSON.stringify({
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 'sess-1',
        hook: 'session.start',
      }),
      '\t',
    ];

    const { events, errors } = parseLines(lines, 1);
    expect(errors).toHaveLength(0);
    expect(events).toHaveLength(1);
    expect(events[0].id).toBe(3);
  });

  it('handles Windows \\r\\n line endings by stripping \\r', () => {
    const lines = [
      JSON.stringify({
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 'sess-1',
        hook: 'crypto.cipher_init',
      }) + '\r',
    ];

    const { events, errors } = parseLines(lines, 1);
    expect(errors).toHaveLength(0);
    expect(events).toHaveLength(1);
    expect(events[0].hook).toBe('crypto.cipher_init');
  });

  it('records syntax error for malformed JSON with correct line number', () => {
    const lines = ['{"timestamp": "2026...', '{invalid json'];
    const { events, errors } = parseLines(lines, 5);
    expect(events).toHaveLength(0);
    expect(errors).toHaveLength(2);
    expect(errors[0].line).toBe(5);
    expect(errors[0].reason).toContain('Invalid JSON syntax');
    expect(errors[1].line).toBe(6);
  });

  it('records error for JSON that is not an object', () => {
    const lines = ['"just a string"', '12345', '[1, 2, 3]', 'null'];
    const { events, errors } = parseLines(lines, 1);
    expect(events).toHaveLength(0);
    expect(errors).toHaveLength(4);
    for (const err of errors) {
      expect(err.reason).toBe('Line is not a JSON object');
    }
  });

  it('records schema validation error when required envelope fields are missing', () => {
    const lines = [
      JSON.stringify({ session_id: 's1', hook: 'test' }), // missing timestamp
      JSON.stringify({ timestamp: 't1', hook: 'test' }), // missing session_id
      JSON.stringify({ timestamp: 't1', session_id: 's1' }), // missing hook
    ];
    const { events, errors } = parseLines(lines, 1);
    expect(events).toHaveLength(0);
    expect(errors).toHaveLength(3);
    expect(errors[0].line).toBe(1);
    expect(errors[0].reason).toContain('timestamp');
    expect(errors[1].line).toBe(2);
    expect(errors[1].reason).toContain('session_id');
    expect(errors[2].line).toBe(3);
    expect(errors[2].reason).toContain('hook');
  });
});

describe('malformed.jsonl fixture validation', () => {
  it('returns exactly 5 errors with correct line numbers from malformed.jsonl', () => {
    const fixturePath = path.resolve(__dirname, '../../fixtures/malformed.jsonl');
    const content = fs.readFileSync(fixturePath, 'utf8');
    const rawLines = content.split('\n');

    const { events, errors } = parseLines(rawLines, 1);

    expect(errors).toHaveLength(5);
    expect(events.length).toBeGreaterThanOrEqual(10);

    // Assert the 5 error line numbers match the 5 intentional corrupt lines in malformed.jsonl
    const errorLines = errors.map((e) => e.line);
    expect(errorLines).toEqual([4, 7, 9, 11, 13]);
  });
});

describe('sortEvents()', () => {
  it('performs stable sort by Date.parse(timestamp)', () => {
    const events: ParsedEvent[] = [
      {
        id: 1,
        timestamp: '2026-11-02T10:15:05.000+00:00',
        session_id: 's1',
        hook: 'hook.c',
        args: {},
      },
      {
        id: 2,
        timestamp: '2026-11-02T10:15:01.000+00:00',
        session_id: 's1',
        hook: 'hook.a',
        args: {},
      },
      {
        id: 3,
        timestamp: '2026-11-02T10:15:03.000+00:00',
        session_id: 's1',
        hook: 'hook.b1',
        args: {},
      },
      {
        id: 4,
        timestamp: '2026-11-02T10:15:03.000+00:00',
        session_id: 's1',
        hook: 'hook.b2',
        args: {},
      },
    ];

    const { sortedEvents, timestampErrors } = sortEvents(events);
    expect(timestampErrors).toHaveLength(0);
    expect(sortedEvents.map((e) => e.id)).toEqual([2, 3, 4, 1]);
    // Verifies stability for ties (id: 3 before id: 4)
    expect(sortedEvents[1].hook).toBe('hook.b1');
    expect(sortedEvents[2].hook).toBe('hook.b2');
  });

  it('sorts unparseable timestamps last and collects ParseError', () => {
    const events: ParsedEvent[] = [
      {
        id: 10,
        timestamp: 'not-a-valid-date',
        session_id: 's1',
        hook: 'hook.bad',
        args: {},
      },
      {
        id: 11,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 's1',
        hook: 'hook.good',
        args: {},
      },
    ];

    const { sortedEvents, timestampErrors } = sortEvents(events);
    expect(timestampErrors).toHaveLength(1);
    expect(timestampErrors[0].line).toBe(10);
    expect(timestampErrors[0].reason).toContain('Unparseable timestamp');
    expect(sortedEvents[0].id).toBe(11);
    expect(sortedEvents[1].id).toBe(10);
  });

  it('preserves stable original order when multiple events have unparseable timestamps', () => {
    const events: ParsedEvent[] = [
      {
        id: 1,
        timestamp: 'bad_timestamp_1',
        session_id: 's1',
        hook: 'hook.bad1',
        args: {},
      },
      {
        id: 2,
        timestamp: '2026-11-02T10:15:00.000+00:00',
        session_id: 's1',
        hook: 'hook.good',
        args: {},
      },
      {
        id: 3,
        timestamp: 'bad_timestamp_2',
        session_id: 's1',
        hook: 'hook.bad2',
        args: {},
      },
      {
        id: 4,
        timestamp: 'bad_timestamp_3',
        session_id: 's1',
        hook: 'hook.bad3',
        args: {},
      },
    ];

    const { sortedEvents, timestampErrors } = sortEvents(events);
    expect(timestampErrors).toHaveLength(3);
    expect(sortedEvents.map((e) => e.id)).toEqual([2, 1, 3, 4]);
  });
});

describe('checkFatal()', () => {
  it('identifies empty file as fatal', () => {
    expect(checkFatal(0)).toBe('File is empty');
  });

  it('identifies binary file containing NUL byte as fatal', () => {
    const binaryChunk = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0a]);
    expect(checkFatal(100, binaryChunk)).toBe('Binary file detected (contains NUL byte)');
  });

  it('returns null for valid text files', () => {
    const textChunk = new TextEncoder().encode('{"schema_version": 1}');
    expect(checkFatal(100, textChunk)).toBeNull();
  });
});

describe('parseStream() and chunk boundaries', () => {
  function createStreamFromChunks(chunks: string[]): ReadableStream<Uint8Array> {
    const encoder = new TextEncoder();
    let index = 0;
    return new ReadableStream({
      pull(controller) {
        if (index < chunks.length) {
          controller.enqueue(encoder.encode(chunks[index]));
          index++;
        } else {
          controller.close();
        }
      },
    });
  }

  it('correctly handles lines split across multiple chunk boundaries', async () => {
    const fullLine1 = JSON.stringify({
      schema_version: 1,
      timestamp: '2026-11-02T10:15:00.000+00:00',
      session_id: 's1',
      hook: 'session.start',
      args: {},
    });
    const fullLine2 = JSON.stringify({
      schema_version: 1,
      timestamp: '2026-11-02T10:15:01.000+00:00',
      session_id: 's1',
      hook: 'crypto.cipher_init',
      args: { opmode: 'ENCRYPT' },
    });

    // Deliberately split line 1 in the middle across chunk 1 and 2, and line 2 across chunk 2 and 3
    const chunk1 = fullLine1.slice(0, 20);
    const chunk2 = fullLine1.slice(20) + '\n' + fullLine2.slice(0, 15);
    const chunk3 = fullLine2.slice(15) + '\n';

    const totalBytes =
      new TextEncoder().encode(chunk1).length +
      new TextEncoder().encode(chunk2).length +
      new TextEncoder().encode(chunk3).length;

    const stream = createStreamFromChunks([chunk1, chunk2, chunk3]);
    const { events, errors } = await parseStream(stream, totalBytes);

    expect(errors).toHaveLength(0);
    expect(events).toHaveLength(2);
    expect(events[0].hook).toBe('session.start');
    expect(events[1].hook).toBe('crypto.cipher_init');
  });

  it('streams small.jsonl and reports incremental progress', async () => {
    const fixturePath = path.resolve(__dirname, '../../fixtures/small.jsonl');
    const content = fs.readFileSync(fixturePath);

    // Split file into 5 small chunks
    const chunkSize = Math.ceil(content.length / 5);
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < content.length; i += chunkSize) {
      chunks.push(content.subarray(i, Math.min(i + chunkSize, content.length)));
    }

    let chunkIdx = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (chunkIdx < chunks.length) {
          controller.enqueue(chunks[chunkIdx]);
          chunkIdx++;
        } else {
          controller.close();
        }
      },
    });

    const progressReports: number[] = [];
    const { events, errors } = await parseStream(stream, content.length, {
      onProgress: (bytes, total) => {
        progressReports.push(bytes);
        expect(total).toBe(content.length);
      },
      progressIntervalPct: 0.1,
    });

    expect(errors).toHaveLength(0);
    expect(events.length).toBeGreaterThanOrEqual(35);
    expect(progressReports.length).toBeGreaterThan(0);
    expect(progressReports[progressReports.length - 1]).toBe(content.length);
  });

  it('throws fatal error when streaming an empty file', async () => {
    const stream = createStreamFromChunks([]);
    await expect(parseStream(stream, 0)).rejects.toThrow('File is empty');
  });

  it('throws fatal error when streaming a binary file', async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0x00, 0x01, 0x02]));
        controller.close();
      },
    });
    await expect(parseStream(stream, 3)).rejects.toThrow('Binary file detected');
  });

  it('throws fatal error when streaming file with zero valid events', async () => {
    const stream = createStreamFromChunks(['\n', '   \n', '\n']);
    await expect(parseStream(stream, 6)).rejects.toThrow('No valid events found in file');
  });
});
