import { EventEnvelopeSchema, type EventEnvelope } from './schema';

export interface ParsedEvent extends EventEnvelope {
  id: number;
}

export interface ParseError {
  line: number;
  reason: string;
}

export interface ParseResult {
  events: ParsedEvent[];
  errors: ParseError[];
}

export const MAX_UNCONFIRMED_SIZE = 200 * 1024 * 1024; // 200 MB

/**
 * Pure function to parse a collection of line strings into typed events and error records.
 * Empty or whitespace-only lines are skipped (line counter increments, no error).
 * Windows line endings (\r\n) have \r stripped.
 */
export function parseLines(lines: Iterable<string>, startLine = 1): ParseResult {
  const events: ParsedEvent[] = [];
  const errors: ParseError[] = [];
  let currentLine = startLine;

  for (const line of lines) {
    const raw = line.replace(/\r$/, '');
    if (raw.trim().length === 0) {
      currentLine++;
      continue;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      errors.push({
        line: currentLine,
        reason: 'Invalid JSON syntax',
      });
      currentLine++;
      continue;
    }

    if (typeof parsedJson !== 'object' || parsedJson === null || Array.isArray(parsedJson)) {
      errors.push({
        line: currentLine,
        reason: 'Line is not a JSON object',
      });
      currentLine++;
      continue;
    }

    const envelopeResult = EventEnvelopeSchema.safeParse(parsedJson);
    if (!envelopeResult.success) {
      const issueMsgs = envelopeResult.error.issues
        .map((issue) => `${issue.path.join('.') || 'root'}: ${issue.message}`)
        .join(', ');
      errors.push({
        line: currentLine,
        reason: issueMsgs || 'Schema validation error',
      });
      currentLine++;
      continue;
    }

    events.push({
      ...envelopeResult.data,
      id: currentLine,
    });
    currentLine++;
  }

  return { events, errors };
}

export interface SortEventsResult {
  sortedEvents: ParsedEvent[];
  timestampErrors: ParseError[];
}

/**
 * Stable sort by Date.parse(timestamp).
 * Ties keep original file order.
 * Unparseable timestamps sort last (Infinity) and emit a ParseError.
 */
export function sortEvents(events: ParsedEvent[]): SortEventsResult {
  const timestampErrors: ParseError[] = [];

  const items = events.map((event, index) => {
    const time = Date.parse(event.timestamp);
    if (Number.isNaN(time)) {
      timestampErrors.push({
        line: event.id,
        reason: `Unparseable timestamp: "${event.timestamp}"`,
      });
      return { event, time: Number.MAX_SAFE_INTEGER - (events.length - index) };
    }
    return { event, time };
  });

  // Array.prototype.sort is guaranteed stable in ECMAScript 2019+
  items.sort((a, b) => a.time - b.time);

  return {
    sortedEvents: items.map((item) => item.event),
    timestampErrors,
  };
}

/**
 * Validates initial file properties for fatal conditions.
 */
export function checkFatal(fileSize: number, firstChunk?: Uint8Array): string | null {
  if (fileSize === 0) {
    return 'File is empty';
  }
  if (firstChunk) {
    // Check for NUL byte (0x00) indicating binary data
    for (let i = 0; i < firstChunk.length; i++) {
      if (firstChunk[i] === 0) {
        return 'Binary file detected (contains NUL byte)';
      }
    }
  }
  return null;
}

export type WorkerInMessage =
  | { type: 'parse'; file: File }
  | { type: 'confirmLarge'; file: File };

export type WorkerOutMessage =
  | { type: 'progress'; bytes: number; total: number }
  | { type: 'done'; events: ParsedEvent[]; errors: ParseError[] }
  | { type: 'fatal'; reason: string }
  | { type: 'needsConfirm'; total: number };

export interface StreamingParseOptions {
  onProgress?: (bytes: number, total: number) => void;
  progressIntervalPct?: number; // default 5%
}

/**
 * Reads a ReadableStream<Uint8Array> incrementally, chunking across newlines
 * and accumulating parsed events and errors without keeping the raw text in memory.
 */
export async function parseStream(
  stream: ReadableStream<Uint8Array>,
  totalBytes: number,
  options: StreamingParseOptions = {},
): Promise<{ events: ParsedEvent[]; errors: ParseError[] }> {
  const initialFatal = checkFatal(totalBytes);
  if (initialFatal) {
    throw new Error(initialFatal);
  }

  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8');
  let remainder = '';
  let lineNum = 1;
  const allEvents: ParsedEvent[] = [];
  const allErrors: ParseError[] = [];

  let bytesRead = 0;
  let lastReportedBytes = 0;
  const progressPct = options.progressIntervalPct ?? 0.05;
  const reportStep = Math.max(64 * 1024, Math.floor(totalBytes * progressPct));

  let isFirstChunk = true;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }

      if (value) {
        if (isFirstChunk) {
          const fatalErr = checkFatal(totalBytes, value);
          if (fatalErr) {
            throw new Error(fatalErr);
          }
          isFirstChunk = false;
        }

        bytesRead += value.byteLength;
        const textChunk = decoder.decode(value, { stream: true });
        const combined = remainder + textChunk;
        const lines = combined.split('\n');
        remainder = lines.pop() ?? '';

        if (lines.length > 0) {
          const { events, errors } = parseLines(lines, lineNum);
          allEvents.push(...events);
          allErrors.push(...errors);
          lineNum += lines.length;
        }

        if (bytesRead - lastReportedBytes >= reportStep && options.onProgress) {
          options.onProgress(bytesRead, totalBytes);
          lastReportedBytes = bytesRead;
        }
      }
    }

    // Flush any remaining trailing text
    const finalDecoded = decoder.decode();
    const trailing = remainder + finalDecoded;
    if (trailing.trim().length > 0) {
      const { events, errors } = parseLines([trailing], lineNum);
      allEvents.push(...events);
      allErrors.push(...errors);
    }
  } finally {
    reader.releaseLock();
  }

  if (allEvents.length === 0) {
    throw new Error('No valid events found in file');
  }

  // Stable sort by timestamp at the end
  const { sortedEvents, timestampErrors } = sortEvents(allEvents);
  allErrors.push(...timestampErrors);

  // Final progress notification
  if (options.onProgress && bytesRead > lastReportedBytes) {
    options.onProgress(totalBytes, totalBytes);
  }

  return { events: sortedEvents, errors: allErrors };
}
