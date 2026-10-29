import { useCallback, useEffect, useRef, useState } from 'react';
import {
  MAX_UNCONFIRMED_SIZE,
  parseStream,
  type ParsedEvent,
  type ParseError,
  type WorkerInMessage,
  type WorkerOutMessage,
} from './parse';

export type ParseStatus =
  | 'idle'
  | 'parsing'
  | 'partial'
  | 'done'
  | 'fatal'
  | 'needsConfirm';

export interface ParseProgress {
  bytes: number;
  total: number;
  percent: number;
}

export interface ParseFileResult {
  fileName: string;
  events: ParsedEvent[];
  errors: ParseError[];
}

export interface UseParseFileReturn {
  status: ParseStatus;
  progress: ParseProgress;
  fatalReason: string | null;
  partialErrors: ParseError[];
  result: ParseFileResult | null;
  parseFile: (file: File) => Promise<void>;
  confirmLargeFile: () => Promise<void>;
  loadSampleSession: () => Promise<void>;
  dismissFatal: () => void;
  proceedWithPartial: () => void;
  reset: () => void;
}

/**
 * Returns a ReadableStream for a File.
 * Falls back to FileReader for test environments (such as jsdom) where File.prototype.stream is absent.
 */
export function getFileStream(file: File): ReadableStream<Uint8Array> {
  if (typeof file.stream === 'function') {
    return file.stream();
  }

  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (typeof FileReader !== 'undefined') {
        const reader = new FileReader();
        reader.onload = () => {
          if (reader.result instanceof ArrayBuffer) {
            controller.enqueue(new Uint8Array(reader.result));
          } else if (typeof reader.result === 'string') {
            controller.enqueue(new TextEncoder().encode(reader.result));
          }
          controller.close();
        };
        reader.onerror = () => {
          controller.error(reader.error);
        };
        reader.readAsArrayBuffer(file);
      } else {
        controller.error(new Error('Neither File.stream nor FileReader is available'));
      }
    },
  });
}

export function useParseFile(): UseParseFileReturn {
  const [status, setStatus] = useState<ParseStatus>('idle');
  const [progress, setProgress] = useState<ParseProgress>({ bytes: 0, total: 0, percent: 0 });
  const [fatalReason, setFatalReason] = useState<string | null>(null);
  const [partialErrors, setPartialErrors] = useState<ParseError[]>([]);
  const [result, setResult] = useState<ParseFileResult | null>(null);
  const [pendingFile, setPendingFile] = useState<File | null>(null);

  const workerRef = useRef<Worker | null>(null);

  const terminateWorker = useCallback(() => {
    if (workerRef.current) {
      workerRef.current.terminate();
      workerRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      terminateWorker();
    };
  }, [terminateWorker]);

  const runDirectStreamParse = useCallback(async (file: File) => {
    try {
      const stream = getFileStream(file);
      const { events, errors } = await parseStream(stream, file.size, {
        onProgress: (bytes, total) => {
          const percent = total > 0 ? Math.min(100, Math.round((bytes / total) * 100)) : 0;
          setProgress({ bytes, total, percent });
        },
      });

      setProgress({ bytes: file.size, total: file.size, percent: 100 });
      if (errors.length > 0) {
        setStatus('partial');
        setPartialErrors(errors);
        setResult({ fileName: file.name, events, errors });
      } else {
        setStatus('done');
        setResult({ fileName: file.name, events, errors: [] });
      }
    } catch (err) {
      setStatus('fatal');
      setFatalReason(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const executeParse = useCallback(
    async (file: File, isConfirmedLarge = false) => {
      setPendingFile(file);
      setFatalReason(null);
      setPartialErrors([]);
      setProgress({ bytes: 0, total: file.size, percent: 0 });

      if (file.size === 0) {
        setStatus('fatal');
        setFatalReason('File is empty');
        return;
      }

      if (file.size > MAX_UNCONFIRMED_SIZE && !isConfirmedLarge) {
        setStatus('needsConfirm');
        return;
      }

      setStatus('parsing');

      // Check if Web Worker is supported in environment (falls back to direct parse in jsdom / tests)
      const isVitest =
        typeof (globalThis as { process?: { env?: Record<string, string> } }).process?.env?.VITEST !== 'undefined';
      const hasWorker =
        typeof window !== 'undefined' &&
        typeof window.Worker !== 'undefined' &&
        !isVitest;

      if (hasWorker) {
        terminateWorker();

        try {
          const worker = new Worker(
            new URL('../workers/parse.worker.ts', import.meta.url),
            { type: 'module' },
          );
          workerRef.current = worker;

          worker.onmessage = (e: MessageEvent<WorkerOutMessage>) => {
            const msg = e.data;
            if (msg.type === 'progress') {
              const percent =
                msg.total > 0
                  ? Math.min(100, Math.round((msg.bytes / msg.total) * 100))
                  : 0;
              setProgress({ bytes: msg.bytes, total: msg.total, percent });
            } else if (msg.type === 'needsConfirm') {
              setStatus('needsConfirm');
            } else if (msg.type === 'fatal') {
              setStatus('fatal');
              setFatalReason(msg.reason);
              terminateWorker();
            } else if (msg.type === 'done') {
              setProgress({ bytes: file.size, total: file.size, percent: 100 });
              if (msg.errors.length > 0) {
                setStatus('partial');
                setPartialErrors(msg.errors);
                setResult({ fileName: file.name, events: msg.events, errors: msg.errors });
              } else {
                setStatus('done');
                setResult({ fileName: file.name, events: msg.events, errors: [] });
              }
              terminateWorker();
            }
          };

          worker.onerror = (err) => {
            setStatus('fatal');
            setFatalReason(err.message || 'Worker encountered an unexpected error');
            terminateWorker();
          };

          const inMsg: WorkerInMessage = isConfirmedLarge
            ? { type: 'confirmLarge', file }
            : { type: 'parse', file };

          worker.postMessage(inMsg);
        } catch {
          await runDirectStreamParse(file);
        }
      } else {
        await runDirectStreamParse(file);
      }
    },
    [terminateWorker, runDirectStreamParse],
  );

  const parseFile = useCallback(
    async (file: File) => {
      await executeParse(file, false);
    },
    [executeParse],
  );

  const confirmLargeFile = useCallback(async () => {
    if (pendingFile) {
      await executeParse(pendingFile, true);
    }
  }, [pendingFile, executeParse]);

  const loadSampleSession = useCallback(async () => {
    try {
      const { default: text } = await import('../assets/sample-session.jsonl?raw');
      const file = new File([text], 'sample-session.jsonl', {
        type: 'application/x-ndjson',
      });
      await parseFile(file);
    } catch (err) {
      setStatus('fatal');
      setFatalReason(
        `Failed to load bundled sample session: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }, [parseFile]);

  const dismissFatal = useCallback(() => {
    setStatus('idle');
    setFatalReason(null);
  }, []);

  const proceedWithPartial = useCallback(() => {
    setStatus('done');
  }, []);

  const reset = useCallback(() => {
    terminateWorker();
    setStatus('idle');
    setProgress({ bytes: 0, total: 0, percent: 0 });
    setFatalReason(null);
    setPartialErrors([]);
    setResult(null);
    setPendingFile(null);
  }, [terminateWorker]);

  return {
    status,
    progress,
    fatalReason,
    partialErrors,
    result,
    parseFile,
    confirmLargeFile,
    loadSampleSession,
    dismissFatal,
    proceedWithPartial,
    reset,
  };
}
