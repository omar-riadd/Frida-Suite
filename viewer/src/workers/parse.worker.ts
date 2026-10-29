import {
  MAX_UNCONFIRMED_SIZE,
  parseStream,
  type WorkerInMessage,
  type WorkerOutMessage,
} from '../lib/parse';

function postWorkerMessage(msg: WorkerOutMessage): void {
  self.postMessage(msg);
}

self.onmessage = async (e: MessageEvent<WorkerInMessage>): Promise<void> => {
  const data = e.data;
  if (!data || (data.type !== 'parse' && data.type !== 'confirmLarge')) {
    return;
  }

  const { file } = data;

  if (file.size === 0) {
    postWorkerMessage({ type: 'fatal', reason: 'File is empty' });
    return;
  }

  if (file.size > MAX_UNCONFIRMED_SIZE && data.type !== 'confirmLarge') {
    postWorkerMessage({ type: 'needsConfirm', total: file.size });
    return;
  }

  try {
    const { events, errors } = await parseStream(file.stream(), file.size, {
      onProgress: (bytes, total) => {
        postWorkerMessage({ type: 'progress', bytes, total });
      },
      progressIntervalPct: 0.05,
    });

    postWorkerMessage({
      type: 'done',
      events,
      errors,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    postWorkerMessage({
      type: 'fatal',
      reason: message || 'Failed to parse session file',
    });
  }
};
