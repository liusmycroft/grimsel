// Lightweight fetch-based SSE stream reader with Bearer header, Last-Event-ID, and exponential-backoff reconnect.

export interface SseEvent {
  event: string;
  id?: string;
  data: string;
}

/**
 * Pure incremental SSE frame parser for unit testing and ReadableStream consumption.
 */
export class SseParser {
  private buffer = '';
  private eventName = 'message';
  private eventId: string | undefined = undefined;
  private dataLines: string[] = [];

  feed(chunk: string): SseEvent[] {
    this.buffer += chunk;
    const events: SseEvent[] = [];

    let newlineIdx = this.buffer.indexOf('\n');
    while (newlineIdx !== -1) {
      let line = this.buffer.slice(0, newlineIdx);
      this.buffer = this.buffer.slice(newlineIdx + 1);
      if (line.endsWith('\r')) {
        line = line.slice(0, -1);
      }

      if (line === '') {
        if (this.dataLines.length > 0) {
          events.push({
            event: this.eventName || 'message',
            id: this.eventId,
            data: this.dataLines.join('\n'),
          });
        }
        this.eventName = 'message';
        this.eventId = undefined;
        this.dataLines = [];
      } else if (!line.startsWith(':')) {
        const colonIdx = line.indexOf(':');
        const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
        let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
        if (value.startsWith(' ')) {
          value = value.slice(1);
        }
        if (field === 'event') {
          this.eventName = value;
        } else if (field === 'id') {
          this.eventId = value;
        } else if (field === 'data') {
          this.dataLines.push(value);
        }
      }

      newlineIdx = this.buffer.indexOf('\n');
    }

    return events;
  }

  flush(): SseEvent[] {
    if (this.buffer.length > 0) {
      return this.feed('\n\n');
    }
    if (this.dataLines.length > 0) {
      const evt: SseEvent = {
        event: this.eventName || 'message',
        id: this.eventId,
        data: this.dataLines.join('\n'),
      };
      this.eventName = 'message';
      this.eventId = undefined;
      this.dataLines = [];
      return [evt];
    }
    return [];
  }
}

export interface StreamSseOptions {
  url: string;
  headers?: Record<string, string>;
  signal: AbortSignal;
  onEvent: (event: SseEvent) => void;
  onOpen?: () => void;
  onClose?: () => void;
  onError?: (err: Error) => void;
}

export async function streamSse({
  url,
  headers,
  signal,
  onEvent,
  onOpen,
  onClose,
  onError,
}: StreamSseOptions): Promise<void> {
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'text/event-stream',
        ...headers,
      },
      signal,
    });

    if (!response.ok) {
      let msg = `SSE connection failed with HTTP ${response.status}`;
      try {
        const text = await response.text();
        if (text) msg = `${msg}: ${text.slice(0, 200)}`;
      } catch {
        // ignore body read error
      }
      throw new Error(msg);
    }

    onOpen?.();

    const reader = response.body?.getReader();
    if (!reader) {
      throw new Error('ReadableStream not available in SSE response');
    }

    const decoder = new TextDecoder('utf-8');
    const parser = new SseParser();

    while (!signal.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      const text = decoder.decode(value, { stream: true });
      for (const evt of parser.feed(text)) {
        onEvent(evt);
      }
    }

    const tail = decoder.decode();
    if (tail) {
      for (const evt of parser.feed(tail)) {
        onEvent(evt);
      }
    }
    for (const evt of parser.flush()) {
      onEvent(evt);
    }
    if (!signal.aborted) {
      onClose?.();
    }
  } catch (err) {
    if (signal.aborted) return;
    onClose?.();
    onError?.(err instanceof Error ? err : new Error(String(err)));
  }
}

export interface ReconnectingSseOptions extends StreamSseOptions {
  initialLastEventId?: string;
  /** Dynamic Last-Event-ID provider (e.g. contiguous watermark). When provided, prevents raw evt.id from overriding it. */
  getLastEventId?: () => string | undefined;
  initialDelayMs?: number;
  maxDelayMs?: number;
  maxRetries?: number;
}

function waitAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve(false);
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Streams SSE with automatic exponential backoff reconnection and Last-Event-ID tracking.
 */
export async function streamSseWithReconnect({
  url,
  headers,
  signal,
  onEvent,
  onOpen,
  onClose,
  onError,
  initialLastEventId,
  getLastEventId,
  initialDelayMs = 1000,
  maxDelayMs = 15000,
  maxRetries = Infinity,
}: ReconnectingSseOptions): Promise<void> {
  let lastEventId: string | undefined = initialLastEventId;
  let attempt = 0;

  while (!signal.aborted && attempt <= maxRetries) {
    let opened = false;
    const effectiveLastEventId = getLastEventId ? getLastEventId() : lastEventId;
    const reqHeaders: Record<string, string> = {
      ...headers,
      ...(effectiveLastEventId ? { 'Last-Event-ID': effectiveLastEventId } : {}),
    };

    await streamSse({
      url,
      headers: reqHeaders,
      signal,
      onOpen: () => {
        opened = true;
        attempt = 0;
        onOpen?.();
      },
      onClose: () => {
        onClose?.();
      },
      onError: (err) => {
        onError?.(err);
      },
      onEvent: (evt) => {
        if (!getLastEventId && evt.id) {
          lastEventId = evt.id;
        }
        onEvent(evt);
      },
    });

    if (signal.aborted) return;

    attempt += 1;
    if (attempt > maxRetries) return;
    const delay = Math.min(maxDelayMs, initialDelayMs * Math.pow(2, Math.max(0, attempt - 1)));
    const keepGoing = await waitAbortable(opened ? initialDelayMs : delay, signal);
    if (!keepGoing) return;
  }
}
