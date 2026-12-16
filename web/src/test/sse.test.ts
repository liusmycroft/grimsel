import { describe, expect, it, vi } from 'vitest';
import { SseParser, streamSse, streamSseWithReconnect } from '../lib/sse';

describe('SseParser, streamSse & streamSseWithReconnect', () => {
  it('parses chunked SSE frames with event names, ids, comments, and multiline data', () => {
    const parser = new SseParser();
    const first = parser.feed(': keep-alive\n\nevent: decision\nid: 10045\ndata: {"audit_id":');
    expect(first).toEqual([]);

    const second = parser.feed(
      '10045,"decision":"deny"}\n\nevent: lagged\ndata: {"dropped":12}\n\nevent: progress\ndata: line1\ndata: line2\n\n',
    );
    expect(second).toHaveLength(3);
    expect(second[0]).toEqual({
      event: 'decision',
      id: '10045',
      data: '{"audit_id":10045,"decision":"deny"}',
    });
    expect(second[1]).toEqual({
      event: 'lagged',
      id: undefined,
      data: '{"dropped":12}',
    });
    expect(second[2]).toEqual({
      event: 'progress',
      id: undefined,
      data: 'line1\nline2',
    });
  });

  it('sends Authorization header over fetch stream and calls onClose when stream ends', async () => {
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          encoder.encode('event: decision\nid: 42\ndata: {"audit_id":42,"decision":"deny"}\n\n'),
        );
        controller.close();
      },
    });

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const received: Array<{ event: string; id?: string; data: string }> = [];
    const onClose = vi.fn();
    const ac = new AbortController();

    await streamSse({
      url: '/api/dbox/audit/stream?decision=deny',
      headers: { Authorization: 'Bearer admin-secret' },
      signal: ac.signal,
      onEvent: (evt) => received.push(evt),
      onClose,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(calledUrl).toBe('/api/dbox/audit/stream?decision=deny');
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer admin-secret');
    expect(received).toHaveLength(1);
    expect(received[0].id).toBe('42');
    expect(onClose).toHaveBeenCalledTimes(1);

    vi.unstubAllGlobals();
  });

  it('reconnects with Last-Event-ID after disconnect and notifies onClose', async () => {
    const encoder = new TextEncoder();
    const makeStream = (payload: string) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(payload));
          controller.close();
        },
      });

    const ac = new AbortController();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          makeStream('event: decision\nid: 100\ndata: {"audit_id":100,"decision":"deny"}\n\n'),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          makeStream('event: lagged\ndata: {"dropped":3}\n\n'),
          { status: 200 },
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const events: string[] = [];
    const onClose = vi.fn();

    await streamSseWithReconnect({
      url: '/api/dbox/audit/stream',
      headers: { Authorization: 'Bearer tok' },
      signal: ac.signal,
      initialDelayMs: 5,
      maxDelayMs: 20,
      maxRetries: 1,
      onClose,
      onEvent: (evt) => {
        events.push(evt.event);
        if (evt.event === 'lagged') {
          ac.abort();
        }
      },
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondHeaders = fetchMock.mock.calls[1][1].headers as Record<string, string>;
    expect(secondHeaders['Last-Event-ID']).toBe('100');
    expect(events).toEqual(['decision', 'lagged']);
    expect(onClose).toHaveBeenCalled();

    vi.unstubAllGlobals();
  });

  it('uses getLastEventId() on automatic reconnect and refuses to override it with post-gap evt.id', async () => {
    const encoder = new TextEncoder();
    const makeStream = (payload: string) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(payload));
          controller.close();
        },
      });

    const ac = new AbortController();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          makeStream('event: decision\nid: 401\ndata: {"audit_id":401,"decision":"deny"}\n\n'),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          makeStream('event: decision\nid: 101\ndata: {"audit_id":101,"decision":"deny"}\n\n'),
          { status: 200 },
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    // Contiguous watermark remains locked at "100" despite receiving post-gap evt.id 401
    let contiguousWatermark = '100';
    let seenCount = 0;

    await streamSseWithReconnect({
      url: '/api/dbox/audit/stream',
      headers: { Authorization: 'Bearer tok' },
      signal: ac.signal,
      initialDelayMs: 5,
      maxDelayMs: 20,
      maxRetries: 1,
      getLastEventId: () => contiguousWatermark,
      onEvent: () => {
        seenCount += 1;
        if (seenCount >= 2) {
          ac.abort();
        }
      },
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const firstHeaders = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    const secondHeaders = fetchMock.mock.calls[1][1].headers as Record<string, string>;
    expect(firstHeaders['Last-Event-ID']).toBe('100');
    // Must strictly stay "100", NEVER jump to "401"
    expect(secondHeaders['Last-Event-ID']).toBe('100');

    vi.unstubAllGlobals();
  });
});
