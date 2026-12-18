import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AuditStreamView,
  InFlightRefreshBuffer,
  mergeAuditRecords,
} from '../components/panel1/AuditStreamView';
import { GrimselConsole } from '../components/GrimselConsole';
import { GrimselApiClient } from '../lib/apiClient';
import { MockGrimselBackend } from '../mock/mockBackend';
import type { AuditLaggedPayload, DecisionAuditRecord } from '../types/api';

function makeRecord(
  id: number,
  overrides?: Partial<DecisionAuditRecord>,
): DecisionAuditRecord {
  return {
    audit_id: id,
    ts_ns: Date.now() * 1_000_000,
    request_id: `req-${id}`,
    group_id: 'team-dev',
    agent_id: 'oh-agent-alpha-01',
    action: 'http:request',
    input: { host: 'evil.example', seq: id },
    decision: 'deny',
    determining_policies: ['ifc_sink_flow_control'],
    errors: [],
    generation: 12,
    policy_hash: 'sha256:abc',
    delegation: null,
    taints: null,
    ...overrides,
  };
}

describe('SSE Resilience Regression Tests: stability, lagged merge, exact filtering, and storage_error alert', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    if (typeof window.localStorage?.clear === 'function') {
      window.localStorage.clear();
    }
    if (typeof window.sessionStorage?.clear === 'function') {
      window.sessionStorage.clear();
    }
  });

  it('keeps a single SSE connection across repeated parent health-poll re-renders without abort/reconnect', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    const signals: AbortSignal[] = [];
    const subSpy = vi.spyOn(client, 'subscribeAuditStream').mockImplementation((_q, cbs, sig) => {
      signals.push(sig);
      cbs.onOpen?.();
    });

    // Render AuditStreamView directly inside a wrapper that re-renders repeatedly with fresh inline callbacks
    function Wrapper({ tick }: { tick: number }) {
      return (
        <div>
          <span data-testid="poll-tick">{tick}</span>
          <AuditStreamView
            client={client}
            onNewDenyCount={() => {
              // Intentionally inline closure recreated on every parent render
            }}
          />
        </div>
      );
    }

    const { rerender } = render(<Wrapper tick={1} />);
    await waitFor(() => {
      expect(subSpy).toHaveBeenCalledTimes(1);
    });

    // Simulate 5 consecutive 12s health-poll parent re-renders
    for (let t = 2; t <= 6; t += 1) {
      rerender(<Wrapper tick={t} />);
    }

    expect(subSpy).toHaveBeenCalledTimes(1);
    expect(signals).toHaveLength(1);
    expect(signals[0].aborted).toBe(false);
  });

  it('merges lagged backfill with in-flight SSE records without clobbering newer arrivals and updates banner after completion', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    let capturedCallbacks: {
      onDecision: (rec: DecisionAuditRecord) => void;
      onLagged?: (payload?: AuditLaggedPayload, rawData?: string) => void;
      onOpen?: () => void;
    } | null = null;

    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((_q, cbs) => {
      capturedCallbacks = cbs;
      cbs.onOpen?.();
    });

    // Controlled deferred response for the lagged backfill HTTP query
    let resolveBackfill!: (value: {
      items: DecisionAuditRecord[];
      next_cursor: number | null;
      total_matched: number;
    }) => void;

    const querySpy = vi.spyOn(client, 'queryAuditDecisions');
    // Initial load returns [100]
    querySpy.mockResolvedValueOnce({
      items: [makeRecord(100)],
      next_cursor: null,
      total_matched: 1,
    });
    // Second call (triggered by lagged) stays pending until we explicitly resolve it
    querySpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveBackfill = resolve;
        }),
    );

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/#100/)).toBeInTheDocument();
    });

    // Trigger SSE lagged event
    act(() => {
      capturedCallbacks?.onLagged?.({
        skipped: 4,
        resync_required: true,
        last_audit_id: 100,
      });
    });

    // While HTTP backfill is still in-flight, banner must say "正在补拉" (not already done)
    expect(screen.getByText(/正在补拉缺失记录/)).toBeInTheDocument();

    // A brand-new real-time SSE record (#108) arrives WHILE backfill HTTP request is still in-flight
    act(() => {
      capturedCallbacks?.onDecision(makeRecord(108, { action: 'shell:spawn' }));
    });
    expect(screen.getByText(/#108/)).toBeInTheDocument();

    // Now the in-flight HTTP backfill resolves with older snapshot [#105, #104, #100]
    await act(async () => {
      resolveBackfill({
        items: [makeRecord(105), makeRecord(104), makeRecord(100)],
        next_cursor: null,
        total_matched: 4,
      });
    });

    // All records must be merged cleanly: #108 MUST NOT be clobbered, #105/#104 added, #100 deduplicated
    await waitFor(() => {
      expect(screen.getByText(/滞后缺口补拉完成/)).toBeInTheDocument();
    });
    expect(screen.getByText(/#108/)).toBeInTheDocument();
    expect(screen.getByText(/#105/)).toBeInTheDocument();
    expect(screen.getByText(/#104/)).toBeInTheDocument();
    expect(screen.getAllByText(/#100 ·/)).toHaveLength(1);

    // Pure helper ordering check
    const merged = mergeAuditRecords([makeRecord(108), makeRecord(100)], [makeRecord(105), makeRecord(100)]);
    expect(merged.map((r) => r.audit_id)).toEqual([108, 105, 100]);
  });

  it('persists Last-Event-ID across pause/resume and enforces exact action/policy_id and time-bound SSE filtering', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    const subCalls: Array<{ getLastEventId?: () => string | undefined }> = [];
    let latestOnDecision: ((rec: DecisionAuditRecord) => void) | null = null;
    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((q, cbs) => {
      subCalls.push({ getLastEventId: q.getLastEventId });
      latestOnDecision = cbs.onDecision;
      cbs.onOpen?.();
    });
    vi.spyOn(client, 'queryAuditDecisions').mockResolvedValue({
      items: [makeRecord(200)],
      next_cursor: null,
      total_matched: 1,
    });

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/#200/)).toBeInTheDocument();
    });

    // Apply exact action & policy_id filters + recent 15m window
    fireEvent.change(screen.getByPlaceholderText('action (如 http:request)'), {
      target: { value: 'http:request' },
    });
    fireEvent.change(screen.getByPlaceholderText('policy_id (@id)'), {
      target: { value: 'ifc_sink_flow_control' },
    });
    fireEvent.change(screen.getByLabelText('起始时间范围'), {
      target: { value: '15m' },
    });
    await waitFor(() => {
      expect(screen.getByText(/#200/)).toBeInTheDocument();
    });

    // SSE delivers non-exact action (substring only) -> MUST be filtered out
    act(() => {
      latestOnDecision?.(makeRecord(201, { action: 'http:request_v2' }));
    });
    expect(screen.queryByText(/#201/)).not.toBeInTheDocument();

    // SSE delivers non-exact policy_id (substring only) -> MUST be filtered out
    act(() => {
      latestOnDecision?.(
        makeRecord(202, { determining_policies: ['ifc_sink_flow_control_legacy'] }),
      );
    });
    expect(screen.queryByText(/#202/)).not.toBeInTheDocument();

    // SSE delivers record older than 15m window -> MUST be filtered out
    act(() => {
      latestOnDecision?.(
        makeRecord(203, { ts_ns: (Date.now() - 30 * 60 * 1000) * 1_000_000 }),
      );
    });
    expect(screen.queryByText(/#203/)).not.toBeInTheDocument();

    // Exact match within 15m -> accepted
    act(() => {
      latestOnDecision?.(makeRecord(204));
    });
    expect(screen.getByText(/#204/)).toBeInTheDocument();

    // Toggle SSE off then on -> must return persisted max contiguous audit_id ("204") via getLastEventId()
    fireEvent.click(screen.getByRole('button', { name: /SSE 实时推流/ }));
    fireEvent.click(screen.getByRole('button', { name: /SSE 实时推流/ }));
    expect(subCalls[subCalls.length - 1].getLastEventId?.()).toBe('204');
  });

  it('displays STORAGE ERROR badge and alert banner when GET /v1/health reports status="storage_error"', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    vi.spyOn(client, 'getDboxHealth').mockResolvedValue({
      status: 'storage_error',
      generation: 12,
      policy_hash: 'sha256:abc',
      retained_events: 100,
      retention_secs: 3600,
      poisoned: false,
    });

    render(<GrimselConsole clientOverride={client} hostContext={{ defaultMock: true }} />);

    await waitFor(() => {
      expect(screen.getByTestId('pdp-storage-error-badge')).toHaveTextContent('STORAGE ERROR');
      expect(screen.getByText(/存储故障告警：dbox-server 报告 status=storage_error/)).toBeInTheDocument();
      expect(screen.getByTestId('dbox-health-dot').className).not.toContain('bg-emerald-400');
    });
  });

  it('warns when >250 lagged gap remains unclosed and preserves contiguous Last-Event-ID at #100', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    const subCalls: Array<{ getLastEventId?: () => string | undefined }> = [];
    let latestCallbacks: {
      onDecision: (rec: DecisionAuditRecord) => void;
      onLagged?: (payload?: AuditLaggedPayload) => void;
      onOpen?: () => void;
    } | null = null;

    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((q, cbs) => {
      subCalls.push({ getLastEventId: q.getLastEventId });
      latestCallbacks = cbs;
      cbs.onOpen?.();
    });

    const makeRangeDesc = (high: number, low: number) =>
      Array.from({ length: high - low + 1 }, (_, i) => makeRecord(high - i));

    const querySpy = vi.spyOn(client, 'queryAuditDecisions');
    // Initial load establishes contiguous watermark at #100
    querySpy.mockResolvedValueOnce({
      items: [makeRecord(100)],
      next_cursor: null,
      total_matched: 1,
    });
    // 5 pages (250 records: 400..151) with remaining next_cursor=151 (101..150 still uncovered)
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(400, 351), next_cursor: 351, total_matched: 301 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(350, 301), next_cursor: 301, total_matched: 301 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(300, 251), next_cursor: 251, total_matched: 301 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(250, 201), next_cursor: 201, total_matched: 301 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(200, 151), next_cursor: 151, total_matched: 301 });
    // Follow-up manual "继续加载历史" page fetches 150..101 and closes the gap
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(150, 101), next_cursor: 101, total_matched: 301 });

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/#100 ·/)).toBeInTheDocument();
    });

    // Trigger lagged event with 300 skipped records from breakpoint #100
    await act(async () => {
      latestCallbacks?.onLagged?.({
        skipped: 300,
        resync_required: true,
        last_audit_id: 100,
      });
    });

    // Must show amber warning and MUST NOT falsely claim "补拉完成"
    await waitFor(() => {
      const alertBanner = screen.getByRole('alert');
      expect(alertBanner).toHaveAttribute('data-banner-tone', 'warning');
      expect(alertBanner).toHaveTextContent(/已补拉最新 250 条，仍有更早缺口未完全覆盖/);
    });
    expect(screen.queryByText(/滞后缺口补拉完成/)).not.toBeInTheDocument();

    // Even if a newer live record (#401) arrives while gap is unclosed, contiguous watermark MUST stay at #100
    act(() => {
      latestCallbacks?.onDecision(makeRecord(401));
    });
    expect(subCalls[subCalls.length - 1].getLastEventId?.()).toBe('100');

    // User clicks "继续加载历史" -> covers 150..101 -> gap closes and contiguous watermark advances to #401
    fireEvent.click(screen.getByRole('button', { name: '继续加载历史' }));
    await waitFor(() => {
      expect(screen.getByText(/历史缺口已通过翻页加载完全覆盖/)).toBeInTheDocument();
    });
    expect(subCalls[subCalls.length - 1].getLastEventId?.()).toBe('401');
  });

  it('preserves in-flight SSE record (#401) when a manual refresh returns an older snapshot (#400)', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    let onDecisionCb: ((rec: DecisionAuditRecord) => void) | null = null;
    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((_q, cbs) => {
      onDecisionCb = cbs.onDecision;
      cbs.onOpen?.();
    });

    let resolveRefresh!: (val: {
      items: DecisionAuditRecord[];
      next_cursor: number | null;
      total_matched: number;
    }) => void;

    const querySpy = vi.spyOn(client, 'queryAuditDecisions');
    // Initial load returns #399
    querySpy.mockResolvedValueOnce({
      items: [makeRecord(399)],
      next_cursor: null,
      total_matched: 1,
    });
    // Manual refresh stays pending so we can inject an in-flight SSE record
    querySpy.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRefresh = resolve;
        }),
    );

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/#399 ·/)).toBeInTheDocument();
    });

    // Trigger manual refresh
    fireEvent.click(screen.getByRole('button', { name: /刷新/ }));

    // While refresh HTTP call is in-flight, SSE pushes #401
    act(() => {
      onDecisionCb?.(makeRecord(401, { action: 'shell:spawn' }));
    });
    expect(screen.getByText(/#401 ·/)).toBeInTheDocument();

    // Manual refresh resolves with older snapshot [400, 399]
    await act(async () => {
      resolveRefresh({
        items: [makeRecord(400), makeRecord(399)],
        next_cursor: null,
        total_matched: 2,
      });
    });

    // Both #401 (in-flight SSE) and #400 (refresh snapshot) must be retained!
    expect(screen.getByText(/#401 ·/)).toBeInTheDocument();
    expect(screen.getByText(/#400 ·/)).toBeInTheDocument();
    expect(screen.getByText(/#399 ·/)).toBeInTheDocument();
  });

  it('does not truncate historical pagination beyond 300 records when loading more pages', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    let onDecisionCb: ((rec: DecisionAuditRecord) => void) | null = null;
    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((_q, cbs) => {
      onDecisionCb = cbs.onDecision;
      cbs.onOpen?.();
    });

    const makeRangeDesc = (high: number, low: number) =>
      Array.from({ length: high - low + 1 }, (_, i) => makeRecord(high - i));

    const querySpy = vi.spyOn(client, 'queryAuditDecisions');
    // Initial 300 records (IDs 650..351) with next_cursor=351
    querySpy.mockResolvedValueOnce({
      items: makeRangeDesc(650, 351),
      next_cursor: 351,
      total_matched: 350,
    });
    // Next page appends older records 350..301 (total 350)
    querySpy.mockResolvedValueOnce({
      items: makeRangeDesc(350, 301),
      next_cursor: null,
      total_matched: 350,
    });

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/已加载 300/)).toBeInTheDocument();
    });

    // Click "加载更多历史记录" -> must grow to 350 without being truncated at 300
    fireEvent.click(screen.getByRole('button', { name: /加载更多历史记录/ }));
    await waitFor(() => {
      expect(screen.getByText(/已加载 350/)).toBeInTheDocument();
      expect(screen.getByText(/#301 ·/)).toBeInTheDocument();
    });

    // Subsequent live SSE arrival (#651) must also keep expanded history intact (351 rows, #301 still present)
    act(() => {
      onDecisionCb?.(makeRecord(651));
    });
    expect(screen.getByText(/已加载 351/)).toBeInTheDocument();
    expect(screen.getByText(/#301 ·/)).toBeInTheDocument();
    expect(screen.getByText(/#651 ·/)).toBeInTheDocument();
  });

  it('real fetch-driven SSE auto-reconnect sends contiguous Last-Event-ID "100" after post-gap id:401', async () => {
    const encoder = new TextEncoder();
    const makeRangeDesc = (high: number, low: number) =>
      Array.from({ length: high - low + 1 }, (_, i) => makeRecord(high - i));

    let sseFetchCount = 0;
    const sseRequestHeaders: Array<Record<string, string>> = [];
    let pageCalls = 0;
    let firstStreamController!: ReadableStreamDefaultController<Uint8Array>;

    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url.includes('/operations/completions/stream')) {
        const compStream = new ReadableStream<Uint8Array>({
          start() {},
        });
        return Promise.resolve(
          new Response(compStream, {
            status: 200,
            headers: { 'Content-Type': 'text/event-stream' },
          }),
        );
      }

      if (url.includes('/operations/completions')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ completions: [], latest_completion_id: 0, latest_updated_seq: 0 }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/audit/stream')) {
        sseFetchCount += 1;
        sseRequestHeaders.push({ ...(init?.headers as Record<string, string>) });

        if (sseFetchCount === 1) {
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              firstStreamController = controller;
            },
          });
          return Promise.resolve(
            new Response(stream, {
              status: 200,
              headers: { 'Content-Type': 'text/event-stream' },
            }),
          );
        }

        // Second SSE connection (automatic reconnect): stay open until unmount abort
        const stream2 = new ReadableStream<Uint8Array>({
          start() {},
        });
        return Promise.resolve(
          new Response(stream2, {
            status: 200,
            headers: { 'Content-Type': 'text/event-stream' },
          }),
        );
      }

      // /audit/decisions calls: initial load returns #100; 5 lag-backfill pages return 400..151 with next_cursor=151
      pageCalls += 1;
      if (pageCalls === 1) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: [makeRecord(100)], next_cursor: null, total_matched: 1 }),
            { status: 200 },
          ),
        );
      }
      const start = 400 - (pageCalls - 2) * 50;
      const end = start - 49;
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: makeRangeDesc(start, end),
            next_cursor: end,
            total_matched: 301,
          }),
          { status: 200 },
        ),
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    // Live client (useMock=false) so real subscribeAuditStream -> streamSseWithReconnect executes unmocked!
    const liveClient = new GrimselApiClient({
      dboxBaseUrl: '/api/dbox',
      analyzerBaseUrl: '/api/analyzer',
      adminToken: 'tok-live',
      analyzerApiToken: '',
      useMock: false,
      analyzerFallbackMock: false,
    });

    render(<AuditStreamView client={liveClient} />);

    await waitFor(() => {
      expect(screen.getByText(/#100 ·/)).toBeInTheDocument();
      expect(sseFetchCount).toBe(1);
    });

    // Push lagged (gap from 100), then post-gap id:401, then close stream to trigger automatic reconnect
    act(() => {
      firstStreamController.enqueue(
        encoder.encode(
          `event: lagged\ndata: ${JSON.stringify({ skipped: 300, resync_required: true, last_audit_id: 100 })}\n\n`,
        ),
      );
      firstStreamController.enqueue(
        encoder.encode(`event: decision\nid: 401\ndata: ${JSON.stringify(makeRecord(401))}\n\n`),
      );
      firstStreamController.close();
    });

    // Wait for real streamSseWithReconnect automatic 1s reconnect attempt
    await waitFor(
      () => {
        expect(sseFetchCount).toBeGreaterThanOrEqual(2);
      },
      { timeout: 3000 },
    );

    // Second automatic reconnect MUST carry Last-Event-ID: "100" (NOT "401"!)
    expect(sseRequestHeaders[1]['Last-Event-ID']).toBe('100');

    vi.unstubAllGlobals();
  });

  it('preserves earliest gapStartId #100 across two back-to-back lagged events while first backfill is pending', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    let getLastId: (() => string | undefined) | undefined;
    let callbacks: {
      onDecision: (rec: DecisionAuditRecord) => void;
      onLagged?: (payload?: AuditLaggedPayload) => void;
      onOpen?: () => void;
    } | null = null;

    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((q, cbs) => {
      getLastId = q.getLastEventId;
      callbacks = cbs;
      cbs.onOpen?.();
    });

    const makeRangeDesc = (high: number, low: number) =>
      Array.from({ length: high - low + 1 }, (_, i) => makeRecord(high - i));

    const querySpy = vi.spyOn(client, 'queryAuditDecisions');
    // 1. Initial load: contiguous watermark = 100
    querySpy.mockResolvedValueOnce({
      items: [makeRecord(100)],
      next_cursor: null,
      total_matched: 1,
    });
    // 2. First lagged backfill call hangs pending (will be aborted when 2nd lagged fires)
    querySpy.mockImplementationOnce(() => new Promise(() => {}));
    // 3..7. Second lagged backfill fetches 5 pages: 401..152 with next_cursor=152 (101..151 still missing!)
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(401, 352), next_cursor: 352, total_matched: 302 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(351, 302), next_cursor: 302, total_matched: 302 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(301, 252), next_cursor: 252, total_matched: 302 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(251, 202), next_cursor: 202, total_matched: 302 });
    querySpy.mockResolvedValueOnce({ items: makeRangeDesc(201, 152), next_cursor: 152, total_matched: 302 });

    render(<AuditStreamView client={client} />);
    await waitFor(() => {
      expect(screen.getByText(/#100 ·/)).toBeInTheDocument();
    });

    // First lagged starts and hangs in-flight -> synchronously locks openGapRef.gapStartId = 100
    act(() => {
      callbacks?.onLagged?.({ skipped: 200, resync_required: true, last_audit_id: 100 });
    });

    // Post-gap SSE #401 arrives while first backfill is still pending
    act(() => {
      callbacks?.onDecision(makeRecord(401));
    });

    // Second lagged arrives referencing last_audit_id=401 -> MUST inherit earliest gapStartId=100!
    await act(async () => {
      callbacks?.onLagged?.({ skipped: 5, resync_required: true, last_audit_id: 401 });
    });

    await waitFor(() => {
      const alertBanner = screen.getByRole('alert');
      expect(alertBanner).toHaveAttribute('data-banner-tone', 'warning');
      expect(alertBanner).toHaveTextContent(/断点 #100 至 #151/);
    });
    expect(screen.queryByText(/滞后缺口补拉完成/)).not.toBeInTheDocument();

    // Even after another live record #402 arrives, contiguous watermark MUST stay at "100" (never jump to "402")
    act(() => {
      callbacks?.onDecision(makeRecord(402));
    });
    expect(getLastId?.()).toBe('100');
  });

  it('keeps inFlightRefreshBuffer at size 0 when 500 live SSE events arrive with no active refresh', async () => {
    const mock = new MockGrimselBackend();
    const client = new GrimselApiClient(
      {
        dboxBaseUrl: '/api/dbox',
        analyzerBaseUrl: '/api/analyzer',
        adminToken: '',
        analyzerApiToken: '',
        useMock: true,
        analyzerFallbackMock: false,
      },
      mock,
    );

    let onDecisionCb: ((rec: DecisionAuditRecord) => void) | null = null;
    vi.spyOn(client, 'subscribeAuditStream').mockImplementation((_q, cbs) => {
      onDecisionCb = cbs.onDecision;
      cbs.onOpen?.();
    });
    vi.spyOn(client, 'queryAuditDecisions').mockResolvedValue({
      items: [makeRecord(1000)],
      next_cursor: null,
      total_matched: 1,
    });

    const observableBuffer = new InFlightRefreshBuffer();
    render(<AuditStreamView client={client} inFlightBuffer={observableBuffer} />);

    await waitFor(() => {
      expect(screen.getByText(/#1000 ·/)).toBeInTheDocument();
    });

    // Initial load completed -> buffer must be inactive and empty
    expect(observableBuffer.isActive).toBe(false);
    expect(observableBuffer.size).toBe(0);

    // Stream 500 real-time SSE events with NO HTTP refresh in-flight
    act(() => {
      for (let id = 1001; id <= 1500; id += 1) {
        onDecisionCb?.(makeRecord(id));
      }
    });

    // UI list stays capped at 300 rows AND in-flight buffer has ZERO leaked entries
    expect(screen.getByText(/已加载 300/)).toBeInTheDocument();
    expect(observableBuffer.isActive).toBe(false);
    expect(observableBuffer.size).toBe(0);
  });
});
