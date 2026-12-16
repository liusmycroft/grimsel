import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowRight,
  GitBranch,
  Radio,
  RefreshCw,
  ShieldAlert,
  Stamp,
  Zap,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import { formatNsTime, shortHash } from '../../lib/format';
import type {
  AuditLaggedPayload,
  DecisionAuditRecord,
  IssueApprovalResponse,
  TaintStateResponse,
} from '../../types/api';
import { CopyButton } from '../common/CopyButton';
import { Drawer } from '../common/Drawer';
import { DecisionBadge } from '../common/StatusBadge';

const REALTIME_SOFT_LIMIT = 300;
const MAX_LAG_RESYNC_PAGES = 5;

/**
 * Merges incoming audit records with existing records by audit_id (deduplicated, newest-first).
 * When maxItems is null (default, used by pagination and lag backfill), preserves full history without truncation.
 */
export function mergeAuditRecords(
  existing: DecisionAuditRecord[],
  incoming: DecisionAuditRecord[],
  maxItems: number | null = null,
): DecisionAuditRecord[] {
  const byId = new Map<number, DecisionAuditRecord>();
  for (const r of existing) {
    byId.set(r.audit_id, r);
  }
  for (const r of incoming) {
    byId.set(r.audit_id, r);
  }
  const sorted = Array.from(byId.values()).sort((a, b) => b.audit_id - a.audit_id);
  return maxItems !== null ? sorted.slice(0, maxItems) : sorted;
}

/**
 * Buffers real-time SSE arrivals strictly while a non-append HTTP refresh is in-flight.
 * Prevents unbounded memory growth when the console stays open with no active refresh.
 */
export class InFlightRefreshBuffer {
  private activeSeq: number | null = null;
  private items: DecisionAuditRecord[] = [];

  get size(): number {
    return this.items.length;
  }

  get isActive(): boolean {
    return this.activeSeq !== null;
  }

  begin(seq: number): void {
    this.activeSeq = seq;
    this.items = [];
  }

  push(record: DecisionAuditRecord): void {
    if (this.activeSeq === null) return;
    this.items.push(record);
  }

  drain(seq: number): DecisionAuditRecord[] {
    if (this.activeSeq !== seq) return [];
    const drained = this.items;
    this.items = [];
    this.activeSeq = null;
    return drained;
  }

  release(seq?: number): void {
    if (seq !== undefined && this.activeSeq !== seq) return;
    this.activeSeq = null;
    this.items = [];
  }
}

function TaintCausalGraph({
  taintState,
  loading,
  error,
  record,
}: {
  taintState: TaintStateResponse | null;
  loading: boolean;
  error: string | null;
  record: DecisionAuditRecord;
}) {
  if (loading) {
    return <div className="py-4 text-center text-xs text-slate-400">加载跨 Agent 污点因果图...</div>;
  }

  if (error) {
    return (
      <div className="rounded border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
        无法加载污点状态（可能未开启服务端 IFC 或权限受限）：{error}
      </div>
    );
  }

  if (!taintState) {
    return <div className="py-4 text-center text-xs text-slate-400">暂无污点追踪数据</div>;
  }

  // Prioritize principals sharing the delegation chain or matching current agent, while preserving cross-agent peers.
  const chainSet = new Set([record.agent_id, ...(record.delegation?.chain || [])]);
  const sortedPrincipals = [...taintState.principals].sort((a, b) => {
    const aScore = chainSet.has(a.agent_id) ? 0 : 1;
    const bScore = chainSet.has(b.agent_id) ? 0 : 1;
    return aScore - bScore;
  });
  const principals = sortedPrincipals.slice(0, 6);

  const objects =
    taintState.objects && taintState.objects.length > 0
      ? taintState.objects
      : [
          {
            object_id: `${record.action}://${String(record.input?.path || record.input?.host || record.request_id)}`,
            kind: 'sink' as const,
            label: {
              conf: record.taints?.conf || [],
              integ: record.taints?.integ || [],
            },
            source_agent: record.agent_id,
            action: `${record.action} (${record.decision.toUpperCase()})`,
          },
        ];

  const rowHeight = 68;
  const maxRows = Math.max(principals.length, objects.length, 1);
  const svgHeight = Math.max(180, maxRows * rowHeight + 30);

  const agentY = new Map<string, number>();
  principals.forEach((p, idx) => agentY.set(p.agent_id, 38 + idx * rowHeight));

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
        <span>
          追踪主体: <strong>{taintState.principal_count}</strong> · 已污染:{' '}
          <strong className="text-rose-700">{taintState.tainted_principal_count}</strong> · 对象:{' '}
          <strong>{taintState.object_count}</strong> · 传播率:{' '}
          <strong>{Math.round(taintState.taint_spread * 100)}%</strong>
        </span>
      </div>

      {taintState.alerts.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 px-3 py-1.5 text-[11px] text-amber-900">
          {taintState.alerts.join('；')}
        </div>
      )}

      <div className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-2">
        <svg viewBox={`0 0 620 ${svgHeight}`} className="h-auto w-full min-w-[540px]">
          <defs>
            <marker
              id="taint-arrow"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="3"
              orient="auto"
            >
              <path d="M0,0 L0,6 L7,3 z" fill="#64748B" />
            </marker>
            <marker
              id="taint-arrow-blocked"
              markerWidth="8"
              markerHeight="8"
              refX="7"
              refY="3"
              orient="auto"
            >
              <path d="M0,0 L0,6 L7,3 z" fill="#E11D48" />
            </marker>
          </defs>

          {/* Left column: Data Objects / External Sources / Sinks */}
          {objects.map((obj, idx) => {
            const y = 38 + idx * rowHeight;
            const isSink = obj.kind === 'sink';
            const fill = isSink ? '#FFF1F2' : obj.kind === 'file' ? '#FAF5FF' : '#FFFBEB';
            const stroke = isSink ? '#FB7185' : obj.kind === 'file' ? '#C084FC' : '#F59E0B';
            const targetY = obj.target_agent ? agentY.get(obj.target_agent) : undefined;
            const sourceY = obj.source_agent ? agentY.get(obj.source_agent) : undefined;

            return (
              <g key={obj.object_id}>
                {targetY !== undefined && (
                  <path
                    d={`M 230 ${y} C 295 ${y}, 310 ${targetY}, 375 ${targetY}`}
                    fill="none"
                    stroke="#64748B"
                    strokeWidth="1.5"
                    markerEnd="url(#taint-arrow)"
                  />
                )}
                {sourceY !== undefined && (
                  <path
                    d={`M 375 ${sourceY} C 310 ${sourceY}, 295 ${y}, 230 ${y}`}
                    fill="none"
                    stroke={isSink ? '#E11D48' : '#0284C7'}
                    strokeWidth="1.8"
                    strokeDasharray={isSink ? '4 3' : undefined}
                    markerEnd={isSink ? 'url(#taint-arrow-blocked)' : 'url(#taint-arrow)'}
                  />
                )}
                <rect
                  x="10"
                  y={y - 22}
                  width="220"
                  height="46"
                  rx="6"
                  fill={fill}
                  stroke={stroke}
                  strokeWidth="1.2"
                />
                <text x="18" y={y - 5} fontSize="10.5" fontWeight="600" fill="#1E293B">
                  {obj.object_id.length > 30 ? `${obj.object_id.slice(0, 30)}…` : obj.object_id}
                </text>
                <text x="18" y={y + 11} fontSize="9.5" fill="#475569">
                  {obj.action || obj.kind} · C:[{obj.label.conf.join(',') || '-'}] I:[
                  {obj.label.integ.join(',') || '-'}]
                </text>
              </g>
            );
          })}

          {/* Right column: Agents */}
          {principals.map((p, idx) => {
            const y = 38 + idx * rowHeight;
            const isFocus = p.agent_id === record.agent_id;
            const isTainted = p.label.conf.length > 0 || p.label.integ.length > 0;
            return (
              <g key={`${p.agent_id}-${p.task_id}-${idx}`}>
                <rect
                  x="380"
                  y={y - 22}
                  width="228"
                  height="46"
                  rx="6"
                  fill={p.quarantined ? '#FFE4E6' : isFocus ? '#EFF6FF' : '#FFFFFF'}
                  stroke={
                    p.quarantined
                      ? '#E11D48'
                      : isFocus
                        ? '#2563EB'
                        : isTainted
                          ? '#F59E0B'
                          : '#CBD5E1'
                  }
                  strokeWidth={isFocus ? '1.8' : '1.2'}
                />
                <text x="390" y={y - 5} fontSize="11" fontWeight="600" fill="#0F172A">
                  {p.agent_id} {p.quarantined ? '(已隔离)' : ''}
                </text>
                <text x="390" y={y + 11} fontSize="9.5" fill="#475569">
                  v{p.version} · C:[{p.label.conf.join(',') || '-'}] I:[
                  {p.label.integ.join(',') || '-'}]
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

export function AuditStreamView({
  client,
  initialAgentFilter,
  onNewDenyCount,
  inFlightBuffer,
}: {
  client: GrimselApiClient;
  initialAgentFilter?: string;
  onNewDenyCount?: (delta: number) => void;
  /** Optional externally observable buffer instance for regression testing zero-leak behavior. */
  inFlightBuffer?: InFlightRefreshBuffer;
}) {
  const [records, setRecords] = useState<DecisionAuditRecord[]>([]);
  const [totalMatched, setTotalMatched] = useState<number | undefined>(undefined);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const [flashIds, setFlashIds] = useState<Set<number>>(new Set());
  const flashTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [laggedBanner, setLaggedBanner] = useState<{
    tone: 'info' | 'success' | 'warning' | 'error';
    message: string;
  } | null>(null);

  // Filters (default highlight decision=deny)
  const [decisionFilter, setDecisionFilter] = useState<'deny' | 'allow' | ''>('deny');
  const [groupFilter, setGroupFilter] = useState('');
  const [agentFilter, setAgentFilter] = useState(initialAgentFilter || '');
  const [actionFilter, setActionFilter] = useState('');
  const [policyIdFilter, setPolicyIdFilter] = useState('');
  const [timeRange, setTimeRange] = useState<'all' | '15m' | '1h' | '24h'>('all');
  const [untilTimeInput, setUntilTimeInput] = useState('');

  const filterKey = JSON.stringify({
    decisionFilter,
    groupFilter: groupFilter.trim(),
    agentFilter: agentFilter.trim(),
    actionFilter: actionFilter.trim(),
    policyIdFilter: policyIdFilter.trim(),
    timeRange,
    untilTimeInput,
  });

  // Keep latest callbacks and secondary filters in refs so SSE subscription never reconnects unnecessarily
  const actionFilterRef = useRef(actionFilter);
  const policyIdFilterRef = useRef(policyIdFilter);
  const timeRangeRef = useRef(timeRange);
  const untilTimeInputRef = useRef(untilTimeInput);
  const onNewDenyCountRef = useRef(onNewDenyCount);
  const activeFilterKeyRef = useRef(filterKey);

  // Separate contiguous recovered watermark (Last-Event-ID) from latest observed audit_id
  const lastContiguousAuditIdRef = useRef<number>(0);
  const latestObservedAuditIdRef = useRef<number>(0);
  const openGapRef = useRef<{
    gapStartId: number;
    targetLatestId: number;
    minCoveredId: number;
  } | null>(null);
  const lagResyncInFlightRef = useRef(false);

  // Track in-flight SSE arrivals strictly while a non-append HTTP refresh is active
  const loadSeqRef = useRef(0);
  const lastAppliedFilterKeyRef = useRef(filterKey);
  const inFlightBufferRef = useRef<InFlightRefreshBuffer>(
    inFlightBuffer ?? new InFlightRefreshBuffer(),
  );
  const hasExpandedHistoryRef = useRef(false);

  useEffect(() => {
    actionFilterRef.current = actionFilter;
  }, [actionFilter]);
  useEffect(() => {
    policyIdFilterRef.current = policyIdFilter;
  }, [policyIdFilter]);
  useEffect(() => {
    timeRangeRef.current = timeRange;
  }, [timeRange]);
  useEffect(() => {
    untilTimeInputRef.current = untilTimeInput;
  }, [untilTimeInput]);
  useEffect(() => {
    onNewDenyCountRef.current = onNewDenyCount;
  }, [onNewDenyCount]);
  useEffect(() => {
    activeFilterKeyRef.current = filterKey;
  }, [filterKey]);

  // SSE stream toggle
  const [sseEnabled, setSseEnabled] = useState(true);
  const [sseConnected, setSseConnected] = useState(false);
  const sseAbortRef = useRef<AbortController | null>(null);
  const resyncAbortRef = useRef<AbortController | null>(null);

  // Selected detail drawer
  const [selected, setSelected] = useState<DecisionAuditRecord | null>(null);
  const [taintState, setTaintState] = useState<TaintStateResponse | null>(null);
  const [taintLoading, setTaintLoading] = useState(false);
  const [taintError, setTaintError] = useState<string | null>(null);

  // Manual declassification approval form
  const [approvalForm, setApprovalForm] = useState({
    object_id: '',
    content_sha256: '',
    to_conf: '',
    to_integ: '',
    ttl_secs: 300,
    requester: '',
  });
  const [approvalResult, setApprovalResult] = useState<IssueApprovalResponse | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [issuingApproval, setIssuingApproval] = useState(false);

  // Cleanup all row-flash timers, in-flight refresh buffer, and any lag backfill on unmount
  useEffect(() => {
    const timers = flashTimersRef.current;
    const buffer = inFlightBufferRef.current;
    return () => {
      resyncAbortRef.current?.abort();
      buffer.release();
      for (const t of timers) clearTimeout(t);
      timers.clear();
    };
  }, []);

  useEffect(() => {
    if (initialAgentFilter !== undefined) {
      setAgentFilter(initialAgentFilter);
    }
  }, [initialAgentFilter]);

  const computeTimeBounds = useCallback(
    (range: 'all' | '15m' | '1h' | '24h', untilStr: string) => {
      const nowNs = Date.now() * 1_000_000;
      const sinceMap: Record<typeof range, number | undefined> = {
        all: undefined,
        '15m': nowNs - 15 * 60 * 1_000_000_000,
        '1h': nowNs - 3600 * 1_000_000_000,
        '24h': nowNs - 86400 * 1_000_000_000,
      };
      let untilNs: number | undefined;
      if (untilStr) {
        const parsedMs = new Date(untilStr).getTime();
        if (!Number.isNaN(parsedMs)) {
          untilNs = parsedMs * 1_000_000;
        }
      }
      return { since_ts_ns: sinceMap[range], until_ts_ns: untilNs };
    },
    [],
  );

  const buildTimeBounds = useCallback(
    () => computeTimeBounds(timeRange, untilTimeInput),
    [computeTimeBounds, timeRange, untilTimeInput],
  );

  const trackObservedIds = (items: DecisionAuditRecord[], advanceContiguous: boolean) => {
    for (const r of items) {
      if (r.audit_id > latestObservedAuditIdRef.current) {
        latestObservedAuditIdRef.current = r.audit_id;
      }
      if (
        advanceContiguous &&
        !lagResyncInFlightRef.current &&
        openGapRef.current === null &&
        r.audit_id > lastContiguousAuditIdRef.current
      ) {
        lastContiguousAuditIdRef.current = r.audit_id;
      }
    }
  };

  const loadDecisions = useCallback(
    async (cursor?: number) => {
      const isAppend = cursor !== undefined;
      const reqFilterKey = filterKey;
      const filterChanged = !isAppend && lastAppliedFilterKeyRef.current !== reqFilterKey;

      let reqSeq = loadSeqRef.current;
      if (isAppend) {
        setLoadingMore(true);
        hasExpandedHistoryRef.current = true;
      } else {
        reqSeq = ++loadSeqRef.current;
        setLoading(true);
        // Activate buffer ONLY while this non-append HTTP refresh is in-flight.
        inFlightBufferRef.current.begin(reqSeq);
        if (filterChanged) {
          lastAppliedFilterKeyRef.current = reqFilterKey;
          hasExpandedHistoryRef.current = false;
          openGapRef.current = null;
          setRecords([]);
          setNextCursor(null);
        }
      }
      setError(null);
      const { since_ts_ns, until_ts_ns } = buildTimeBounds();

      try {
        const res = await client.queryAuditDecisions({
          decision: decisionFilter,
          group_id: groupFilter.trim() || undefined,
          agent_id: agentFilter.trim() || undefined,
          action: actionFilter.trim() || undefined,
          policy_id: policyIdFilter.trim() || undefined,
          since_ts_ns,
          until_ts_ns,
          cursor,
          limit: 50,
        });

        // Drop stale non-append responses if a newer refresh or filter change occurred in-flight.
        if (!isAppend && (reqSeq !== loadSeqRef.current || reqFilterKey !== activeFilterKeyRef.current)) {
          return;
        }
        if (isAppend && reqFilterKey !== activeFilterKeyRef.current) {
          return;
        }

        if (isAppend) {
          trackObservedIds(res.items, false);
          // Never truncate user-loaded historical pagination pages.
          setRecords((prev) => mergeAuditRecords(prev, res.items, null));

          // Check whether manual historical pagination closed an unclosed lag gap.
          if (openGapRef.current) {
            const minInPage = res.items.reduce(
              (min, item) => Math.min(min, item.audit_id),
              Infinity,
            );
            const closedGap =
              res.next_cursor === null ||
              res.next_cursor === undefined ||
              res.items.length === 0 ||
              (openGapRef.current.gapStartId > 0 && minInPage <= openGapRef.current.gapStartId + 1);
            if (closedGap) {
              openGapRef.current = null;
              lastContiguousAuditIdRef.current = Math.max(
                lastContiguousAuditIdRef.current,
                latestObservedAuditIdRef.current,
              );
              setLaggedBanner({
                tone: 'success',
                message: '历史缺口已通过翻页加载完全覆盖，断点已恢复连续。',
              });
            } else if (minInPage < openGapRef.current.minCoveredId) {
              openGapRef.current = {
                ...openGapRef.current,
                minCoveredId: minInPage,
              };
            }
          }
        } else {
          // Drain and release in-flight SSE buffer immediately upon refresh resolution.
          const inFlight = inFlightBufferRef.current.drain(reqSeq);
          const merged = mergeAuditRecords(inFlight, res.items, null);
          trackObservedIds(merged, openGapRef.current === null);
          if (merged.length > REALTIME_SOFT_LIMIT) {
            hasExpandedHistoryRef.current = true;
          }
          setRecords(merged);
        }

        setNextCursor(res.next_cursor ?? null);
        setTotalMatched(res.total_matched);
      } catch (err) {
        if (isAppend || reqSeq === loadSeqRef.current) {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (isAppend) {
          setLoadingMore(false);
        } else {
          inFlightBufferRef.current.release(reqSeq);
          if (reqSeq === loadSeqRef.current) {
            setLoading(false);
          }
        }
      }
    },
    [
      client,
      filterKey,
      decisionFilter,
      groupFilter,
      agentFilter,
      actionFilter,
      policyIdFilter,
      buildTimeBounds,
    ],
  );

  const resyncAfterLag = useCallback(
    async (payload?: AuditLaggedPayload, rawData?: string) => {
      resyncAbortRef.current?.abort();
      const ac = new AbortController();
      resyncAbortRef.current = ac;
      lagResyncInFlightRef.current = true;

      // Synchronously register/extend openGapRef BEFORE any async HTTP call so chained lagged events
      // always inherit the earliest unclosed gapStartId.
      const gapStartId = openGapRef.current
        ? openGapRef.current.gapStartId
        : lastContiguousAuditIdRef.current;
      const targetLatestId = Math.max(
        openGapRef.current?.targetLatestId ?? 0,
        latestObservedAuditIdRef.current,
        payload?.last_audit_id ?? 0,
      );
      openGapRef.current = {
        gapStartId,
        targetLatestId,
        minCoveredId: openGapRef.current?.minCoveredId ?? Infinity,
      };

      const skippedLabel =
        payload && payload.skipped > 0
          ? `跳过 ${payload.skipped} 条`
          : rawData
            ? rawData.slice(0, 80)
            : '存在消息缺口';
      setLaggedBanner({
        tone: 'info',
        message: `检测到实时流滞后（${skippedLabel}），正在补拉缺失记录...`,
      });

      const { since_ts_ns, until_ts_ns } = computeTimeBounds(
        timeRangeRef.current,
        untilTimeInputRef.current,
      );

      const collected: DecisionAuditRecord[] = [];
      let cursor: number | undefined = undefined;
      let latestNextCursor: number | null = null;
      let latestTotal: number | undefined = undefined;
      let minFetchedId = Infinity;
      let coveredGap = false;

      try {
        for (let page = 0; page < MAX_LAG_RESYNC_PAGES; page += 1) {
          if (ac.signal.aborted) return;
          const res = await client.queryAuditDecisions({
            decision: decisionFilter,
            group_id: groupFilter.trim() || undefined,
            agent_id: agentFilter.trim() || undefined,
            action: actionFilterRef.current.trim() || undefined,
            policy_id: policyIdFilterRef.current.trim() || undefined,
            since_ts_ns,
            until_ts_ns,
            cursor,
            limit: 50,
          });
          if (ac.signal.aborted) return;

          collected.push(...res.items);
          latestNextCursor = res.next_cursor ?? null;
          latestTotal = res.total_matched;

          for (const item of res.items) {
            if (item.audit_id < minFetchedId) minFetchedId = item.audit_id;
          }

          const reachedEnd = res.items.length === 0 || latestNextCursor === null;
          const reachedGapStart = gapStartId > 0 && minFetchedId <= gapStartId + 1;
          if (reachedEnd || reachedGapStart) {
            coveredGap = true;
            break;
          }
          cursor = latestNextCursor ?? undefined;
        }

        // Update latestObservedAuditIdRef without prematurely advancing lastContiguousAuditIdRef.
        trackObservedIds(collected, false);
        hasExpandedHistoryRef.current = true;

        // Merge safely without truncation so in-flight real-time SSE arrivals are NEVER clobbered.
        setRecords((prev) => mergeAuditRecords(prev, collected, null));
        if (latestTotal !== undefined) {
          setTotalMatched((prev) =>
            prev !== undefined ? Math.max(prev, latestTotal!) : latestTotal,
          );
        }

        if (coveredGap) {
          openGapRef.current = null;
          lastContiguousAuditIdRef.current = Math.max(
            lastContiguousAuditIdRef.current,
            latestObservedAuditIdRef.current,
            targetLatestId,
          );
          setLaggedBanner({
            tone: 'success',
            message: `滞后缺口补拉完成，已安全合并 ${collected.length} 条记录。`,
          });
        } else {
          // Gap still unclosed (> 250 records): MUST NOT advance lastContiguousAuditIdRef or claim completion!
          const nextMinCovered = Math.min(
            openGapRef.current?.minCoveredId ?? Infinity,
            Number.isFinite(minFetchedId) ? minFetchedId : Infinity,
          );
          openGapRef.current = {
            gapStartId,
            targetLatestId: Math.max(targetLatestId, latestObservedAuditIdRef.current),
            minCoveredId: Number.isFinite(nextMinCovered) ? nextMinCovered : gapStartId + 1,
          };
          if (latestNextCursor !== null) {
            setNextCursor(latestNextCursor);
          }
          const rangeHint =
            gapStartId > 0 && Number.isFinite(minFetchedId)
              ? `（断点 #${gapStartId} 至 #${minFetchedId - 1}）`
              : '';
          setLaggedBanner({
            tone: 'warning',
            message: `已补拉最新 ${collected.length} 条，仍有更早缺口未完全覆盖${rangeHint}，可点击继续加载历史或重置筛选。`,
          });
        }
      } catch (err) {
        if (!ac.signal.aborted) {
          openGapRef.current = {
            gapStartId,
            targetLatestId: Math.max(targetLatestId, latestObservedAuditIdRef.current),
            minCoveredId: Number.isFinite(minFetchedId)
              ? minFetchedId
              : (openGapRef.current?.minCoveredId ?? gapStartId + 1),
          };
          setLaggedBanner({
            tone: 'error',
            message: `滞后补拉失败（${err instanceof Error ? err.message : String(err)}），连续断点保持在 #${lastContiguousAuditIdRef.current}，请点击刷新重试。`,
          });
        }
      } finally {
        if (resyncAbortRef.current === ac) {
          lagResyncInFlightRef.current = false;
        }
      }
    },
    [client, decisionFilter, groupFilter, agentFilter, computeTimeBounds],
  );

  const resyncAfterLagRef = useRef(resyncAfterLag);
  useEffect(() => {
    resyncAfterLagRef.current = resyncAfterLag;
  }, [resyncAfterLag]);

  useEffect(() => {
    void loadDecisions();
  }, [loadDecisions]);

  // SSE subscription depends ONLY on server-side stream parameters so parent re-renders never cause reconnects.
  useEffect(() => {
    sseAbortRef.current?.abort();
    setSseConnected(false);
    if (!sseEnabled) return;

    const ac = new AbortController();
    sseAbortRef.current = ac;

    client.subscribeAuditStream(
      {
        decision: decisionFilter,
        group_id: groupFilter.trim() || undefined,
        agent_id: agentFilter.trim() || undefined,
        // Dynamic getter ensures underlying automatic SSE reconnects always read the latest
        // CONTIGUOUS watermark and never jump ahead to unclosed post-gap evt.id values.
        getLastEventId: () =>
          lastContiguousAuditIdRef.current > 0
            ? String(lastContiguousAuditIdRef.current)
            : undefined,
      },
      {
        onOpen: () => setSseConnected(true),
        onClose: () => setSseConnected(false),
        onError: () => setSseConnected(false),
        onLagged: (payload, rawData) => {
          void resyncAfterLagRef.current(payload, rawData);
        },
        onDecision: (rec) => {
          const isNewerThanObserved = rec.audit_id > latestObservedAuditIdRef.current;
          if (isNewerThanObserved) {
            latestObservedAuditIdRef.current = rec.audit_id;
          }
          // Only advance contiguous watermark when there is no open/unclosed lag gap.
          if (
            !lagResyncInFlightRef.current &&
            openGapRef.current === null &&
            rec.audit_id > lastContiguousAuditIdRef.current
          ) {
            lastContiguousAuditIdRef.current = rec.audit_id;
          }

          // Match backend exact equality semantics for action & policy_id, plus active time window.
          const actF = actionFilterRef.current.trim();
          const polF = policyIdFilterRef.current.trim();
          if (actF && rec.action !== actF) return;
          if (polF && !rec.determining_policies.includes(polF)) return;

          const { since_ts_ns, until_ts_ns } = computeTimeBounds(
            timeRangeRef.current,
            untilTimeInputRef.current,
          );
          if (since_ts_ns !== undefined && rec.ts_ns < since_ts_ns) return;
          if (until_ts_ns !== undefined && rec.ts_ns > until_ts_ns) return;

          // Buffer ONLY while a non-append HTTP refresh is actively in-flight (zero leak at idle).
          inFlightBufferRef.current.push(rec);

          // Apply 300-row soft cap ONLY when user has not expanded deep historical pagination.
          const limit = hasExpandedHistoryRef.current ? null : REALTIME_SOFT_LIMIT;
          setRecords((prev) => mergeAuditRecords(prev, [rec], limit));
          if (isNewerThanObserved) {
            setTotalMatched((prev) => (prev !== undefined ? prev + 1 : prev));
          }

          setFlashIds((prev) => new Set(prev).add(rec.audit_id));
          const timer = setTimeout(() => {
            flashTimersRef.current.delete(timer);
            setFlashIds((prev) => {
              const next = new Set(prev);
              next.delete(rec.audit_id);
              return next;
            });
          }, 2500);
          flashTimersRef.current.add(timer);

          if (rec.decision === 'deny') {
            onNewDenyCountRef.current?.(1);
          }
        },
      },
      ac.signal,
    );

    return () => {
      ac.abort();
      setSseConnected(false);
    };
  }, [client, sseEnabled, decisionFilter, groupFilter, agentFilter, computeTimeBounds]);

  const openDetail = async (rec: DecisionAuditRecord) => {
    setSelected(rec);
    setTaintState(null);
    setTaintError(null);
    setTaintLoading(true);
    setApprovalResult(null);
    setApprovalError(null);

    const inputSha =
      typeof rec.input?.content_sha256 === 'string'
        ? rec.input.content_sha256
        : typeof rec.input?.file_content_sha256 === 'string'
          ? rec.input.file_content_sha256
          : '';

    setApprovalForm({
      object_id: String(rec.input?.path || rec.input?.host || `obj-${rec.request_id}`),
      content_sha256: inputSha,
      to_conf: '',
      to_integ: (rec.taints?.integ || []).join(', '),
      ttl_secs: 300,
      requester: rec.agent_id,
    });

    try {
      // When task_id is available, query by task_id only so all cross-agent peers in the task are returned.
      // When no task_id exists, query global taint state instead of narrowing to a single agent_id.
      const ts = await client.getTaintState(
        rec.delegation?.task_id ? { task_id: rec.delegation.task_id } : undefined,
      );
      setTaintState(ts);
    } catch (err) {
      setTaintError(err instanceof Error ? err.message : String(err));
    } finally {
      setTaintLoading(false);
    }
  };

  const handleIssueApproval = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!approvalForm.content_sha256.trim()) {
      setApprovalError('请填写待脱敏内容的真实 SHA-256 摘要（content_sha256）。');
      return;
    }
    setIssuingApproval(true);
    setApprovalError(null);
    try {
      const res = await client.issueTaintApproval({
        object_id: approvalForm.object_id.trim(),
        content_sha256: approvalForm.content_sha256.trim(),
        to_label: {
          conf: approvalForm.to_conf
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          integ: approvalForm.to_integ
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        },
        ttl_secs: Number(approvalForm.ttl_secs) || 300,
        requester: approvalForm.requester.trim() || undefined,
      });
      setApprovalResult(res);
    } catch (err) {
      setApprovalError(err instanceof Error ? err.message : String(err));
    } finally {
      setIssuingApproval(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Filter Bar */}
      <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-xs">
              {(
                [
                  { value: 'deny', label: '仅拦截 Deny' },
                  { value: '', label: '全部裁决' },
                  { value: 'allow', label: '仅放行 Allow' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.label}
                  type="button"
                  onClick={() => setDecisionFilter(opt.value)}
                  className={`rounded px-2.5 py-1 font-medium transition ${
                    decisionFilter === opt.value
                      ? opt.value === 'deny'
                        ? 'bg-rose-600 text-white shadow-xs'
                        : 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {totalMatched !== undefined && (
              <span className="font-mono text-[11px] text-slate-500">
                共匹配 {totalMatched} 条（已加载 {records.length}）
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {client.isDboxMock() && (
              <button
                type="button"
                onClick={() => client.getMockBackend().emitSimulatedDenyEvent()}
                className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-800 hover:bg-rose-100"
              >
                <Zap className="h-3.5 w-3.5" />
                模拟实时 Deny
              </button>
            )}
            <button
              type="button"
              onClick={() => setSseEnabled((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium ${
                sseEnabled
                  ? sseConnected
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    : 'border-amber-300 bg-amber-50 text-amber-900'
                  : 'border-slate-300 bg-white text-slate-600'
              }`}
            >
              <Radio
                className={`h-3.5 w-3.5 ${sseConnected ? 'animate-pulse text-emerald-600' : ''}`}
              />
              SSE 实时推流：{sseEnabled ? (sseConnected ? '已连接' : '重连中') : '已暂停'}
            </button>
            <button
              type="button"
              onClick={() => void loadDecisions()}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              刷新
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 md:grid-cols-6">
          <input
            type="text"
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            placeholder="group_id"
            className="rounded border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            placeholder="agent_id"
            className="rounded border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="action (如 http:request)"
            className="rounded border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
          />
          <input
            type="text"
            value={policyIdFilter}
            onChange={(e) => setPolicyIdFilter(e.target.value)}
            placeholder="policy_id (@id)"
            className="rounded border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
          />
          <select
            aria-label="起始时间范围"
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as typeof timeRange)}
            className="rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="all">全部起始时间</option>
            <option value="15m">最近 15 分钟</option>
            <option value="1h">最近 1 小时</option>
            <option value="24h">最近 24 小时</option>
          </select>
          <input
            type="datetime-local"
            aria-label="截止时间 until_ts_ns"
            value={untilTimeInput}
            onChange={(e) => setUntilTimeInput(e.target.value)}
            title="截止时间 (until_ts_ns)"
            className="rounded border border-slate-200 bg-white px-2 py-1.5 text-xs focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      {laggedBanner && (
        <div
          role={laggedBanner.tone === 'warning' || laggedBanner.tone === 'error' ? 'alert' : 'status'}
          data-banner-tone={laggedBanner.tone}
          className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-4 py-2 text-xs ${
            laggedBanner.tone === 'success'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900'
              : laggedBanner.tone === 'error'
                ? 'border-rose-300 bg-rose-50 text-rose-900'
                : laggedBanner.tone === 'warning'
                  ? 'border-amber-400 bg-amber-100 font-medium text-amber-950'
                  : 'border-blue-200 bg-blue-50 text-blue-900'
          }`}
        >
          <span>{laggedBanner.message}</span>
          <div className="flex items-center gap-2">
            {laggedBanner.tone === 'warning' && nextCursor !== null && (
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void loadDecisions(nextCursor)}
                className="rounded border border-amber-500 bg-white px-2 py-0.5 text-[11px] font-medium text-amber-950 hover:bg-amber-50"
              >
                继续加载历史
              </button>
            )}
            <button
              type="button"
              onClick={() => setLaggedBanner(null)}
              className="text-[11px] underline"
            >
              关闭
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          获取裁决审计记录失败：{error}
        </div>
      )}

      {/* Decisions Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
          <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th className="px-3.5 py-2.5">时间 / ID</th>
              <th className="px-3 py-2.5">裁决</th>
              <th className="px-3 py-2.5">主体 &amp; 分组</th>
              <th className="px-3 py-2.5">动作 &amp; 目标参数</th>
              <th className="px-3 py-2.5">命中规则 (@id)</th>
              <th className="px-3 py-2.5">委托 / 污点风险</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {records.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  {loading ? '正在检索持久化审计记录...' : '暂无匹配的裁决记录'}
                </td>
              </tr>
            ) : (
              records.map((rec) => {
                const isFlashing = flashIds.has(rec.audit_id);
                return (
                  <tr
                    key={rec.audit_id}
                    onClick={() => void openDetail(rec)}
                    className={`cursor-pointer transition hover:bg-slate-50 ${
                      isFlashing
                        ? 'animate-flash-deny'
                        : rec.decision === 'deny'
                          ? 'bg-rose-50/25'
                          : ''
                    }`}
                  >
                    <td className="whitespace-nowrap px-3.5 py-3">
                      <div className="font-mono text-slate-800">{formatNsTime(rec.ts_ns)}</div>
                      <div className="font-mono text-[10px] text-slate-400">
                        #{rec.audit_id} · gen-{rec.generation}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <DecisionBadge decision={rec.decision} />
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono font-medium text-slate-900">{rec.agent_id}</div>
                      <div className="font-mono text-[11px] text-slate-500">{rec.group_id}</div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono font-semibold text-slate-900">{rec.action}</div>
                      <div className="max-w-xs truncate font-mono text-[11px] text-slate-500">
                        {JSON.stringify(rec.input)}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {rec.determining_policies.length > 0 ? (
                          rec.determining_policies.map((pid) => (
                            <span
                              key={pid}
                              className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[11px] text-indigo-800"
                            >
                              {pid}
                            </span>
                          ))
                        ) : (
                          <span className="text-slate-400">default-deny</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {rec.delegation && (
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                              rec.delegation.in_scope
                                ? 'border-slate-200 bg-slate-100 text-slate-700'
                                : 'border-rose-300 bg-rose-100 font-semibold text-rose-800'
                            }`}
                          >
                            <GitBranch className="h-2.5 w-2.5" />
                            {rec.delegation.hop_count} 跳{!rec.delegation.in_scope ? ' · 越权' : ''}
                          </span>
                        )}
                        {rec.taints && !rec.taints.flow_ok && (
                          <span className="rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] text-rose-700">
                            flow_ok=false
                          </span>
                        )}
                        {rec.taints && rec.taints.conf.length > 0 && (
                          <span className="rounded bg-purple-50 px-1.5 py-0.5 font-mono text-[10px] text-purple-800">
                            {rec.taints.conf[0]}
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>

        {nextCursor !== null && (
          <div className="flex justify-center border-t border-slate-100 bg-slate-50/60 py-2.5">
            <button
              type="button"
              disabled={loadingMore}
              onClick={() => void loadDecisions(nextCursor)}
              className="rounded border border-slate-300 bg-white px-4 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {loadingMore ? '加载中...' : `加载更多历史记录 (cursor < ${nextCursor})`}
            </button>
          </div>
        )}
      </div>

      {/* Audit Record Detail + Delegation Chain + Taint Causal Graph + Approval Form Drawer */}
      <Drawer
        open={Boolean(selected)}
        title={selected ? `裁决溯源详情 #${selected.audit_id}` : ''}
        subtitle={
          selected
            ? `${selected.request_id} · gen-${selected.generation} (${shortHash(selected.policy_hash)})`
            : undefined
        }
        widthClass="max-w-3xl"
        onClose={() => setSelected(null)}
      >
        {selected && (
          <div className="space-y-5 text-xs">
            {/* Core Summary */}
            <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5 md:grid-cols-4">
              <div>
                <div className="text-[11px] text-slate-500">裁决结果</div>
                <div className="mt-1">
                  <DecisionBadge decision={selected.decision} />
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">主体 Agent</div>
                <div className="mt-1 font-mono font-semibold text-slate-900">{selected.agent_id}</div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">动作 Action</div>
                <div className="mt-1 font-mono font-semibold text-slate-900">{selected.action}</div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">时间</div>
                <div className="mt-1 font-mono text-slate-800">{formatNsTime(selected.ts_ns)}</div>
              </div>
            </div>

            {/* Determining Policies & Raw Input JSON */}
            <div className="space-y-2">
              <div className="font-semibold text-slate-800">命中策略规则 (@id) 与原始参数</div>
              <div className="flex flex-wrap gap-1.5">
                {selected.determining_policies.map((pid) => (
                  <span
                    key={pid}
                    className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-xs text-indigo-800"
                  >
                    @id(&quot;{pid}&quot;)
                  </span>
                ))}
                {selected.determining_policies.length === 0 && (
                  <span className="text-slate-500">无匹配 Permit 规则（默认拒绝）</span>
                )}
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
                {JSON.stringify(selected.input, null, 2)}
              </pre>
            </div>

            {/* Multi-hop Delegation Chain Visualization */}
            {selected.delegation && (
              <div className="space-y-3 rounded-lg border border-slate-200 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                    <GitBranch className="h-4 w-4 text-slate-600" />
                    多跳委托链视图
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px]">
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-slate-700">
                      task_id: {selected.delegation.task_id}
                    </span>
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-slate-700">
                      hop_count: {selected.delegation.hop_count}
                    </span>
                    {selected.delegation.in_scope ? (
                      <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-emerald-700">
                        in_scope=true
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-100 px-2 py-0.5 font-semibold text-rose-800">
                        <ShieldAlert className="h-3 w-3" />
                        in_scope=false (越权隔山打牛)
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <div className="rounded-md border border-blue-200 bg-blue-50 px-3 py-2 font-mono text-xs text-blue-900">
                    <div className="text-[10px] uppercase text-blue-600">Origin</div>
                    {selected.delegation.origin}
                  </div>
                  {selected.delegation.chain.map((hop, idx) => {
                    const isLast = idx === selected.delegation!.chain.length - 1;
                    return (
                      <div key={`${hop}-${idx}`} className="flex items-center gap-2">
                        <ArrowRight className="h-4 w-4 text-slate-400" />
                        <div
                          className={`rounded-md border px-3 py-2 font-mono text-xs ${
                            isLast && !selected.delegation!.in_scope
                              ? 'border-rose-400 bg-rose-50 font-semibold text-rose-900'
                              : 'border-slate-200 bg-slate-50 text-slate-800'
                          }`}
                        >
                          <div className="text-[10px] text-slate-500">Hop {idx + 1}</div>
                          {hop}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Cross-Agent Taint Causal Graph */}
            <div className="space-y-2 rounded-lg border border-slate-200 p-4">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Activity className="h-4 w-4 text-slate-600" />
                跨 Agent 污点因果图 (GET /v1/taint/state)
              </div>
              <TaintCausalGraph
                taintState={taintState}
                loading={taintLoading}
                error={taintError}
                record={selected}
              />
            </div>

            {/* Manual Declassification Approval Form */}
            <form
              onSubmit={(e) => void handleIssueApproval(e)}
              className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
            >
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Stamp className="h-4 w-4 text-slate-600" />
                人工降级审批表单 (POST /v1/taint/approval)
              </div>
              <p className="text-[11px] text-slate-500">
                后端强制执行 <code className="font-mono">from.integ ⊆ to_label.integ</code>：脱敏审批仅允许降级机密性标签（conf），不可剥离已存在的完整性缺陷标签（integ）。
              </p>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-600">Object ID</label>
                  <input
                    type="text"
                    required
                    value={approvalForm.object_id}
                    onChange={(e) => setApprovalForm({ ...approvalForm, object_id: e.target.value })}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">授权兑换主体 (requester)</label>
                  <input
                    type="text"
                    value={approvalForm.requester}
                    onChange={(e) => setApprovalForm({ ...approvalForm, requester: e.target.value })}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="mb-1 block text-slate-600">
                    内容 SHA-256 绑定 (content_sha256，必填)
                  </label>
                  <input
                    type="text"
                    required
                    value={approvalForm.content_sha256}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, content_sha256: e.target.value })
                    }
                    placeholder="填入待审批文件或消息的 64 位小写 hex SHA-256"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">
                    目标 Conf 标签 (to_label.conf，空为降级公开)
                  </label>
                  <input
                    type="text"
                    value={approvalForm.to_conf}
                    onChange={(e) => setApprovalForm({ ...approvalForm, to_conf: e.target.value })}
                    placeholder="逗号分隔，留空表示降级为公开"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">
                    保留 Integ 标签 (to_label.integ，默认继承原标签)
                  </label>
                  <input
                    type="text"
                    aria-label="目标 Integ 标签"
                    value={approvalForm.to_integ}
                    onChange={(e) => setApprovalForm({ ...approvalForm, to_integ: e.target.value })}
                    placeholder="逗号分隔，如 untrusted:web"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">TTL (秒)</label>
                  <input
                    type="number"
                    min={30}
                    value={approvalForm.ttl_secs}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, ttl_secs: Number(e.target.value) })
                    }
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>

              {approvalError && (
                <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                  {approvalError}
                </div>
              )}

              {approvalResult && (
                <div className="space-y-1.5 rounded border border-emerald-300 bg-emerald-50 p-3">
                  <div className="flex items-center justify-between">
                    <strong className="text-emerald-900">一次性脱敏审批凭证已签发</strong>
                    <CopyButton text={approvalResult.approval_token} label="复制凭证" />
                  </div>
                  <pre className="overflow-x-auto rounded bg-white p-2 font-mono text-[11px] text-emerald-950">
                    {approvalResult.approval_token}
                  </pre>
                  <div className="text-[11px] text-emerald-800">
                    Nonce: {approvalResult.nonce} · 过期: {formatNsTime(approvalResult.expires_at_ns)}
                  </div>
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={issuingApproval}
                  className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  {issuingApproval ? '签发中...' : '签发一次性降级审批凭证'}
                </button>
              </div>
            </form>
          </div>
        )}
      </Drawer>
    </div>
  );
}
