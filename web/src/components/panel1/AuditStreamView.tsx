import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  FileCheck2,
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
  FileCompletionRecord,
  FileReviewStatus,
  IssueApprovalResponse,
  TaintStateResponse,
} from '../../types/api';
import { CopyButton } from '../common/CopyButton';
import { Drawer } from '../common/Drawer';
import { DecisionBadge } from '../common/StatusBadge';

const REALTIME_SOFT_LIMIT = 300;
const MAX_LAG_RESYNC_PAGES = 5;
const COMPLETIONS_PAGE_SIZE = 100;
const MAX_COMPLETION_BACKFILL_PAGES = 20;

const REVIEW_STATUS_META: Record<
  FileReviewStatus,
  { label: string; badgeClass: string }
> = {
  Pending: {
    label: 'Pending · 等待扫描',
    badgeClass: 'border-slate-300 bg-slate-100 text-slate-700',
  },
  Ready: {
    label: 'Ready · 待审核',
    badgeClass: 'border-sky-300 bg-sky-50 text-sky-800',
  },
  Scanning: {
    label: 'Scanning · 扫描中',
    badgeClass: 'border-indigo-300 bg-indigo-50 text-indigo-800',
  },
  Approved: {
    label: 'Approved · 已放行',
    badgeClass: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  },
  Clean: {
    label: 'Clean · 无需脱敏',
    badgeClass: 'border-emerald-200 bg-emerald-50/70 text-emerald-700',
  },
  Rejected: {
    label: 'Rejected · 已拦截待审批',
    badgeClass: 'border-rose-300 bg-rose-50 font-semibold text-rose-800',
  },
  Superseded: {
    label: 'Superseded · 已被新版本替代',
    badgeClass: 'border-slate-200 bg-slate-50 text-slate-500',
  },
  Error: {
    label: 'Error · 审核异常',
    badgeClass: 'border-amber-300 bg-amber-50 font-semibold text-amber-900',
  },
};

const ALL_REVIEW_STATUSES: FileReviewStatus[] = [
  'Pending',
  'Ready',
  'Scanning',
  'Approved',
  'Clean',
  'Rejected',
  'Superseded',
  'Error',
];

export function isTerminalNonActionableCompletionStatus(status: FileReviewStatus): boolean {
  return status === 'Approved' || status === 'Clean' || status === 'Superseded';
}

export function isAttentionCompletionStatus(status: FileReviewStatus): boolean {
  return status === 'Pending' || status === 'Ready' || status === 'Rejected' || status === 'Error';
}

/**
 * Monotonic merge predicate for completion records keyed by `completion_id`.
 * Ensures a late REST snapshot never overwrites a newer SSE or PATCH transition.
 */
export function shouldAcceptCompletionUpdate(
  existing: FileCompletionRecord | undefined,
  incoming: FileCompletionRecord,
): boolean {
  if (!existing) return true;
  const hasExistingSeq = existing.updated_seq !== undefined && existing.updated_seq !== null;
  const hasIncomingSeq = incoming.updated_seq !== undefined && incoming.updated_seq !== null;
  if (hasExistingSeq && hasIncomingSeq) {
    if (incoming.updated_seq! > existing.updated_seq!) return true;
    if (incoming.updated_seq! < existing.updated_seq!) return false;
    return incoming.updated_at_ns >= existing.updated_at_ns;
  }
  if (hasExistingSeq && !hasIncomingSeq) {
    return false;
  }
  if (!hasExistingSeq && hasIncomingSeq) {
    return true;
  }
  return incoming.updated_at_ns >= existing.updated_at_ns;
}

export function mergeCompletionRecords(
  existing: ReadonlyMap<number, FileCompletionRecord>,
  incoming: readonly FileCompletionRecord[],
): Map<number, FileCompletionRecord> {
  const next = new Map<number, FileCompletionRecord>(existing);
  for (const item of incoming) {
    const prev = next.get(item.completion_id);
    if (shouldAcceptCompletionUpdate(prev, item)) {
      next.set(item.completion_id, item);
    }
  }
  return next;
}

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

function ReviewStatusBadge({ status }: { status: FileReviewStatus }) {
  const meta = REVIEW_STATUS_META[status] ?? REVIEW_STATUS_META.Pending;
  return (
    <span
      data-review-status={status}
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10px] ${meta.badgeClass}`}
    >
      {meta.label}
    </span>
  );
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
  // Sub-view switcher: real-time audit decisions vs outbox file completions & object-version approvals
  const [activeSubTab, setActiveSubTab] = useState<'decisions' | 'completions'>('decisions');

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

  // Selected audit decision detail drawer
  const [selected, setSelected] = useState<DecisionAuditRecord | null>(null);
  const [taintState, setTaintState] = useState<TaintStateResponse | null>(null);
  const [taintLoading, setTaintLoading] = useState(false);
  const [taintError, setTaintError] = useState<string | null>(null);

  // Manual Release Approval form inside Audit Decision drawer
  const [approvalForm, setApprovalForm] = useState({
    action: 'taint:declassify' as 'taint:declassify' | 'taint:endorse',
    object_id: '',
    workspace_id: '',
    object_version: '',
    content_sha256: '',
    to_conf: '',
    to_integ: '',
    ttl_secs: 300,
    requester: '',
  });
  const [approvalResult, setApprovalResult] = useState<IssueApprovalResponse | null>(null);
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [issuingApproval, setIssuingApproval] = useState(false);

  // Outbox File Completions state
  const [completions, setCompletions] = useState<FileCompletionRecord[]>([]);
  const [completionStatusMap, setCompletionStatusMap] = useState<Record<number, FileReviewStatus>>(
    {},
  );
  const [offPageReadyCount, setOffPageReadyCount] = useState<number>(0);
  const [totalCompletionsCount, setTotalCompletionsCount] = useState<number>(0);
  const completionsByIdRef = useRef<Map<number, FileCompletionRecord>>(new Map());
  const snapshotLatestCompletionIdRef = useRef<number>(0);
  const completionsLoadSeqRef = useRef<number>(0);
  const knownCompletionIdsRef = useRef<Set<number>>(new Set());
  const lastCompletionSeqRef = useRef<number>(0);
  const [completionsLoading, setCompletionsLoading] = useState(false);
  const [completionsError, setCompletionsError] = useState<string | null>(null);
  const [completionStatusFilter, setCompletionStatusFilter] = useState<FileReviewStatus | ''>('');
  const completionStatusFilterRef = useRef<FileReviewStatus | ''>(completionStatusFilter);
  const [completionSearch, setCompletionSearch] = useState('');
  const [completionsSseConnected, setCompletionsSseConnected] = useState(false);
  const completionsSseAbortRef = useRef<AbortController | null>(null);

  // Outbox Release Approval drawer state
  const [selectedCompletion, setSelectedCompletion] = useState<FileCompletionRecord | null>(null);
  const [outboxApprovalForm, setOutboxApprovalForm] = useState({
    action: 'taint:declassify' as 'taint:declassify' | 'taint:endorse',
    requester: '',
    to_conf: '',
    to_integ: '',
    ttl_secs: 300,
  });
  const [outboxApprovalResult, setOutboxApprovalResult] = useState<IssueApprovalResponse | null>(
    null,
  );
  const [outboxApprovalError, setOutboxApprovalError] = useState<string | null>(null);
  const [outboxActionNotice, setOutboxActionNotice] = useState<string | null>(null);
  const [issuingOutboxApproval, setIssuingOutboxApproval] = useState(false);
  const [executingRelease, setExecutingRelease] = useState(false);

  // Cleanup all row-flash timers, in-flight refresh buffer, and any lag backfill on unmount
  useEffect(() => {
    const timers = flashTimersRef.current;
    const buffer = inFlightBufferRef.current;
    return () => {
      resyncAbortRef.current?.abort();
      completionsSseAbortRef.current?.abort();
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

  useEffect(() => {
    completionStatusFilterRef.current = completionStatusFilter;
  }, [completionStatusFilter]);

  useEffect(() => {
    completionsByIdRef.current = new Map();
    snapshotLatestCompletionIdRef.current = 0;
    knownCompletionIdsRef.current = new Set();
    lastCompletionSeqRef.current = 0;
    setCompletionStatusMap({});
    setOffPageReadyCount(0);
    setCompletions([]);
    setTotalCompletionsCount(0);
  }, [client]);

  const loadCompletions = useCallback(
    async (statusOverride?: FileReviewStatus | '') => {
      const effectiveStatus = statusOverride !== undefined ? statusOverride : completionStatusFilter;
      const loadSeq = ++completionsLoadSeqRef.current;
      setCompletionsLoading(true);
      setCompletionsError(null);
      try {
        const firstPage = await client.listCompletions({
          status: effectiveStatus || undefined,
          limit: COMPLETIONS_PAGE_SIZE,
        });
        const allFetched: FileCompletionRecord[] = [...firstPage.completions];

        // When the server omits `ready_count` and the first unfiltered page hits the page cap,
        // paginate ascending via `since_id` to the watermark so Ready items past the first 100 never vanish.
        if (
          !effectiveStatus &&
          firstPage.ready_count === undefined &&
          firstPage.completions.length >= COMPLETIONS_PAGE_SIZE
        ) {
          const minLoadedId = firstPage.completions.reduce(
            (min, item) => Math.min(min, item.completion_id),
            Infinity,
          );
          let sinceId = 0;
          for (let page = 0; page < MAX_COMPLETION_BACKFILL_PAGES; page += 1) {
            const extra = await client.listCompletions({
              since_id: sinceId,
              limit: COMPLETIONS_PAGE_SIZE,
            });
            if (extra.completions.length === 0) break;
            allFetched.push(...extra.completions);
            const pageMaxId = extra.completions.reduce(
              (max, item) => Math.max(max, item.completion_id),
              sinceId,
            );
            if (pageMaxId <= sinceId) break;
            sinceId = pageMaxId;
            if (
              extra.completions.length < COMPLETIONS_PAGE_SIZE ||
              (Number.isFinite(minLoadedId) && sinceId >= minLoadedId - 1)
            ) {
              break;
            }
          }
        }

        let maxSeq = Math.max(lastCompletionSeqRef.current, firstPage.latest_updated_seq ?? 0);
        for (const item of allFetched) {
          if (item.updated_seq !== undefined && item.updated_seq > maxSeq) {
            maxSeq = item.updated_seq;
          }
        }
        lastCompletionSeqRef.current = maxSeq;
        snapshotLatestCompletionIdRef.current = Math.max(
          snapshotLatestCompletionIdRef.current,
          firstPage.latest_completion_id ?? 0,
        );

        // Strictly monotonic merge by `updated_seq` so a late snapshot never overwrites a newer SSE record.
        const mergedMap = mergeCompletionRecords(completionsByIdRef.current, allFetched);
        completionsByIdRef.current = mergedMap;

        for (const id of mergedMap.keys()) {
          knownCompletionIdsRef.current.add(id);
        }

        const nextStatusMap: Record<number, FileReviewStatus> = {};
        for (const [id, rec] of mergedMap.entries()) {
          nextStatusMap[id] = rec.review_status;
        }
        setCompletionStatusMap(nextStatusMap);

        if (!effectiveStatus && loadSeq === completionsLoadSeqRef.current) {
          if (firstPage.ready_count !== undefined && firstPage.ready_count !== null) {
            const rawFetchedById = new Map<number, FileCompletionRecord>();
            for (const item of allFetched) {
              rawFetchedById.set(item.completion_id, item);
            }
            let rawFetchedReady = 0;
            for (const item of rawFetchedById.values()) {
              if (item.review_status === 'Ready') {
                rawFetchedReady += 1;
              }
            }
            setOffPageReadyCount(Math.max(0, firstPage.ready_count - rawFetchedReady));
          } else {
            setOffPageReadyCount(0);
          }
        }

        setTotalCompletionsCount((prev) =>
          Math.max(prev, knownCompletionIdsRef.current.size, firstPage.ready_count ?? 0),
        );

        const activeFilter = completionStatusFilterRef.current;
        const effectiveFilter = statusOverride !== undefined ? statusOverride : activeFilter;
        const visibleList = Array.from(mergedMap.values())
          .filter((item) => (!effectiveFilter ? true : item.review_status === effectiveFilter))
          .sort((a, b) => b.completion_id - a.completion_id);
        setCompletions(visibleList);

        setSelectedCompletion((prev) =>
          prev ? (mergedMap.get(prev.completion_id) ?? prev) : null,
        );
      } catch (err) {
        if (loadSeq === completionsLoadSeqRef.current) {
          setCompletionsError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (loadSeq === completionsLoadSeqRef.current) {
          setCompletionsLoading(false);
        }
      }
    },
    [client, completionStatusFilter],
  );

  const loadCompletionsRef = useRef(loadCompletions);
  useEffect(() => {
    loadCompletionsRef.current = loadCompletions;
  }, [loadCompletions]);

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

  // Eagerly load Outbox completions on mount so attention counts are populated before clicking the Outbox tab
  useEffect(() => {
    void loadCompletions();
  }, [loadCompletions]);

  // SSE subscription for audit decisions (depends ONLY on server-side stream parameters)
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

  // Eager SSE subscription for outbox completions so the Outbox attention badge updates live across tabs
  useEffect(() => {
    completionsSseAbortRef.current?.abort();
    setCompletionsSseConnected(false);
    if (!sseEnabled) return;

    const ac = new AbortController();
    completionsSseAbortRef.current = ac;

    client.subscribeCompletionsStream(
      {
        getLastEventId: () =>
          lastCompletionSeqRef.current > 0 ? String(lastCompletionSeqRef.current) : undefined,
      },
      {
        onOpen: () => setCompletionsSseConnected(true),
        onClose: () => setCompletionsSseConnected(false),
        onError: () => setCompletionsSseConnected(false),
        onLagged: () => {
          void loadCompletionsRef.current();
        },
        onCompletion: (item) => {
          if (item.updated_seq !== undefined && item.updated_seq > lastCompletionSeqRef.current) {
            lastCompletionSeqRef.current = item.updated_seq;
          }
          const existing = completionsByIdRef.current.get(item.completion_id);
          if (!shouldAcceptCompletionUpdate(existing, item)) {
            return;
          }
          const wasOffPageBeforeSnapshot =
            !existing && item.completion_id <= snapshotLatestCompletionIdRef.current;
          if (wasOffPageBeforeSnapshot && item.review_status === 'Ready') {
            // Avoid double-counting an older Ready item that was already counted in server `ready_count`.
            setOffPageReadyCount((prev) => Math.max(0, prev - 1));
          }
          completionsByIdRef.current.set(item.completion_id, item);
          knownCompletionIdsRef.current.add(item.completion_id);
          setTotalCompletionsCount((prev) => Math.max(prev, knownCompletionIdsRef.current.size));
          setCompletionStatusMap((prev) => ({
            ...prev,
            [item.completion_id]: item.review_status,
          }));
          setSelectedCompletion((prev) =>
            prev && prev.completion_id === item.completion_id ? item : prev,
          );
          const statusFilter = completionStatusFilterRef.current;
          setCompletions((prev) => {
            if (statusFilter && item.review_status !== statusFilter) {
              return prev.filter((c) => c.completion_id !== item.completion_id);
            }
            const exists = prev.some((c) => c.completion_id === item.completion_id);
            const next = exists
              ? prev.map((c) => (c.completion_id === item.completion_id ? item : c))
              : [item, ...prev];
            return next.sort((a, b) => b.completion_id - a.completion_id);
          });
        },
      },
      ac.signal,
    );

    return () => {
      ac.abort();
      setCompletionsSseConnected(false);
    };
  }, [client, sseEnabled]);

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
    const inputObjVer =
      typeof rec.input?.object_version === 'number' ? String(rec.input.object_version) : '';

    setApprovalForm({
      action: 'taint:declassify',
      object_id: String(rec.input?.path || rec.input?.host || `obj-${rec.request_id}`),
      workspace_id: rec.group_id || '',
      object_version: inputObjVer,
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
      setApprovalError('请填写待释放内容的真实 SHA-256 摘要（content_sha256）。');
      return;
    }
    const parsedVersion = approvalForm.object_version.trim()
      ? Number(approvalForm.object_version.trim())
      : undefined;
    if (
      parsedVersion !== undefined &&
      (!Number.isInteger(parsedVersion) || parsedVersion < 1)
    ) {
      setApprovalError('对象版本号 object_version 必须为正整数。');
      return;
    }

    setIssuingApproval(true);
    setApprovalError(null);
    try {
      const res = await client.issueReleaseApproval({
        object_id: approvalForm.object_id.trim(),
        action: approvalForm.action,
        workspace_id: approvalForm.workspace_id.trim() || undefined,
        object_version: parsedVersion,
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

  const updateOutboxApprovalForm = (
    updater:
      | Partial<typeof outboxApprovalForm>
      | ((prev: typeof outboxApprovalForm) => typeof outboxApprovalForm),
  ) => {
    setOutboxApprovalForm((prev) =>
      typeof updater === 'function' ? updater(prev) : { ...prev, ...updater },
    );
    setOutboxApprovalResult(null);
    setOutboxApprovalError(null);
  };

  const openCompletionApprovalDrawer = (item: FileCompletionRecord) => {
    const defaultAction: 'taint:declassify' | 'taint:endorse' =
      item.effective_conf.length > 0 || item.effective_conf_classes.length > 0
        ? 'taint:declassify'
        : 'taint:endorse';
    setSelectedCompletion(item);
    setOutboxApprovalResult(null);
    setOutboxApprovalError(null);
    setOutboxActionNotice(null);
    setOutboxApprovalForm({
      action: defaultAction,
      requester: item.producer_id,
      to_conf: defaultAction === 'taint:endorse' ? item.effective_conf.join(', ') : '',
      to_integ: defaultAction === 'taint:declassify' ? item.effective_integ.join(', ') : '',
      ttl_secs: 300,
    });
  };

  const handleIssueOutboxApproval = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedCompletion) return;
    if (
      selectedCompletion.review_status === 'Pending' ||
      isTerminalNonActionableCompletionStatus(selectedCompletion.review_status) ||
      !selectedCompletion.content_sha256.trim()
    ) {
      setOutboxApprovalError(
        isTerminalNonActionableCompletionStatus(selectedCompletion.review_status)
          ? `当前记录处于终态（${selectedCompletion.review_status}），无需或不可签发一次性审批单。`
          : '该文件尚未完成稳定落盘（处于 Pending 状态或缺少 content_sha256），无法签发版本绑定一次性审批单。',
      );
      return;
    }
    setIssuingOutboxApproval(true);
    setOutboxApprovalError(null);
    setOutboxActionNotice(null);
    try {
      const targetConf =
        outboxApprovalForm.action === 'taint:endorse'
          ? [...selectedCompletion.effective_conf]
          : outboxApprovalForm.to_conf
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);
      const targetInteg =
        outboxApprovalForm.action === 'taint:declassify'
          ? [...selectedCompletion.effective_integ]
          : outboxApprovalForm.to_integ
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);
      const res = await client.issueReleaseApproval({
        object_id: selectedCompletion.object_ref,
        action: outboxApprovalForm.action,
        workspace_id: selectedCompletion.workspace_id,
        object_version: selectedCompletion.object_version,
        from_label: {
          conf: selectedCompletion.effective_conf,
          integ: selectedCompletion.effective_integ,
        },
        content_sha256: selectedCompletion.content_sha256,
        to_label: {
          conf: targetConf,
          integ: targetInteg,
        },
        ttl_secs: Number(outboxApprovalForm.ttl_secs) || 300,
        requester: outboxApprovalForm.requester.trim() || undefined,
      });
      setOutboxApprovalResult(res);
    } catch (err) {
      setOutboxApprovalError(err instanceof Error ? err.message : String(err));
    } finally {
      setIssuingOutboxApproval(false);
    }
  };

  const handleExecuteOutboxRelease = async () => {
    if (!selectedCompletion || !outboxApprovalResult) return;
    setExecutingRelease(true);
    setOutboxApprovalError(null);
    try {
      const targetConf =
        outboxApprovalForm.action === 'taint:endorse'
          ? [...selectedCompletion.effective_conf]
          : outboxApprovalForm.to_conf
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);
      const targetInteg =
        outboxApprovalForm.action === 'taint:declassify'
          ? [...selectedCompletion.effective_integ]
          : outboxApprovalForm.to_integ
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean);
      if (outboxApprovalForm.action === 'taint:endorse') {
        const removedDefects = selectedCompletion.effective_integ.filter(
          (tag) => !targetInteg.includes(tag),
        );
        if (removedDefects.length === 0) {
          throw new Error(
            '当前目标 Integ 标签未移除任何完整性缺陷，请清空或删减目标 Integ 标签并重新签发审批单。',
          );
        }
        const res = await client.endorseObject({
          object_id: selectedCompletion.object_ref,
          workspace_id: selectedCompletion.workspace_id,
          object_version: selectedCompletion.object_version,
          content_sha256: selectedCompletion.content_sha256,
          remove_defects: removedDefects,
          requester: outboxApprovalForm.requester.trim() || selectedCompletion.producer_id,
          reason: '控制台一次性审批单版本绑定完整性背书',
          release_approval: outboxApprovalResult.release_approval,
        });
        setOutboxActionNotice(
          `对象 ${res.object_id} (v${res.object_version ?? selectedCompletion.object_version}) 已完成完整性背书并放行。`,
        );
      } else {
        const res = await client.declassifyObject({
          object_id: selectedCompletion.object_ref,
          workspace_id: selectedCompletion.workspace_id,
          object_version: selectedCompletion.object_version,
          content_sha256: selectedCompletion.content_sha256,
          from_label: {
            conf: selectedCompletion.effective_conf,
            integ: selectedCompletion.effective_integ,
          },
          to_label: {
            conf: targetConf,
            integ: targetInteg,
          },
          requester: outboxApprovalForm.requester.trim() || selectedCompletion.producer_id,
          reason: '控制台一次性审批单版本绑定降级释放',
          release_approval: outboxApprovalResult.release_approval,
        });
        setOutboxActionNotice(
          `对象 ${res.object_id} (v${res.object_version ?? selectedCompletion.object_version}) 已完成一次性降级释放并标记为 Approved。`,
        );
      }
      await loadCompletions();
    } catch (err) {
      setOutboxApprovalError(err instanceof Error ? err.message : String(err));
    } finally {
      setExecutingRelease(false);
    }
  };

  const handlePatchCompletionStatus = async (
    item: FileCompletionRecord,
    nextStatus: FileReviewStatus,
    reason?: string,
  ) => {
    setOutboxApprovalError(null);
    try {
      const updated = await client.patchCompletionStatus(item.completion_id, {
        status: nextStatus,
        reason: reason ?? null,
        object_version: item.object_version,
        content_sha256: item.content_sha256,
      });
      if (updated.updated_seq !== undefined && updated.updated_seq > lastCompletionSeqRef.current) {
        lastCompletionSeqRef.current = updated.updated_seq;
      }
      const existing = completionsByIdRef.current.get(updated.completion_id);
      if (shouldAcceptCompletionUpdate(existing, updated)) {
        completionsByIdRef.current.set(updated.completion_id, updated);
        setCompletions((prev) =>
          prev.map((c) => (c.completion_id === updated.completion_id ? updated : c)),
        );
        setCompletionStatusMap((prev) => ({
          ...prev,
          [updated.completion_id]: updated.review_status,
        }));
        setSelectedCompletion((prev) =>
          prev && prev.completion_id === updated.completion_id ? updated : prev,
        );
      }
      setOutboxActionNotice(`已更新文件完成记录 #${updated.completion_id} 状态为 ${updated.review_status}。`);
    } catch (err) {
      setOutboxApprovalError(err instanceof Error ? err.message : String(err));
    }
  };

  const attentionCompletionCount = useMemo(
    () =>
      Object.values(completionStatusMap).filter(isAttentionCompletionStatus).length +
      offPageReadyCount,
    [completionStatusMap, offPageReadyCount],
  );

  const filteredCompletions = useMemo(() => {
    const q = completionSearch.trim().toLowerCase();
    if (!q) return completions;
    return completions.filter(
      (c) =>
        c.path.toLowerCase().includes(q) ||
        c.producer_id.toLowerCase().includes(q) ||
        c.object_ref.toLowerCase().includes(q) ||
        c.workspace_id.toLowerCase().includes(q),
    );
  }, [completions, completionSearch]);

  return (
    <div className="space-y-4">
      {/* Top Sub-View Switcher: Audit Decisions vs Outbox File Completions */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveSubTab('decisions')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              activeSubTab === 'decisions'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            实时决策审计流
          </button>
          <button
            type="button"
            onClick={() => setActiveSubTab('completions')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
              activeSubTab === 'completions'
                ? 'bg-slate-900 text-white'
                : 'border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
            }`}
          >
            <FileCheck2 className="h-3.5 w-3.5" />
            发件箱文件完成与审批 (Outbox)
            {attentionCompletionCount > 0 && (
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  activeSubTab === 'completions'
                    ? 'bg-rose-500 text-white'
                    : 'bg-rose-100 text-rose-800'
                }`}
              >
                {attentionCompletionCount}
              </span>
            )}
          </button>
        </div>
        <span className="text-[11px] text-slate-500">
          {activeSubTab === 'decisions'
            ? '基于白盒规则与客观污点标签追踪实时决策与 model_hash'
            : '追踪写后扫描与版本绑定的一次性审批单（Release Approval）释放状态'}
        </span>
      </div>

      {activeSubTab === 'decisions' && (
        <>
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
                placeholder="group_id / workspace"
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
                  <th className="px-3.5 py-2.5">时间 / ID / Model</th>
                  <th className="px-3 py-2.5">裁决</th>
                  <th className="px-3 py-2.5">主体 &amp; 分组</th>
                  <th className="px-3 py-2.5">动作 &amp; 目标资源</th>
                  <th className="px-3 py-2.5">命中规则 (@id)</th>
                  <th className="px-3 py-2.5">委托 / 客观污点与载荷</th>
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
                    const payloadConf =
                      rec.taints?.payload_conf_classes && rec.taints.payload_conf_classes.length > 0
                        ? rec.taints.payload_conf_classes
                        : rec.taints?.payload_conf || [];
                    const payloadInteg =
                      rec.taints?.payload_integ_classes &&
                      rec.taints.payload_integ_classes.length > 0
                        ? rec.taints.payload_integ_classes
                        : rec.taints?.payload_integ || [];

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
                          <div className="mt-0.5 flex flex-wrap items-center gap-1 font-mono text-[10px] text-slate-400">
                            <span>
                              #{rec.audit_id} · gen-{rec.generation}
                            </span>
                            {rec.model_hash && (
                              <span
                                title={`model_hash: ${rec.model_hash}`}
                                className="rounded border border-slate-200 bg-slate-50 px-1 py-0.2 text-[10px] text-slate-600"
                              >
                                model:{shortHash(rec.model_hash)}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <DecisionBadge decision={rec.decision} />
                        </td>
                        <td className="px-3 py-3">
                          <div className="font-mono font-medium text-slate-900">{rec.agent_id}</div>
                          <div className="font-mono text-[11px] text-slate-500">{rec.group_id}</div>
                          {rec.roles && rec.roles.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {rec.roles.map((role) => (
                                <span
                                  key={role}
                                  className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.2 font-mono text-[10px] text-indigo-800"
                                >
                                  role:{role}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-3">
                          <div className="font-mono font-semibold text-slate-900">{rec.action}</div>
                          <div className="max-w-xs truncate font-mono text-[11px] text-slate-500">
                            {JSON.stringify(rec.input)}
                          </div>
                          {rec.resource_tags && rec.resource_tags.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {rec.resource_tags.map((tag) => (
                                <span
                                  key={tag}
                                  className="rounded border border-teal-200 bg-teal-50 px-1.5 py-0.2 font-mono text-[10px] text-teal-800"
                                >
                                  {tag}
                                </span>
                              ))}
                            </div>
                          )}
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
                                {rec.delegation.hop_count} 跳
                                {!rec.delegation.in_scope ? ' · 越权' : ''}
                              </span>
                            )}
                            {rec.taints &&
                              rec.taints.conf.slice(0, 2).map((tag) => (
                                <span
                                  key={`c-${tag}`}
                                  className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 font-mono text-[10px] text-purple-800"
                                >
                                  C:{tag}
                                </span>
                              ))}
                            {rec.taints &&
                              rec.taints.integ.slice(0, 2).map((tag) => (
                                <span
                                  key={`i-${tag}`}
                                  className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-800"
                                >
                                  I:{tag}
                                </span>
                              ))}
                            {payloadConf.slice(0, 2).map((cls) => (
                              <span
                                key={`pc-${cls}`}
                                className="rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] text-rose-700"
                              >
                                载荷C:{cls}
                              </span>
                            ))}
                            {payloadInteg.slice(0, 2).map((cls) => (
                              <span
                                key={`pi-${cls}`}
                                className="rounded border border-orange-200 bg-orange-50 px-1.5 py-0.5 font-mono text-[10px] text-orange-800"
                              >
                                载荷I:{cls}
                              </span>
                            ))}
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
        </>
      )}

      {activeSubTab === 'completions' && (
        <div className="space-y-4">
          {/* Outbox Completions Toolbar */}
          <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setCompletionStatusFilter('')}
                  className={`rounded border px-2.5 py-1 text-xs font-medium transition ${
                    completionStatusFilter === ''
                      ? 'border-slate-900 bg-slate-900 text-white'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  全部状态 ({totalCompletionsCount})
                </button>
                {ALL_REVIEW_STATUSES.map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setCompletionStatusFilter(st)}
                    className={`rounded border px-2 py-1 font-mono text-[11px] font-medium transition ${
                      completionStatusFilter === st
                        ? 'border-slate-900 bg-slate-900 text-white'
                        : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11px] font-medium ${
                    completionsSseConnected
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : 'border-slate-200 bg-slate-50 text-slate-600'
                  }`}
                >
                  <Radio
                    className={`h-3 w-3 ${completionsSseConnected ? 'animate-pulse text-emerald-600' : ''}`}
                  />
                  完成流：{completionsSseConnected ? '实时同步中' : '按需刷新'}
                </span>
                <button
                  type="button"
                  onClick={() => void loadCompletions()}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${completionsLoading ? 'animate-spin' : ''}`} />
                  刷新发件箱
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <input
                type="text"
                value={completionSearch}
                onChange={(e) => setCompletionSearch(e.target.value)}
                placeholder="按文件路径 path / object_ref / producer_id / workspace 过滤..."
                className="w-full max-w-md rounded border border-slate-200 px-3 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          {completionsError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
              加载发件箱文件完成状态失败：{completionsError}
            </div>
          )}

          {/* Outbox Completions Table */}
          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                <tr>
                  <th className="px-3.5 py-2.5">文件与对象版本</th>
                  <th className="px-3 py-2.5">生产者 / 工作区</th>
                  <th className="px-3 py-2.5">有效污点标签</th>
                  <th className="px-3 py-2.5">审核状态 (review_status)</th>
                  <th className="px-3 py-2.5">摘要与原因</th>
                  <th className="px-3.5 py-2.5 text-right">审批与释放</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredCompletions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      {completionsLoading
                        ? '正在加载发件箱文件完成记录...'
                        : '暂无匹配的发件箱文件完成记录'}
                    </td>
                  </tr>
                ) : (
                  filteredCompletions.map((item) => {
                    const needsManualApproval =
                      item.review_status === 'Rejected' ||
                      item.review_status === 'Ready' ||
                      item.review_status === 'Error';
                    return (
                      <tr
                        key={item.completion_id}
                        data-testid={`completion-row-${item.completion_id}`}
                        className={
                          item.review_status === 'Rejected'
                            ? 'bg-rose-50/35 hover:bg-rose-50/60'
                            : 'hover:bg-slate-50'
                        }
                      >
                        <td className="px-3.5 py-3">
                          <div className="font-mono font-semibold text-slate-900">{item.path}</div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-slate-500">
                            <span>{item.object_ref}</span>
                            <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.2 font-semibold text-slate-800">
                              v{item.object_version}
                            </span>
                            <span>sha256:{shortHash(item.content_sha256)}</span>
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono">
                          <div className="font-medium text-slate-900">{item.producer_id}</div>
                          <div className="text-[11px] text-slate-500">{item.workspace_id}</div>
                          {item.model_hash && (
                            <div className="mt-0.5 text-[10px] text-slate-400">
                              model:{shortHash(item.model_hash)}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex flex-wrap gap-1">
                            {item.effective_conf_classes.map((cls) => (
                              <span
                                key={`ec-${cls}`}
                                className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 font-mono text-[10px] text-purple-800"
                              >
                                C:{cls}
                              </span>
                            ))}
                            {item.effective_integ_classes.map((cls) => (
                              <span
                                key={`ei-${cls}`}
                                className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-800"
                              >
                                I:{cls}
                              </span>
                            ))}
                            {item.effective_conf_classes.length === 0 &&
                              item.effective_integ_classes.length === 0 && (
                                <span className="text-[11px] text-emerald-700">clean</span>
                              )}
                          </div>
                        </td>
                        <td className="px-3 py-3">
                          <ReviewStatusBadge status={item.review_status} />
                          {item.reviewer_id && (
                            <div className="mt-1 font-mono text-[10px] text-slate-500">
                              reviewer: {item.reviewer_id}
                            </div>
                          )}
                        </td>
                        <td className="max-w-xs px-3 py-3 text-[11px] text-slate-600">
                          <div>{item.review_reason || '—'}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                            {formatNsTime(item.updated_at_ns || item.created_at_ns)}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-3 text-right">
                          <button
                            type="button"
                            onClick={() => openCompletionApprovalDrawer(item)}
                            className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 text-[11px] font-medium ${
                              needsManualApproval
                                ? 'border-rose-300 bg-rose-50 text-rose-800 hover:bg-rose-100'
                                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                            }`}
                          >
                            <Stamp className="h-3 w-3" />
                            {needsManualApproval ? '签发一次性审批单' : '查看审批详情'}
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Audit Record Detail + Delegation Chain + Taint Causal Graph + Release Approval Form Drawer */}
      <Drawer
        open={Boolean(selected)}
        title={selected ? `裁决溯源详情 #${selected.audit_id}` : ''}
        subtitle={
          selected
            ? `${selected.request_id} · gen-${selected.generation} · policy:${shortHash(selected.policy_hash)}${selected.model_hash ? ` · model:${shortHash(selected.model_hash)}` : ''}`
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
                <div className="mt-1 font-mono font-semibold text-slate-900">
                  {selected.agent_id}
                </div>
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

            {/* Effective Roles & Dynamic Resource Tags */}
            {((selected.roles && selected.roles.length > 0) ||
              (selected.resource_tags && selected.resource_tags.length > 0)) && (
              <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-3.5 md:grid-cols-2">
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-700">
                    生效角色 (Box::Role)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.roles && selected.roles.length > 0 ? (
                      selected.roles.map((r) => (
                        <span
                          key={r}
                          className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[11px] text-indigo-800"
                        >
                          role:{r}
                        </span>
                      ))
                    ) : (
                      <span className="text-[11px] text-slate-400">无绑定角色</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-700">
                    动态资源标签 (context.dbox.res_tags)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.resource_tags && selected.resource_tags.length > 0 ? (
                      selected.resource_tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-teal-200 bg-teal-50 px-2 py-0.5 font-mono text-[11px] text-teal-800"
                        >
                          {tag}
                        </span>
                      ))
                    ) : (
                      <span className="text-[11px] text-slate-400">无命中资源标签</span>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* Objective Taint & Payload Classes Snapshot */}
            {selected.taints && (
              <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-3.5 md:grid-cols-2">
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-700">
                    主体客观污点 (conf / integ)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selected.taints.conf.map((c) => (
                      <span
                        key={`sc-${c}`}
                        className="rounded border border-purple-200 bg-purple-50 px-2 py-0.5 font-mono text-[11px] text-purple-800"
                      >
                        C:{c}
                      </span>
                    ))}
                    {selected.taints.integ.map((i) => (
                      <span
                        key={`si-${i}`}
                        className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-800"
                      >
                        I:{i}
                      </span>
                    ))}
                    {selected.taints.conf.length === 0 && selected.taints.integ.length === 0 && (
                      <span className="text-[11px] text-emerald-700">clean</span>
                    )}
                  </div>
                </div>
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-slate-700">
                    出站载荷污点类别 (payload_conf_classes / payload_integ_classes)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(selected.taints.payload_conf_classes || selected.taints.payload_conf || []).map(
                      (c) => (
                        <span
                          key={`spc-${c}`}
                          className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 font-mono text-[11px] text-rose-800"
                        >
                          载荷C:{c}
                        </span>
                      ),
                    )}
                    {(
                      selected.taints.payload_integ_classes ||
                      selected.taints.payload_integ ||
                      []
                    ).map((i) => (
                      <span
                        key={`spi-${i}`}
                        className="rounded border border-orange-200 bg-orange-50 px-2 py-0.5 font-mono text-[11px] text-orange-800"
                      >
                        载荷I:{i}
                      </span>
                    ))}
                    {(selected.taints.payload_conf_classes || selected.taints.payload_conf || [])
                      .length === 0 &&
                      (selected.taints.payload_integ_classes || selected.taints.payload_integ || [])
                        .length === 0 && (
                        <span className="text-[11px] text-slate-400">无出站载荷污点</span>
                      )}
                  </div>
                </div>
              </div>
            )}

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

            {/* Manual Release Approval Form */}
            <form
              onSubmit={(e) => void handleIssueApproval(e)}
              className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
            >
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Stamp className="h-4 w-4 text-slate-600" />
                签发一次性审批单 (Release Approval · POST /v1/approvals)
              </div>
              <p className="text-[11px] text-slate-500">
                一次性审批单严格绑定对象标识、版本（可选）与内容 SHA-256 摘要，且脱敏操作强制执行{' '}
                <code className="font-mono">from.integ ⊆ to_label.integ</code>。
              </p>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-600">审批动作 (action)</label>
                  <select
                    value={approvalForm.action}
                    onChange={(e) =>
                      setApprovalForm({
                        ...approvalForm,
                        action: e.target.value as 'taint:declassify' | 'taint:endorse',
                      })
                    }
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  >
                    <option value="taint:declassify">taint:declassify (机密降级释放)</option>
                    <option value="taint:endorse">taint:endorse (完整性背书)</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">工作区 (workspace_id)</label>
                  <input
                    type="text"
                    value={approvalForm.workspace_id}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, workspace_id: e.target.value })
                    }
                    placeholder="如 team-dev"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">对象标识 (object_id)</label>
                  <input
                    type="text"
                    required
                    value={approvalForm.object_id}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, object_id: e.target.value })
                    }
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">
                    对象版本绑定 (object_version，可选)
                  </label>
                  <input
                    type="number"
                    min={1}
                    value={approvalForm.object_version}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, object_version: e.target.value })
                    }
                    placeholder="留空不限版本，填入正整数锁定版本"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">授权兑换主体 (requester)</label>
                  <input
                    type="text"
                    value={approvalForm.requester}
                    onChange={(e) =>
                      setApprovalForm({ ...approvalForm, requester: e.target.value })
                    }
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
              </div>

              {approvalError && (
                <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                  {approvalError}
                </div>
              )}

              {approvalResult && (
                <div className="space-y-1.5 rounded border border-emerald-300 bg-emerald-50 p-3">
                  <div className="flex items-center justify-between">
                    <strong className="text-emerald-900">一次性审批单 (Release Approval) 已签发</strong>
                    <CopyButton text={approvalResult.release_approval} label="复制一次性审批单" />
                  </div>
                  <pre className="overflow-x-auto rounded bg-white p-2 font-mono text-[11px] text-emerald-950">
                    {approvalResult.release_approval}
                  </pre>
                  <div className="text-[11px] text-emerald-800">
                    Nonce: {approvalResult.nonce}
                    {approvalResult.object_version != null
                      ? ` · 锁定版本: v${approvalResult.object_version}`
                      : ''}{' '}
                    · 过期: {formatNsTime(approvalResult.expires_at_ns)}
                  </div>
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={issuingApproval}
                  className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  {issuingApproval ? '签发中...' : '签发一次性审批单'}
                </button>
              </div>
            </form>
          </div>
        )}
      </Drawer>

      {/* Outbox File Completion Detail & Object-Version Bound Release Approval Drawer */}
      <Drawer
        open={Boolean(selectedCompletion)}
        title={
          selectedCompletion
            ? `发件箱对象审批与释放 #${selectedCompletion.completion_id}`
            : ''
        }
        subtitle={
          selectedCompletion
            ? `${selectedCompletion.object_ref} · v${selectedCompletion.object_version} · ${selectedCompletion.workspace_id}`
            : undefined
        }
        widthClass="max-w-2xl"
        onClose={() => setSelectedCompletion(null)}
      >
        {selectedCompletion && (
          <div className="space-y-4 text-xs">
            {/* Object Version & SHA-256 Binding Card */}
            <div className="space-y-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono font-semibold text-slate-900">
                  {selectedCompletion.path}
                </div>
                <ReviewStatusBadge status={selectedCompletion.review_status} />
              </div>

              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                <div>
                  <div className="text-[10px] text-slate-500">对象引用 (object_ref)</div>
                  <div className="font-mono text-slate-800">{selectedCompletion.object_ref}</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">锁定版本 (object_version)</div>
                  <div className="font-mono font-semibold text-slate-900">
                    v{selectedCompletion.object_version}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">生产者 / 工作区</div>
                  <div className="font-mono text-slate-800">
                    {selectedCompletion.producer_id} · {selectedCompletion.workspace_id}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">安全模型指纹 (model_hash)</div>
                  <div className="font-mono text-slate-700">
                    {selectedCompletion.model_hash
                      ? shortHash(selectedCompletion.model_hash)
                      : '—'}
                  </div>
                </div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="text-[10px] text-slate-500">内容绑定哈希 (content_sha256)</span>
                  <CopyButton text={selectedCompletion.content_sha256} label="复制 SHA-256" />
                </div>
                <div className="break-all rounded border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-800">
                  {selectedCompletion.content_sha256}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <span className="text-[10px] text-slate-500">有效污点：</span>
                {selectedCompletion.effective_conf_classes.map((c) => (
                  <span
                    key={`dc-${c}`}
                    className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 font-mono text-[10px] text-purple-800"
                  >
                    C:{c}
                  </span>
                ))}
                {selectedCompletion.effective_integ_classes.map((i) => (
                  <span
                    key={`di-${i}`}
                    className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-800"
                  >
                    I:{i}
                  </span>
                ))}
                {selectedCompletion.effective_conf_classes.length === 0 &&
                  selectedCompletion.effective_integ_classes.length === 0 && (
                    <span className="text-[11px] text-emerald-700">clean</span>
                  )}
              </div>

              {selectedCompletion.review_reason && (
                <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-900">
                  审核说明：{selectedCompletion.review_reason}
                </div>
              )}
            </div>

            {outboxActionNotice && (
              <div className="flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
                <span>{outboxActionNotice}</span>
              </div>
            )}

            {outboxApprovalError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                {outboxApprovalError}
              </div>
            )}

            {/* Version-Bound Release Approval Form */}
            <form
              onSubmit={(e) => void handleIssueOutboxApproval(e)}
              className="space-y-3 rounded-lg border border-slate-200 bg-white p-4"
            >
              <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                <Stamp className="h-4 w-4 text-slate-600" />
                签发对象版本绑定一次性审批单 (Release Approval)
              </div>
              <p className="text-[11px] text-slate-500">
                此审批单严格绑定{' '}
                <code className="font-mono">
                  ({selectedCompletion.object_ref}, v{selectedCompletion.object_version},{' '}
                  {shortHash(selectedCompletion.content_sha256)})
                </code>
                ，若文件被二次修改导致版本或内容哈希变化，审批单将自动失效。
              </p>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-600">审批动作 (action)</label>
                  <select
                    aria-label="发件箱审批动作"
                    value={outboxApprovalForm.action}
                    onChange={(e) => {
                      const nextAction = e.target.value as 'taint:declassify' | 'taint:endorse';
                      updateOutboxApprovalForm({
                        action: nextAction,
                        to_conf:
                          nextAction === 'taint:endorse'
                            ? selectedCompletion.effective_conf.join(', ')
                            : '',
                        to_integ:
                          nextAction === 'taint:declassify'
                            ? selectedCompletion.effective_integ.join(', ')
                            : '',
                      });
                    }}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  >
                    <option value="taint:declassify">taint:declassify (机密降级释放)</option>
                    <option value="taint:endorse">taint:endorse (完整性背书)</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">授权兑换主体 (requester)</label>
                  <input
                    type="text"
                    value={outboxApprovalForm.requester}
                    onChange={(e) =>
                      updateOutboxApprovalForm({ requester: e.target.value })
                    }
                    className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">
                    目标 Conf 标签 (to_label.conf
                    {outboxApprovalForm.action === 'taint:endorse'
                      ? '，背书锁定与当前一致'
                      : '，留空表示降级公开'}
                    )
                  </label>
                  <input
                    type="text"
                    aria-label="发件箱目标 Conf 标签"
                    value={
                      outboxApprovalForm.action === 'taint:endorse'
                        ? selectedCompletion.effective_conf.join(', ')
                        : outboxApprovalForm.to_conf
                    }
                    disabled={outboxApprovalForm.action === 'taint:endorse'}
                    onChange={(e) => updateOutboxApprovalForm({ to_conf: e.target.value })}
                    placeholder={
                      outboxApprovalForm.action === 'taint:endorse'
                        ? '无保密标签（锁定）'
                        : '留空表示降级为公开，或填写保留标签如 secret:env'
                    }
                    className={`w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs ${
                      outboxApprovalForm.action === 'taint:endorse'
                        ? 'bg-slate-100 text-slate-500'
                        : ''
                    }`}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">
                    目标 Integ 标签 (to_label.integ
                    {outboxApprovalForm.action === 'taint:declassify'
                      ? '，降密锁定与当前一致'
                      : '，留空表示清除缺陷'}
                    )
                  </label>
                  <input
                    type="text"
                    aria-label="发件箱目标 Integ 标签"
                    value={
                      outboxApprovalForm.action === 'taint:declassify'
                        ? selectedCompletion.effective_integ.join(', ')
                        : outboxApprovalForm.to_integ
                    }
                    disabled={outboxApprovalForm.action === 'taint:declassify'}
                    onChange={(e) => updateOutboxApprovalForm({ to_integ: e.target.value })}
                    placeholder={
                      outboxApprovalForm.action === 'taint:declassify'
                        ? '无完整性缺陷（锁定）'
                        : '留空表示清除全部完整性缺陷，或填写保留标签如 untrusted:web'
                    }
                    className={`w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs ${
                      outboxApprovalForm.action === 'taint:declassify'
                        ? 'bg-slate-100 text-slate-500'
                        : ''
                    }`}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-600">有效期 TTL (秒)</label>
                  <input
                    type="number"
                    min={30}
                    value={outboxApprovalForm.ttl_secs}
                    onChange={(e) =>
                      updateOutboxApprovalForm({ ttl_secs: Number(e.target.value) })
                    }
                    className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>

              {(selectedCompletion.review_status === 'Pending' ||
                !selectedCompletion.content_sha256.trim()) && (
                <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-900">
                  当前记录处于 Pending 状态或缺少 content_sha256，须待文件稳定完成后方可签发版本绑定一次性审批单。
                </div>
              )}

              {selectedCompletion.review_status === 'Superseded' && (
                <div className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] text-slate-700">
                  当前记录已被更新的文件版本替代（Superseded），禁止标记 Rejected 或签发新的版本绑定审批单。
                </div>
              )}

              {selectedCompletion.review_status === 'Approved' && (
                <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-900">
                  当前记录已完成审批释放（Approved），不可再次签发一次性审批单或转为 Rejected。
                </div>
              )}

              {selectedCompletion.review_status === 'Clean' && (
                <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-900">
                  当前记录已核验为干净对象（Clean），无需脱敏审批或标记 Rejected。
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex items-center gap-2">
                  {selectedCompletion.review_status === 'Ready' && (
                    <button
                      type="button"
                      onClick={() =>
                        void handlePatchCompletionStatus(
                          selectedCompletion,
                          'Scanning',
                          '已由控制台标记进入人工复核扫描',
                        )
                      }
                      className="rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-medium text-indigo-800 hover:bg-indigo-100"
                    >
                      标记为 Scanning
                    </button>
                  )}
                  {selectedCompletion.review_status !== 'Rejected' &&
                    !isTerminalNonActionableCompletionStatus(selectedCompletion.review_status) && (
                      <button
                        type="button"
                        onClick={() =>
                          void handlePatchCompletionStatus(
                            selectedCompletion,
                            'Rejected',
                            '人工审核拦截，等待版本绑定审批释放',
                          )
                        }
                        className="rounded border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
                      >
                        标记为 Rejected
                      </button>
                    )}
                </div>

                <button
                  type="submit"
                  disabled={
                    issuingOutboxApproval ||
                    selectedCompletion.review_status === 'Pending' ||
                    isTerminalNonActionableCompletionStatus(selectedCompletion.review_status) ||
                    !selectedCompletion.content_sha256.trim()
                  }
                  className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  {issuingOutboxApproval ? '签发中...' : '签发版本绑定一次性审批单'}
                </button>
              </div>
            </form>

            {/* Issued Outbox Release Approval + One-Click Execute Release */}
            {outboxApprovalResult && (
              <div className="space-y-2.5 rounded-lg border border-emerald-300 bg-emerald-50 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-emerald-950">
                    一次性审批单已签发（绑定 v{outboxApprovalResult.object_version ?? selectedCompletion.object_version}）
                  </strong>
                  <CopyButton
                    text={outboxApprovalResult.release_approval}
                    label="复制一次性审批单"
                  />
                </div>
                <pre className="overflow-x-auto rounded border border-emerald-200 bg-white p-2 font-mono text-[11px] text-emerald-950">
                  {outboxApprovalResult.release_approval}
                </pre>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-emerald-900">
                  <span>
                    Nonce: <code className="font-mono">{outboxApprovalResult.nonce}</code> · 过期:{' '}
                    {formatNsTime(outboxApprovalResult.expires_at_ns)}
                  </span>
                  <button
                    type="button"
                    disabled={
                      executingRelease ||
                      isTerminalNonActionableCompletionStatus(selectedCompletion.review_status)
                    }
                    onClick={() => void handleExecuteOutboxRelease()}
                    className="rounded bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
                  >
                    {executingRelease
                      ? '释放执行中...'
                      : selectedCompletion.review_status === 'Approved'
                        ? '已释放 (Approved)'
                        : selectedCompletion.review_status === 'Clean'
                          ? '已核验干净 (Clean)'
                          : selectedCompletion.review_status === 'Superseded'
                            ? '已被替代 (Superseded)'
                            : '使用审批单立即释放对象'}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
