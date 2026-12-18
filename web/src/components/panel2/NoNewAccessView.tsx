import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, GitCompare, Play, ShieldAlert } from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import {
  aggregateEnvOutcomesVerdict,
  deriveGreenlightVerdict,
  normalizeGreenlightVerdict,
  resolveWitnessOldNewVerdicts,
} from '../../lib/format';
import type {
  AnalyzerJobKind,
  AnalyzerJobStatus,
  CheckOutcome,
  ComparisonReport,
  EnvComparisonOutcome,
  HealthCheckEntry,
  HealthChecksReport,
  LiveHealthCheckEntry,
  PolicyHistorySummary,
  TraceWitness,
} from '../../types/api';
import { DecisionBadge, GreenlightBadge } from '../common/StatusBadge';
import { JobProgressBar } from './JobProgressBar';

function isLiveHealthCheckEntry(entry: HealthCheckEntry): entry is LiveHealthCheckEntry {
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'outcome' in entry &&
    typeof entry.outcome === 'object' &&
    entry.outcome !== null &&
    'status' in entry.outcome
  );
}

function isDirectCheckOutcome(entry: HealthCheckEntry): entry is CheckOutcome {
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'status' in entry &&
    !('env_outcomes' in entry) &&
    !('outcome' in entry)
  );
}

export function extractHealthOutcomes(entry: HealthCheckEntry): {
  outcomes: EnvComparisonOutcome[];
  explicitVerdict?: ReturnType<typeof deriveGreenlightVerdict>;
} {
  if (isLiveHealthCheckEntry(entry)) {
    return {
      outcomes: [
        {
          env: { principal: 'All', action: 'All', resource: 'All' },
          outcome: entry.outcome,
          verdict: entry.verdict,
        },
      ],
      explicitVerdict: entry.verdict,
    };
  }
  if (isDirectCheckOutcome(entry)) {
    return {
      outcomes: [
        {
          env: { principal: 'All', action: 'All', resource: 'All' },
          outcome: entry,
        },
      ],
    };
  }
  return {
    outcomes: entry.env_outcomes || [],
    explicitVerdict: normalizeGreenlightVerdict(entry.verdict),
  };
}

export function TraceWitnessTimeline({ witness }: { witness: TraceWitness }) {
  const { existingVerdict, candidateVerdict } = resolveWitnessOldNewVerdicts(witness.verdicts || []);

  return (
    <div className="mt-3 space-y-3 rounded-lg border border-rose-200 bg-rose-50/40 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-1.5 font-semibold text-rose-900">
          <ShieldAlert className="h-4 w-4 text-rose-600" />
          TraceWitness 攻击路径时间线
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded border border-rose-200 bg-white px-2 py-0.5 text-rose-800">
            status: {witness.status.kind}
          </span>
          <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-slate-700">
            schedule:{' '}
            {witness.schedule.kind === 'live-update'
              ? `LiveUpdate (switch_at=${witness.schedule.switch_at})`
              : 'ColdStart'}
          </span>
        </div>
      </div>

      {/* Step Cards */}
      <ol className="relative space-y-3 border-l-2 border-rose-300 pl-4">
        {witness.events.map((ev, idx) => {
          const isFinal = idx === witness.events.length - 1;
          const isSwitchPoint =
            witness.schedule.kind === 'live-update' && ev.index === witness.schedule.switch_at;
          const existingRules = existingVerdict?.determining_rules ?? [];
          const existingErrors = existingVerdict?.errors ?? [];
          const candidateRules = candidateVerdict?.determining_rules ?? [];
          const candidateErrors = candidateVerdict?.errors ?? [];

          return (
            <li
              key={`${ev.index}-${idx}`}
              className={`relative rounded-lg border p-3 text-xs ${
                isFinal ? 'border-rose-300 bg-white shadow-xs' : 'border-slate-200 bg-white/90'
              }`}
            >
              <span
                className={`absolute -left-[23px] top-3.5 flex h-3.5 w-3.5 items-center justify-center rounded-full border-2 border-white ${
                  isFinal ? 'bg-rose-600' : 'bg-slate-400'
                }`}
              />

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-bold text-white">
                    Step #{ev.index}
                  </span>
                  <span className="font-mono font-semibold text-slate-900">
                    {ev.action}::{ev.kind}
                  </span>
                  {isSwitchPoint && (
                    <span className="rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[10px] font-medium text-blue-800">
                      热更新切换点
                    </span>
                  )}
                  {isFinal && (
                    <span className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                      扩权裁决步
                    </span>
                  )}
                </div>
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-500">
                  <Clock className="h-3 w-3" />
                  t={ev.timestamp}
                </span>
              </div>

              <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[11px] text-slate-600">
                {ev.principal && <span>principal: {ev.principal}</span>}
                {ev.resource && <span>resource: {ev.resource}</span>}
              </div>

              <pre className="mt-2 overflow-x-auto rounded bg-slate-50 p-2 font-mono text-[11px] text-slate-800">
                {JSON.stringify({ logged: ev.logged, context: ev.request_context }, null, 2)}
              </pre>

              {/* Side-by-side Old (existing/rhs) Deny vs New (candidate/lhs) Allow comparison */}
              {isFinal && (existingVerdict || candidateVerdict) && (
                <div className="mt-3 grid grid-cols-1 gap-2.5 border-t border-rose-100 pt-3 md:grid-cols-2">
                  {existingVerdict && (
                    <div
                      data-testid="witness-old-verdict"
                      className="rounded-md border border-slate-200 bg-slate-50 p-2.5"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-700">
                          旧策略 ({existingVerdict.label})
                        </span>
                        <DecisionBadge decision={existingVerdict.decision} />
                      </div>
                      <div className="mt-1.5 font-mono text-[11px] text-slate-600">
                        命中规则: {existingRules.length > 0 ? existingRules.join(', ') : '无 (default-deny)'}
                      </div>
                      {existingErrors.length > 0 && (
                        <div className="mt-1 font-mono text-[10px] text-rose-700">
                          errors: {existingErrors.join('; ')}
                        </div>
                      )}
                    </div>
                  )}
                  {candidateVerdict && (
                    <div
                      data-testid="witness-new-verdict"
                      className="rounded-md border border-rose-300 bg-rose-50/70 p-2.5"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-rose-900">
                          新策略 ({candidateVerdict.label})
                        </span>
                        <DecisionBadge decision={candidateVerdict.decision} />
                      </div>
                      <div className="mt-1.5 font-mono text-[11px] text-rose-800">
                        命中规则: {candidateRules.length > 0 ? candidateRules.join(', ') : '无'}
                      </div>
                      {candidateErrors.length > 0 && (
                        <div className="mt-1 font-mono text-[10px] text-rose-700">
                          errors: {candidateErrors.join('; ')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

export function NoNewAccessView({
  client,
  baselineSource,
  candidateSource,
  liveGeneration,
}: {
  client: GrimselApiClient;
  baselineSource: string;
  candidateSource: string;
  liveGeneration?: number;
}) {
  const [checkKind, setCheckKind] = useState<
    'check_no_new_access' | 'check_equivalent' | 'check_disjoint' | 'health_checks'
  >('check_no_new_access');
  const [updateMode, setUpdateMode] = useState<'live' | 'cold'>('live');
  const [switchAt, setSwitchAt] = useState(1);
  const [allowBoundedBmc, setAllowBoundedBmc] = useState(false);

  // Historical baseline selector
  const [historyList, setHistoryList] = useState<PolicyHistorySummary[]>([]);
  const [selectedBaselineGen, setSelectedBaselineGen] = useState<'live' | number>('live');
  const [historicalBaselineSource, setHistoricalBaselineSource] = useState<string | null>(null);

  // Separate access_policy input for check_disjoint
  const [disjointAccessPolicy, setDisjointAccessPolicy] = useState(
    'permit (principal, action == Box::Action::"shell:spawn", resource);',
  );

  const [job, setJob] = useState<AnalyzerJobStatus | null>(null);
  const [cmpReport, setCmpReport] = useState<ComparisonReport | null>(null);
  const [healthReport, setHealthReport] = useState<HealthChecksReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    let active = true;
    void client
      .getPolicyHistory()
      .then((list) => {
        if (active) setHistoryList(list);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client, liveGeneration]);

  useEffect(() => {
    if (selectedBaselineGen === 'live') {
      setHistoricalBaselineSource(null);
      return;
    }
    let active = true;
    void client
      .getPolicyHistoryDetail(selectedBaselineGen)
      .then((detail) => {
        if (active) setHistoricalBaselineSource(detail.source);
      })
      .catch((err) => {
        if (active) setError(`加载历史基准 gen-${selectedBaselineGen} 失败：${String(err)}`);
      });
    return () => {
      active = false;
    };
  }, [client, selectedBaselineGen]);

  const effectiveBaselineSource =
    selectedBaselineGen === 'live'
      ? baselineSource
      : historicalBaselineSource ?? baselineSource;

  const effectiveUpdateMode: 'live' | 'cold' =
    checkKind === 'check_disjoint' ? 'cold' : updateMode;

  const runCheck = async () => {
    abortRef.current?.abort();
    setError(null);
    setCmpReport(null);
    setHealthReport(null);

    try {
      const submitted = await client.submitAnalyzerJob({
        kind: checkKind as AnalyzerJobKind,
        policy: candidateSource,
        existing_policy:
          checkKind === 'check_no_new_access' || checkKind === 'check_equivalent'
            ? effectiveBaselineSource
            : undefined,
        access_policy: checkKind === 'check_disjoint' ? disjointAccessPolicy : undefined,
        options: {
          update_mode: effectiveUpdateMode,
          ...(effectiveUpdateMode === 'live' ? { switch_at: switchAt } : {}),
          max_history_k: 8,
          allow_bounded_bmc: allowBoundedBmc,
        },
      });
      setJob({
        job_id: submitted.job_id,
        kind: checkKind,
        status: submitted.status,
        progress: { stage: 'queued', message: `提交 ${checkKind} 验证任务`, percent: 8 },
      });

      const ac = new AbortController();
      abortRef.current = ac;
      client.subscribeJobStream(
        submitted.job_id,
        {
          onUpdate: (st) => setJob(st),
          onDone: (st) => {
            setJob(st);
            if (st.status === 'succeeded' && st.result) {
              if (checkKind === 'health_checks') {
                setHealthReport(st.result as HealthChecksReport);
              } else {
                setCmpReport(st.result as ComparisonReport);
              }
            } else if (st.status === 'failed') {
              setError(st.error || '验证任务执行失败');
            }
          },
          onError: (err) => setError(err.message),
        },
        ac.signal,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const cancelJob = async () => {
    abortRef.current?.abort();
    if (!job) return;
    try {
      await client.cancelAnalyzerJob(job.job_id);
      setJob({ ...job, status: 'cancelled' });
    } catch {
      // ignore
    }
  };

  const overallVerdict = cmpReport
    ? aggregateEnvOutcomesVerdict(cmpReport.env_outcomes, cmpReport.verdict)
    : null;

  return (
    <div className="space-y-4">
      {/* Control Card */}
      <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <GitCompare className="h-4 w-4 text-slate-600" />
            <span className="font-semibold text-slate-900">变更门禁类型：</span>
            <select
              aria-label="门禁类型"
              value={checkKind}
              onChange={(e) => {
                const nextKind = e.target.value as typeof checkKind;
                setCheckKind(nextKind);
                if (nextKind === 'check_disjoint') {
                  setUpdateMode('cold');
                }
              }}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              <option value="check_no_new_access">check_no_new_access（无扩权门禁）</option>
              <option value="check_equivalent">check_equivalent（语义等价检验）</option>
              <option value="check_disjoint">check_disjoint（策略互斥检验）</option>
              <option value="health_checks">health_checks（永不报错 / 恒放 / 恒拒）</option>
            </select>

            {(checkKind === 'check_no_new_access' || checkKind === 'check_equivalent') && (
              <label className="inline-flex items-center gap-1.5 text-slate-600">
                <span>基准版本:</span>
                <select
                  aria-label="选择基准策略版本"
                  value={selectedBaselineGen}
                  onChange={(e) =>
                    setSelectedBaselineGen(
                      e.target.value === 'live' ? 'live' : Number(e.target.value),
                    )
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                >
                  <option value="live">
                    线上现役 (gen-{liveGeneration ?? '-'})
                  </option>
                  {historyList.map((h) => (
                    <option key={h.generation} value={h.generation}>
                      历史 gen-{h.generation}
                      {h.comment ? ` · ${h.comment.slice(0, 18)}` : ''}
                    </option>
                  ))}
                </select>
              </label>
            )}

            {checkKind !== 'health_checks' && (
              <>
                <div className="inline-flex rounded border border-slate-200 bg-slate-50 p-0.5">
                  <button
                    type="button"
                    disabled={checkKind === 'check_disjoint'}
                    title={
                      checkKind === 'check_disjoint'
                        ? 'check_disjoint 仅支持 ColdStart 模式'
                        : undefined
                    }
                    onClick={() => setUpdateMode('live')}
                    className={`rounded px-2.5 py-1 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-45 ${
                      effectiveUpdateMode === 'live'
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    LiveUpdate (默认)
                  </button>
                  <button
                    type="button"
                    onClick={() => setUpdateMode('cold')}
                    className={`rounded px-2.5 py-1 text-xs font-medium ${
                      effectiveUpdateMode === 'cold'
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    ColdStart
                  </button>
                </div>

                {effectiveUpdateMode === 'live' && (
                  <label className="inline-flex items-center gap-1.5 text-slate-600">
                    <span>switch_at:</span>
                    <input
                      type="number"
                      min={0}
                      max={16}
                      value={switchAt}
                      onChange={(e) => setSwitchAt(Number(e.target.value))}
                      className="w-14 rounded border border-slate-300 px-2 py-1 font-mono text-xs"
                    />
                  </label>
                )}
              </>
            )}

            <label className="inline-flex items-center gap-1.5 text-slate-600">
              <input
                type="checkbox"
                checked={allowBoundedBmc}
                onChange={(e) => setAllowBoundedBmc(e.target.checked)}
              />
              <span>允许有界 BMC (Tier-3)</span>
            </label>
          </div>

          <button
            type="button"
            disabled={
              !candidateSource.trim() ||
              (checkKind === 'check_disjoint' && !disjointAccessPolicy.trim()) ||
              job?.status === 'running' ||
              job?.status === 'queued'
            }
            onClick={() => void runCheck()}
            className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            执行形式化门禁验证
          </button>
        </div>

        {checkKind === 'check_disjoint' && (
          <div className="space-y-1">
            <label className="block text-[11px] font-medium text-slate-700">
              待校验互斥的目标访问策略 (access_policy，验证与当前策略集永不同时放行)：
            </label>
            <textarea
              aria-label="互斥目标策略 access_policy"
              rows={3}
              value={disjointAccessPolicy}
              onChange={(e) => setDisjointAccessPolicy(e.target.value)}
              className="w-full rounded border border-slate-300 bg-slate-50 p-2 font-mono text-[11px] focus:border-blue-500 focus:bg-white focus:outline-none"
            />
          </div>
        )}

        <div className="flex flex-wrap gap-3 text-[11px] text-slate-500">
          {checkKind !== 'health_checks' && checkKind !== 'check_disjoint' && (
            <>
              <span>
                基准策略：
                {selectedBaselineGen === 'live'
                  ? `线上现役 (gen-${liveGeneration ?? '-'})`
                  : `历史 gen-${selectedBaselineGen}`}{' '}
                ({effectiveBaselineSource.split('\n').length} 行)
              </span>
              <span>·</span>
            </>
          )}
          <span>待测策略：当前选定策略 ({candidateSource.split('\n').length} 行)</span>
        </div>
      </div>

      <JobProgressBar job={job} onCancel={() => void cancelJob()} />

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          {error}
        </div>
      )}

      {job?.warnings && job.warnings.length > 0 && (
        <div
          data-testid="analyzer-job-warnings"
          className="space-y-1 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950"
        >
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-700" />
            分析器告警 ({job.warnings.length})
          </div>
          <ul className="list-disc space-y-0.5 pl-5 text-[11px]">
            {job.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Comparison Report */}
      {cmpReport && overallVerdict && (
        <div className="space-y-3">
          <div
            className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4 ${
              overallVerdict === 'inconclusive'
                ? 'border-amber-400 bg-amber-50'
                : overallVerdict === 'not-verified'
                  ? 'border-rose-300 bg-rose-50/50'
                  : 'border-slate-200 bg-white'
            }`}
          >
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-slate-900">
                  总裁决结论（AWS Greenlight 6 态）
                </span>
                <GreenlightBadge verdict={overallVerdict} />
                {job?.gate_passed != null && (
                  <span
                    data-testid="analyzer-gate-passed"
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                      job.gate_passed
                        ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                        : 'border-rose-300 bg-rose-50 text-rose-800'
                    }`}
                  >
                    {job.gate_passed ? '门禁通过 (gate_passed=true)' : '门禁阻断 (gate_passed=false)'}
                  </span>
                )}
              </div>
              {overallVerdict === 'inconclusive' && (
                <p className="flex items-center gap-1.5 text-xs font-medium text-amber-950">
                  <AlertTriangle className="h-4 w-4 text-amber-700" />
                  注意：当前处于有界证明、受限物理历史或求解未决状态（Inconclusive），严禁视为绿色通过门禁，请关闭有界展开或人工复核。
                </p>
              )}
            </div>
            <div className="font-mono text-xs text-slate-600">
              覆盖环境: {cmpReport.env_outcomes.length} · passed={String(cmpReport.passed)} ·
              inconclusive={String(cmpReport.inconclusive)}
              {job?.effective_schedule ? ` · schedule=${job.effective_schedule}` : ''}
            </div>
          </div>

          <div className="space-y-3">
            {cmpReport.env_outcomes.map((entry, idx) => {
              const verdict = deriveGreenlightVerdict(entry.outcome, entry.verdict);
              const witness =
                entry.outcome.status === 'counterexample'
                  ? entry.outcome.witness
                  : entry.outcome.status === 'symbolic-sat'
                    ? entry.outcome.witness
                    : null;

              return (
                <div
                  key={`${entry.env.action}-${idx}`}
                  className="rounded-lg border border-slate-200 bg-white p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900">
                        {entry.env.action}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">
                        ({entry.env.principal} → {entry.env.resource})
                      </span>
                    </div>
                    <GreenlightBadge verdict={verdict} />
                  </div>

                  {entry.outcome.status === 'proved' && entry.outcome.scope && (
                    <div className="mt-2 font-mono text-[11px] text-slate-500">
                      scope: domain={entry.outcome.scope.domain || 'TypedImageDomain'} · tier=
                      {typeof entry.outcome.scope.tier_used === 'string'
                        ? entry.outcome.scope.tier_used
                        : JSON.stringify(entry.outcome.scope.tier_used || 'Tier2')}
                    </div>
                  )}

                  {entry.outcome.status === 'symbolic-sat' && (
                    <div className="mt-2 rounded border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs text-amber-950">
                      符号可满足（未完成重放，记为 Inconclusive）：{entry.outcome.reason}（required_len=
                      {entry.outcome.required_len}）
                    </div>
                  )}

                  {entry.outcome.status === 'unknown' && (
                    <div className="mt-2 rounded border border-amber-200 bg-amber-50 px-3 py-1.5 text-xs text-amber-900">
                      未决原因：{entry.outcome.reason}
                    </div>
                  )}

                  {witness && <TraceWitnessTimeline witness={witness} />}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Health Checks Report (primary { outcome, verdict } wire format with legacy fallbacks) */}
      {healthReport && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {(
            [
              {
                key: 'never_errors',
                title: 'check_never_errors',
                desc: '确认策略求值不会触发运行时错误',
                invertedHealth: false,
                healthyLabel: '健康：已证明求值永不报错',
                unhealthyLabel: '异常：存在导致求值错误的反例请求',
              },
              {
                key: 'always_allows',
                title: 'check_always_allows',
                desc: '检测策略是否退化为对所有请求恒放行',
                invertedHealth: true,
                healthyLabel: '健康：非恒放行（存在正常拒绝边界）',
                unhealthyLabel: '高危告警：策略恒为放行，缺少拒绝约束',
              },
              {
                key: 'always_denies',
                title: 'check_always_denies',
                desc: '检测策略是否退化为对所有请求恒拒绝',
                invertedHealth: true,
                healthyLabel: '健康：非恒拒绝（存在正常放行路径）',
                unhealthyLabel: '告警：策略恒为拒绝，全部规则不可达',
              },
            ] as const
          ).map((item) => {
            const { outcomes, explicitVerdict } = extractHealthOutcomes(healthReport[item.key]);
            const verdict = aggregateEnvOutcomesVerdict(outcomes, explicitVerdict);
            const hasCounterexample = outcomes.some((o) => o.outcome.status === 'counterexample');

            // For check_always_allows / check_always_denies, Counterexample means the degenerate condition is disproved (healthy!).
            const healthSummary =
              verdict === 'inconclusive' || verdict === 'verified-not-replayed'
                ? { tone: 'amber', text: '有界未决（Inconclusive），需进一步复核' }
                : item.invertedHealth
                  ? hasCounterexample
                    ? { tone: 'emerald', text: item.healthyLabel }
                    : { tone: 'rose', text: item.unhealthyLabel }
                  : hasCounterexample
                    ? { tone: 'rose', text: item.unhealthyLabel }
                    : { tone: 'emerald', text: item.healthyLabel };

            return (
              <div
                key={item.key}
                className="space-y-2 rounded-lg border border-slate-200 bg-white p-4 text-xs"
              >
                <div className="font-mono font-semibold text-slate-900">{item.title}</div>
                <p className="text-[11px] text-slate-500">{item.desc}</p>
                <div
                  className={`flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-[11px] font-medium ${
                    healthSummary.tone === 'emerald'
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                      : healthSummary.tone === 'rose'
                        ? 'border-rose-300 bg-rose-50 text-rose-800'
                        : 'border-amber-300 bg-amber-50 text-amber-950'
                  }`}
                >
                  {healthSummary.tone === 'emerald' ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{healthSummary.text}</span>
                </div>
                <div className="pt-0.5">
                  <GreenlightBadge verdict={verdict} showZh={false} />
                </div>
                {outcomes.map((e, idx) =>
                  e.outcome.status === 'counterexample' ? (
                    <TraceWitnessTimeline key={idx} witness={e.outcome.witness} />
                  ) : null,
                )}
              </div>
            );
          })}
        </div>
      )}

      {!cmpReport && !healthReport && !job && (
        <div className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center text-xs text-slate-500">
          点击“执行形式化门禁验证”运行 LiveUpdate / ColdStart 无扩权验证并生成 TraceWitness 攻击路径时间线。
        </div>
      )}
    </div>
  );
}
