import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Download, Layers, Play } from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import { isHighRiskAction } from '../../lib/format';
import type {
  AccessSummaryResult,
  AnalyzeReport,
  AnalyzerJobStatus,
  SigmaKind,
} from '../../types/api';
import { CopyButton } from '../common/CopyButton';
import { JobProgressBar } from './JobProgressBar';

const SIGMA_META: Record<SigmaKind, { title: string; subtitle: string }> = {
  zero: {
    title: 'Σ_zero（冷启动裸露权限）',
    subtitle: '零历史条件下直接放行的静态动作集合，高危动作会醒目标红。',
  },
  may: {
    title: 'Σ_may（最大可达暴露面）',
    subtitle: '存在任意合法事件历史时可到达的最大允许动作集合。',
  },
  cond: {
    title: 'Σ_cond（条件与时态解锁立方体）',
    subtitle: '逐环境拆分静态谓词与前置时态解锁条件的完整五族暴露面。',
  },
};

export function ExposureMatrixView({
  client,
  policySource,
}: {
  client: GrimselApiClient;
  policySource: string;
}) {
  const [job, setJob] = useState<AnalyzerJobStatus<AnalyzeReport> | null>(null);
  const [report, setReport] = useState<AnalyzeReport | null>(null);
  const [ceilingCedar, setCeilingCedar] = useState<string | null>(null);
  const [activeSigma, setActiveSigma] = useState<SigmaKind | 'all'>('zero');
  const [error, setError] = useState<string | null>(null);
  const streamAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      streamAbortRef.current?.abort();
    };
  }, []);

  const runAnalyze = async () => {
    streamAbortRef.current?.abort();
    setError(null);
    try {
      const submitted = await client.submitAnalyzerJob({
        kind: 'analyze',
        policy: policySource,
        options: {
          summary_mode: 'all',
          export_ceiling: true,
        },
      });
      setJob({
        job_id: submitted.job_id,
        kind: 'analyze',
        status: submitted.status,
        progress: { stage: 'queued', message: '等待求解槽位', percent: 5 },
      });

      const ac = new AbortController();
      streamAbortRef.current = ac;
      client.subscribeJobStream<AnalyzeReport>(
        submitted.job_id,
        {
          onUpdate: (st) => setJob(st),
          onDone: (st) => {
            setJob(st);
            if (st.status === 'succeeded' && st.result) {
              setReport(st.result);
              setCeilingCedar(st.ceiling_cedar || null);
            } else if (st.status === 'failed') {
              setError(st.error || 'analyze 任务执行失败');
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
    if (!job) return;
    streamAbortRef.current?.abort();
    try {
      await client.cancelAnalyzerJob(job.job_id);
      setJob((prev) => (prev ? { ...prev, status: 'cancelled' } : null));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const downloadCeiling = () => {
    if (!ceilingCedar) return;
    const blob = new Blob([ceilingCedar], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'grimsel-ceiling-upper-bound.cedar';
    a.click();
    URL.revokeObjectURL(url);
  };

  const summaries: AccessSummaryResult[] = report?.summaries || [];
  const filteredSummaries =
    activeSigma === 'all'
      ? summaries
      : summaries.filter((s) => s.sigma_kind === activeSigma);

  const countByKind = (k: SigmaKind) => summaries.filter((s) => s.sigma_kind === k).length;
  const zeroHighRiskCount = summaries.filter(
    (s) => s.sigma_kind === 'zero' && isHighRiskAction(s.env.action),
  ).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="text-xs">
          <div className="font-semibold text-slate-900">三层权限暴露矩阵（Σ_zero / Σ_may / Σ_cond）</div>
          <div className="text-[11px] text-slate-500">
            调用 POST /v1/analyzer/jobs (kind=&quot;analyze&quot;) 求解冷启动、最大可达与条件暴露面并生成 Cedar Permit 上界策略。
          </div>
        </div>
        <button
          type="button"
          disabled={!policySource.trim() || job?.status === 'running' || job?.status === 'queued'}
          onClick={() => void runAnalyze()}
          className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          运行暴露面分析
        </button>
      </div>

      <JobProgressBar job={job} onCancel={() => void cancelJob()} />

      {job?.status === 'cancelled' && (
        <div className="rounded-lg border border-slate-300 bg-slate-100 px-4 py-2 text-xs text-slate-700">
          分析任务 {job.job_id} 已取消，cvc5 求解槽位已回收。
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          {error}
        </div>
      )}

      {/* Sigma Summary Strip & Tabs */}
      {report && (
        <>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {(['zero', 'may', 'cond'] as SigmaKind[]).map((k) => {
              const active = activeSigma === k;
              const highCount = summaries.filter(
                (s) => s.sigma_kind === k && isHighRiskAction(s.env.action),
              ).length;
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => setActiveSigma(k)}
                  className={`rounded-lg border p-3.5 text-left transition ${
                    active
                      ? 'border-blue-500 bg-blue-50/40 ring-1 ring-blue-500/30'
                      : 'border-slate-200 bg-white hover:border-slate-300'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900">{SIGMA_META[k].title}</span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-bold text-slate-800">
                      {countByKind(k)}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">{SIGMA_META[k].subtitle}</p>
                  {highCount > 0 && (
                    <div className="mt-2 inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700">
                      <AlertTriangle className="h-3 w-3" />
                      含 {highCount} 个高危动作暴露
                    </div>
                  )}
                </button>
              );
            })}
          </div>

          <div className="flex items-center justify-between text-xs">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setActiveSigma('all')}
                className={`rounded border px-2.5 py-1 text-xs ${
                  activeSigma === 'all'
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                }`}
              >
                全部三层对比 ({summaries.length})
              </button>
              {zeroHighRiskCount > 0 && (
                <span className="text-[11px] font-medium text-rose-700">
                  注意：Σ_zero 存在 {zeroHighRiskCount} 项高危动作在冷启动即可访问，请核查静态守卫条件。
                </span>
              )}
            </div>
          </div>

          {/* Exposure Cubes Table */}
          <div className="space-y-3">
            {filteredSummaries.map((summary, idx) => {
              const highRisk = isHighRiskAction(summary.env.action);
              return (
                <div
                  key={`${summary.sigma_kind}-${summary.env.action}-${idx}`}
                  className={`rounded-lg border bg-white p-4 ${
                    highRisk && summary.sigma_kind === 'zero'
                      ? 'border-rose-300 ring-1 ring-rose-200'
                      : 'border-slate-200'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2.5 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] uppercase text-white">
                        Σ_{summary.sigma_kind}
                      </span>
                      <span className="font-mono font-semibold text-slate-900">
                        {summary.env.action}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">
                        ({summary.env.principal} → {summary.env.resource})
                      </span>
                      {highRisk && (
                        <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                          <AlertTriangle className="h-3 w-3" />
                          高危动作
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span>queries: {summary.queries_used}</span>
                      <span>
                        minimal: {summary.global_minimality_certified ? 'certified' : 'approx'}
                      </span>
                    </div>
                  </div>

                  <div className="mt-3 space-y-2">
                    {summary.cubes.map((cube, cIdx) => (
                      <div
                        key={cIdx}
                        className="rounded border border-slate-200 bg-slate-50/70 p-3 text-xs space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[11px] font-semibold text-slate-700">
                            Cube #{cIdx + 1}
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                              cube.status === 'verified-irreducible'
                                ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                                : cube.status === 'budget-capped-over-approx'
                                  ? 'border-amber-300 bg-amber-50 text-amber-900'
                                  : 'border-slate-200 bg-white text-slate-700'
                            }`}
                          >
                            {cube.status}
                          </span>
                        </div>

                        <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                          <div>
                            <div className="mb-1 text-[10px] font-semibold uppercase text-slate-500">
                              静态条件谓词 (c_S)
                            </div>
                            <div className="space-y-1">
                              {Object.entries(cube.static_predicates).map(([k, v]) => (
                                <div
                                  key={k}
                                  className="rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px]"
                                >
                                  <span className="text-slate-500">{k}:</span>{' '}
                                  <span className="text-slate-900">{v}</span>
                                </div>
                              ))}
                            </div>
                          </div>

                          {cube.temporal_predicates &&
                            Object.keys(cube.temporal_predicates).length > 0 && (
                              <div>
                                <div className="mb-1 text-[10px] font-semibold uppercase text-indigo-600">
                                  前置时态解锁条件 (c_T)
                                </div>
                                <div className="space-y-1">
                                  {Object.entries(cube.temporal_predicates).map(([k, v]) => (
                                    <div
                                      key={k}
                                      className="rounded border border-indigo-200 bg-indigo-50/70 px-2 py-1 font-mono text-[11px] text-indigo-950"
                                    >
                                      <span className="text-indigo-600">{k}:</span> {v}
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                        </div>
                        {cube.note && (
                          <div className="text-[11px] font-medium text-rose-700">{cube.note}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Cedar Ceiling Preview & Export */}
          {ceilingCedar && (
            <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                  <Layers className="h-4 w-4 text-slate-600" />
                  导出 Cedar Permit 上界策略 (Ceiling Upper Bound)
                </div>
                <div className="flex items-center gap-2">
                  <CopyButton text={ceilingCedar} label="复制 Cedar" />
                  <button
                    type="button"
                    onClick={downloadCeiling}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    下载 .cedar
                  </button>
                </div>
              </div>
              <pre className="max-h-64 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-slate-100">
                {ceilingCedar}
              </pre>
            </div>
          )}
        </>
      )}

      {!report && !job && (
        <div className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center text-xs text-slate-500">
          点击“运行暴露面分析”启动异步求解，生成 Σ_zero / Σ_may / Σ_cond 三层暴露矩阵与 Cedar 上界策略。
        </div>
      )}
    </div>
  );
}
