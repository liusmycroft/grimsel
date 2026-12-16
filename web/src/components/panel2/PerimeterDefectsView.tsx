import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Crosshair,
  EyeOff,
  Play,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import {
  aggregateGreenlightVerdict,
  deriveGreenlightVerdict,
  deriveScopeVerdict,
} from '../../lib/format';
import type {
  AnalyzerJobStatus,
  DefectFinding,
  FindingLifecycleStatus,
  PerimeterConfig,
  PerimeterDimension,
  PerimeterPreset,
  PerimeterReport,
  SourceSpan,
  StoredFinding,
  ValidateReport,
} from '../../types/api';
import { Modal } from '../common/Drawer';
import { FindingStatusBadge, GreenlightBadge, SeverityBadge } from '../common/StatusBadge';
import { JobProgressBar } from './JobProgressBar';

const DIMENSIONS: Array<{ id: PerimeterDimension; title: string; desc: string }> = [
  { id: 'identity', title: 'Identity 身份与委托边界', desc: '多跳委托范围交集与高危动作主体约束' },
  { id: 'resource', title: 'Resource 敏感资源边界', desc: '.env / ~/.ssh / ~/.aws 等凭据路径隔离' },
  { id: 'network', title: 'Network 外联网络边界', desc: 'VPC / CIDR 与未授权 Provider 外联约束' },
  { id: 'flow', title: 'Flow 时序信息流边界', desc: '敏感/不可信源流向高危汇点的净化与审批约束' },
];

export function PerimeterDefectsView({
  client,
  policySource,
  policyTarget,
  onLocateSourceSpan,
  onFindingsSync,
}: {
  client: GrimselApiClient;
  policySource: string;
  policyTarget: 'live' | 'draft';
  onLocateSourceSpan: (
    span: SourceSpan,
    findings: DefectFinding[],
    analyzedSource: string,
    sourceKind: 'live' | 'draft',
  ) => void;
  onFindingsSync?: (findings: DefectFinding[], analyzedSource: string) => void;
}) {
  const [presets, setPresets] = useState<PerimeterPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState('grimsel-standard');
  const [configEditorOpen, setConfigEditorOpen] = useState(false);
  const [configJson, setConfigJson] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);

  // Jobs & reports
  const [activeJob, setActiveJob] = useState<AnalyzerJobStatus | null>(null);
  const [perimeterReport, setPerimeterReport] = useState<PerimeterReport | null>(null);
  const [validateReport, setValidateReport] = useState<ValidateReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Findings store (GET/PATCH /v1/analyzer/findings)
  const [storedFindings, setStoredFindings] = useState<StoredFinding[]>([]);
  const [statusFilter, setStatusFilter] = useState<FindingLifecycleStatus | ''>('active');
  const [severityFilter, setSeverityFilter] = useState<'' | 'high' | 'medium' | 'info'>('');

  // Suppress modal
  const [suppressTarget, setSuppressTarget] = useState<StoredFinding | null>(null);
  const [suppressReason, setSuppressReason] = useState('');
  const [suppressOperator, setSuppressOperator] = useState('sec-admin@grimsel');

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const loadPresets = useCallback(async () => {
    try {
      const list = await client.getPresets();
      setPresets(list);
      const def = list.find((p) => p.id === 'grimsel-standard') || list[0];
      if (def) {
        setSelectedPresetId(def.id);
        setConfigJson(JSON.stringify(def.config, null, 2));
      }
    } catch (err) {
      setError(`加载 4D 预设失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [client]);

  const loadFindings = useCallback(async () => {
    try {
      const list = await client.listFindings({
        status: statusFilter,
        severity: severityFilter || undefined,
      });
      setStoredFindings(list);
    } catch (err) {
      setError(`加载 Findings 列表失败：${err instanceof Error ? err.message : String(err)}`);
    }
  }, [client, statusFilter, severityFilter]);

  useEffect(() => {
    void loadPresets();
  }, [loadPresets]);

  useEffect(() => {
    void loadFindings();
  }, [loadFindings]);

  const handlePresetChange = (id: string) => {
    setSelectedPresetId(id);
    const found = presets.find((p) => p.id === id);
    if (found) {
      setConfigJson(JSON.stringify(found.config, null, 2));
      setJsonError(null);
    }
  };

  const runJob = async <T,>(
    kind: 'validate' | 'perimeter',
    source: string,
    parsedConfig: PerimeterConfig,
    signal: AbortSignal,
  ): Promise<T> => {
    const submitted = await client.submitAnalyzerJob({
      kind,
      policy: source,
      perimeter_preset: selectedPresetId,
      perimeter_config: parsedConfig,
    });
    setActiveJob({
      job_id: submitted.job_id,
      kind,
      status: submitted.status,
      progress: { stage: 'queued', message: `提交 ${kind} 任务`, percent: 10 },
    });

    return new Promise<T>((resolve, reject) => {
      client.subscribeJobStream<T>(
        submitted.job_id,
        {
          onUpdate: (st) => setActiveJob(st),
          onDone: (st) => {
            setActiveJob(st);
            if (st.status === 'succeeded') {
              resolve(st.result as T);
            } else {
              reject(new Error(st.error || `${kind} ended with status: ${st.status}`));
            }
          },
          onError: (err) => reject(err),
        },
        signal,
      );
    });
  };

  const handleRunChecks = async () => {
    let parsedConfig: PerimeterConfig;
    try {
      parsedConfig = JSON.parse(configJson) as PerimeterConfig;
      setJsonError(null);
    } catch (err) {
      setJsonError(
        `PerimeterConfig JSON 语法错误：${err instanceof Error ? err.message : String(err)}`,
      );
      return;
    }

    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setError(null);
    const targetSource = policySource;

    try {
      const valRes = await runJob<ValidateReport>('validate', targetSource, parsedConfig, ac.signal);
      setValidateReport(valRes);
      onFindingsSync?.(valRes.findings || [], targetSource);
      if (ac.signal.aborted) return;

      const periRes = await runJob<PerimeterReport>(
        'perimeter',
        targetSource,
        parsedConfig,
        ac.signal,
      );
      setPerimeterReport(periRes);
      await loadFindings();
    } catch (err) {
      if (!ac.signal.aborted) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  };

  const handleCancel = async () => {
    abortRef.current?.abort();
    if (activeJob) {
      try {
        await client.cancelAnalyzerJob(activeJob.job_id);
        setActiveJob({ ...activeJob, status: 'cancelled' });
      } catch {
        // ignore
      }
    }
  };

  const handleUpdateFindingStatus = async (
    findingHash: string,
    status: FindingLifecycleStatus,
    reason?: string,
  ) => {
    try {
      await client.patchFinding(findingHash, {
        status,
        reason,
        operator: suppressOperator.trim() || 'sec-admin',
      });
      setSuppressTarget(null);
      setSuppressReason('');
      await loadFindings();
    } catch (err) {
      setError(`更新 Finding 状态失败：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const allDefectFindings = storedFindings.map((s) => s.finding);

  return (
    <div className="space-y-4">
      {/* Preset & Run Bar */}
      <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-semibold text-slate-900">4D 数据边界基线预设：</span>
            <select
              aria-label="选择 4D 预设"
              value={selectedPresetId}
              onChange={(e) => handlePresetChange(e.target.value)}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.id} — {p.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setConfigEditorOpen((v) => !v)}
              className="inline-flex items-center gap-1 rounded border border-slate-200 px-2.5 py-1.5 text-xs text-slate-700 hover:bg-slate-50"
            >
              {configEditorOpen ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              )}
              编辑 PerimeterConfig JSON
            </button>
          </div>

          <button
            type="button"
            disabled={
              !policySource.trim() ||
              activeJob?.status === 'running' ||
              activeJob?.status === 'queued'
            }
            onClick={() => void handleRunChecks()}
            className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            运行 4D 边界 + 6 类缺陷扫描
          </button>
        </div>

        {presets.find((p) => p.id === selectedPresetId)?.description && (
          <p className="text-[11px] text-slate-500">
            {presets.find((p) => p.id === selectedPresetId)?.description}
          </p>
        )}

        {configEditorOpen && (
          <div className="space-y-1.5">
            <textarea
              aria-label="PerimeterConfig JSON"
              value={configJson}
              onChange={(e) => setConfigJson(e.target.value)}
              rows={12}
              className="w-full rounded border border-slate-300 bg-slate-50 p-3 font-mono text-[11px] text-slate-900 focus:border-blue-500 focus:bg-white focus:outline-none"
            />
            {jsonError && <div className="text-xs text-rose-700">{jsonError}</div>}
          </div>
        )}
      </div>

      <JobProgressBar job={activeJob} onCancel={() => void handleCancel()} />

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          {error}
        </div>
      )}

      {/* Perimeter Scope/Bounded Warnings Banner */}
      {perimeterReport?.warnings && perimeterReport.warnings.length > 0 && (
        <div
          role="alert"
          className="space-y-1 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950"
        >
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            4D 数据边界作用域与证明告警
          </div>
          <ul className="list-disc space-y-0.5 pl-5 text-[11px]">
            {perimeterReport.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* 4D Perimeter Cards */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
        {DIMENSIONS.map((dim) => {
          const dimViolations = (perimeterReport?.violations || []).filter(
            (v) => v.dimension === dim.id,
          );
          const dimScope = perimeterReport?.dimension_scopes?.[dim.id];
          const hasReport = Boolean(perimeterReport);

          // Combine violation outcomes AND dimension_scopes so bounded/narrowed dimensions NEVER show green pass.
          const dimVerdict = hasReport
            ? dimViolations.length > 0
              ? aggregateGreenlightVerdict([
                  ...dimViolations.map((v) => deriveGreenlightVerdict(v.outcome, v.verdict)),
                  ...(dimScope ? [deriveScopeVerdict(dimScope)] : []),
                ])
              : dimScope
                ? deriveScopeVerdict(dimScope)
                : 'verified'
            : null;

          const cardTone =
            dimVerdict === 'not-verified'
              ? 'border-rose-300 bg-rose-50/30'
              : dimVerdict === 'inconclusive' || dimVerdict === 'verified-not-replayed'
                ? 'border-amber-400 bg-amber-50/40'
                : dimVerdict === 'verified-assuming'
                  ? 'border-sky-300 bg-sky-50/30'
                  : dimVerdict === 'verified'
                    ? 'border-emerald-200'
                    : 'border-slate-200';

          return (
            <div key={dim.id} className={`rounded-lg border bg-white p-3.5 text-xs ${cardTone}`}>
              <div className="flex items-start justify-between gap-2">
                <div className="font-semibold text-slate-900">{dim.title}</div>
                {!hasReport || !dimVerdict ? (
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500">
                    待扫描
                  </span>
                ) : dimVerdict === 'verified' ? (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
                    <CheckCircle2 className="h-3 w-3" />
                    通过
                  </span>
                ) : dimVerdict === 'not-verified' ? (
                  <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800">
                    <ShieldAlert className="h-3 w-3" />
                    {dimViolations.length || 1} 违例
                  </span>
                ) : (
                  <GreenlightBadge verdict={dimVerdict} showZh={false} />
                )}
              </div>
              <p className="mt-1 text-[11px] text-slate-500">{dim.desc}</p>

              {dimScope && (
                <div className="mt-2 font-mono text-[10px] text-slate-500">
                  scope:{' '}
                  {typeof dimScope.tier_used === 'string'
                    ? dimScope.tier_used
                    : JSON.stringify(dimScope.tier_used || 'exact')}
                  {dimScope.requested_domain ? ` · narrowed(${dimScope.requested_domain})` : ''}
                </div>
              )}

              {dimViolations.length === 0 && dimVerdict === 'inconclusive' && (
                <p className="mt-1.5 text-[11px] font-medium text-amber-900">
                  该维度仅完成有界/受限检验（Inconclusive），严禁视为无界通过。
                </p>
              )}

              {dimViolations.length > 0 && (
                <div className="mt-2.5 space-y-2 border-t border-slate-200/70 pt-2">
                  {dimViolations.map((v, i) => (
                    <div key={i} className="space-y-1">
                      <GreenlightBadge
                        verdict={deriveGreenlightVerdict(v.outcome, v.verdict)}
                        showZh={false}
                      />
                      <p className="text-[11px] text-slate-700">{v.message}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Findings Lifecycle Table */}
      <div className="rounded-lg border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3">
          <div className="flex items-center gap-2 text-xs">
            <span className="font-semibold text-slate-900">
              6 类静态缺陷与 Finding 生命周期台 ({storedFindings.length})
            </span>
            {validateReport && (
              <span
                className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                  validateReport.clean
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                    : 'border-rose-200 bg-rose-50 text-rose-800'
                }`}
              >
                最近扫描:{' '}
                {validateReport.clean
                  ? '无阻断级缺陷'
                  : `${validateReport.findings.length} 条发现`}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="inline-flex rounded border border-slate-200 bg-slate-50 p-0.5">
              {(
                [
                  { id: 'active', label: 'Active' },
                  { id: 'suppressed', label: 'Suppressed' },
                  { id: 'archived', label: 'Archived' },
                  { id: '', label: '全部' },
                ] as const
              ).map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => setStatusFilter(s.id)}
                  className={`rounded px-2 py-1 text-[11px] font-medium ${
                    statusFilter === s.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
            <select
              aria-label="严重级别筛选"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as typeof severityFilter)}
              className="rounded border border-slate-200 bg-white px-2 py-1 text-xs"
            >
              <option value="">全部级别</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="info">Info</option>
            </select>
          </div>
        </div>

        <div className="divide-y divide-slate-100">
          {storedFindings.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-500">
              当前筛选条件下无 Finding 记录
            </div>
          ) : (
            storedFindings.map((item) => {
              const f = item.finding;
              return (
                <div
                  key={item.finding_hash}
                  className="flex flex-col justify-between gap-3 px-4 py-3.5 text-xs md:flex-row md:items-start"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <FindingStatusBadge status={item.status} />
                      <span className="font-mono font-semibold text-slate-900">{f.kind}</span>
                      {f.policy_id && (
                        <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[11px] text-indigo-800">
                          @id(&quot;{f.policy_id}&quot;)
                        </span>
                      )}
                      {f.span && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                          L{f.span.start_line}:{f.span.start_col}–L{f.span.end_line}:{f.span.end_col}
                        </span>
                      )}
                    </div>
                    <p className="text-slate-700">{f.message}</p>
                    {item.reason && (
                      <div className="text-[11px] text-amber-800">
                        处置说明：{item.reason} {item.operator ? `(${item.operator})` : ''}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {f.span && (
                      <button
                        type="button"
                        onClick={() =>
                          onLocateSourceSpan(
                            f.span!,
                            allDefectFindings,
                            policySource,
                            policyTarget,
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-blue-300 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-800 hover:bg-blue-100"
                      >
                        <Crosshair className="h-3 w-3" />
                        定位源码
                      </button>
                    )}
                    {item.status !== 'suppressed' && (
                      <button
                        type="button"
                        onClick={() => {
                          setSuppressTarget(item);
                          setSuppressReason('');
                        }}
                        className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                      >
                        <EyeOff className="h-3 w-3" />
                        抑制
                      </button>
                    )}
                    {item.status !== 'archived' && (
                      <button
                        type="button"
                        onClick={() =>
                          void handleUpdateFindingStatus(
                            item.finding_hash,
                            'archived',
                            '已确认归档',
                          )
                        }
                        className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <Archive className="h-3 w-3" />
                        归档
                      </button>
                    )}
                    {item.status !== 'active' && (
                      <button
                        type="button"
                        onClick={() =>
                          void handleUpdateFindingStatus(item.finding_hash, 'active', '重新激活')
                        }
                        className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <RotateCcw className="h-3 w-3" />
                        恢复 Active
                      </button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Suppress Reason Modal */}
      <Modal
        open={Boolean(suppressTarget)}
        title="添加 Finding 抑制规则 (PATCH /v1/analyzer/findings/{hash})"
        onClose={() => setSuppressTarget(null)}
      >
        {suppressTarget && (
          <div className="space-y-3 text-xs">
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px]">
              {suppressTarget.finding.kind} · {suppressTarget.finding_hash}
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700">操作人 (operator)</label>
              <input
                type="text"
                value={suppressOperator}
                onChange={(e) => setSuppressOperator(e.target.value)}
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700">抑制理由 (reason)</label>
              <textarea
                rows={3}
                value={suppressReason}
                onChange={(e) => setSuppressReason(e.target.value)}
                placeholder="例如：该规则已在网关侧配合硬出站字节上限缓解，接受该风险。"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setSuppressTarget(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleUpdateFindingStatus(
                    suppressTarget.finding_hash,
                    'suppressed',
                    suppressReason.trim() || 'Manual suppression',
                  )
                }
                className="rounded bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-700"
              >
                确认抑制
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
