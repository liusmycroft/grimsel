import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  GitCompare,
  History,
  Play,
  RotateCcw,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import {
  aggregateEnvOutcomesVerdict,
  formatNsTime,
  hashText,
  shortHash,
} from '../../lib/format';
import {
  GrimselApiError,
  type ComparisonReport,
  type DefectFinding,
  type ExplainRuleItem,
  type GetPoliciesResponse,
  type PolicyHistoryDetail,
  type PolicyHistorySummary,
  type PolicyValidateResponse,
  type SourceSpan,
  type ValidateReport,
} from '../../types/api';
import { DogwoodCodeEditor, DogwoodDiffEditor, type JumpSpanTarget } from '../common/CodeEditor';
import { Drawer, Modal } from '../common/Drawer';
import { DecisionBadge, GreenlightBadge, SeverityBadge } from '../common/StatusBadge';

export interface BoundStaticAnalysis {
  policyHash: string;
  findings: DefectFinding[];
  comparison: ComparisonReport | null;
}

export function PolicyWorkbench({
  client,
  livePolicy,
  draftSource,
  onDraftChange,
  onPolicyUpdated,
  boundAnalysis,
  onAnalysisComplete,
  jumpTarget,
  spanDriftWarning,
  onClearSpanDriftWarning,
  onJumpToSpan,
  onOpenPanel2WithDraft,
}: {
  client: GrimselApiClient;
  livePolicy: GetPoliciesResponse | null;
  draftSource: string;
  onDraftChange: (next: string) => void;
  onPolicyUpdated: () => Promise<void>;
  boundAnalysis: BoundStaticAnalysis | null;
  onAnalysisComplete: (analysis: BoundStaticAnalysis) => void;
  jumpTarget: JumpSpanTarget | null;
  spanDriftWarning?: string | null;
  onClearSpanDriftWarning?: () => void;
  onJumpToSpan: (span: SourceSpan) => void;
  onOpenPanel2WithDraft: () => void;
}) {
  const [checkingStatic, setCheckingStatic] = useState(false);
  const [staticError, setStaticError] = useState<string | null>(null);
  const activeCheckAbortRef = useRef<AbortController | null>(null);

  // Dry-run replay diff
  const [dryRunResult, setDryRunResult] = useState<PolicyValidateResponse | null>(null);
  const [runningDryRun, setRunningDryRun] = useState(false);

  // Explain drawer
  const [explainOpen, setExplainOpen] = useState(false);
  const [explainRules, setExplainRules] = useState<ExplainRuleItem[]>([]);
  const [explaining, setExplaining] = useState(false);

  // Publish modal & 409 conflict
  const [publishOpen, setPublishOpen] = useState(false);
  const [publishAuthor, setPublishAuthor] = useState('sec-admin@grimsel');
  const [publishComment, setPublishComment] = useState('');
  const [forceConfirmText, setForceConfirmText] = useState('');
  const [publishing, setPublishing] = useState(false);
  const [publishStatus, setPublishStatus] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(
    null,
  );
  const [conflictDiffSource, setConflictDiffSource] = useState<{
    serverGen: number;
    serverSource: string;
  } | null>(null);

  // History & Rollback drawer
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyList, setHistoryList] = useState<PolicyHistorySummary[]>([]);
  const [leftGen, setLeftGen] = useState<number | null>(null);
  const [rightGen, setRightGen] = useState<number | null>(null);
  const [leftDetail, setLeftDetail] = useState<PolicyHistoryDetail | null>(null);
  const [rightDetail, setRightDetail] = useState<PolicyHistoryDetail | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  useEffect(() => {
    return () => {
      activeCheckAbortRef.current?.abort();
    };
  }, []);

  const currentDraftHash = hashText(draftSource);
  const analysisFresh = Boolean(boundAnalysis && boundAnalysis.policyHash === currentDraftHash);
  const analysisStale = Boolean(boundAnalysis && boundAnalysis.policyHash !== currentDraftHash);

  // Only render active markers and pass/fail conclusions when bound to current draft text.
  const activeFindings = analysisFresh && boundAnalysis ? boundAnalysis.findings : [];
  const comparisonReport = analysisFresh && boundAnalysis ? boundAnalysis.comparison : null;

  const aggregatedVerdict = comparisonReport
    ? aggregateEnvOutcomesVerdict(comparisonReport.env_outcomes, comparisonReport.verdict)
    : null;

  const highFindings = activeFindings.filter((f) => f.severity === 'high');
  const hasBlockingVerdict = Boolean(
    aggregatedVerdict &&
      (aggregatedVerdict === 'not-verified' ||
        aggregatedVerdict === 'inconclusive' ||
        aggregatedVerdict === 'verified-not-replayed'),
  );
  const requiresStrongConfirm = highFindings.length > 0 || hasBlockingVerdict;

  const waitForJobResult = useCallback(
    async <T,>(jobId: string, signal: AbortSignal): Promise<T> => {
      return new Promise<T>((resolve, reject) => {
        if (signal.aborted) {
          reject(new Error('Analysis cancelled'));
          return;
        }
        client.subscribeJobStream<T>(
          jobId,
          {
            onUpdate: () => {},
            onDone: (st) => {
              if (st.status === 'succeeded') {
                resolve(st.result as T);
              } else {
                reject(new Error(st.error || `Job ended with status: ${st.status}`));
              }
            },
            onError: (err) => reject(err),
          },
          signal,
        );
      });
    },
    [client],
  );

  const handleExplain = async () => {
    setExplainOpen(true);
    setExplaining(true);
    setStaticError(null);
    try {
      const res = await client.explainPolicy({ policy: draftSource });
      setExplainRules(res.rules);
    } catch (err) {
      setStaticError(
        `策略解读失败（analyzer-service）：${err instanceof Error ? err.message : String(err)}`,
      );
      setExplainRules([]);
    } finally {
      setExplaining(false);
    }
  };

  const handleStaticRiskCheck = async () => {
    activeCheckAbortRef.current?.abort();
    const ac = new AbortController();
    activeCheckAbortRef.current = ac;

    const targetSource = draftSource;
    const targetHash = hashText(targetSource);
    setCheckingStatic(true);
    setStaticError(null);

    try {
      const [valJob, cmpJob] = await Promise.all([
        client.submitAnalyzerJob({
          kind: 'validate',
          policy: targetSource,
          perimeter_preset: 'grimsel-standard',
        }),
        client.submitAnalyzerJob({
          kind: 'check_no_new_access',
          policy: targetSource,
          existing_policy: livePolicy?.source || targetSource,
          options: { update_mode: 'live', switch_at: 1 },
        }),
      ]);
      const [valRes, cmpRes] = await Promise.all([
        waitForJobResult<ValidateReport>(valJob.job_id, ac.signal),
        waitForJobResult<ComparisonReport>(cmpJob.job_id, ac.signal),
      ]);
      if (ac.signal.aborted) return;
      onAnalysisComplete({
        policyHash: targetHash,
        findings: valRes.findings || [],
        comparison: cmpRes,
      });
    } catch (err) {
      if (!ac.signal.aborted) {
        setStaticError(
          `静态风险检查失败（请确认 analyzer-service 运行正常或在顶栏开启 Analyzer Mock 回退）：${err instanceof Error ? err.message : String(err)}`,
        );
      }
    } finally {
      if (!ac.signal.aborted) {
        setCheckingStatic(false);
      }
    }
  };

  const handleDryRun = async () => {
    setRunningDryRun(true);
    setPublishStatus(null);
    try {
      const res = await client.validatePolicies({
        source: draftSource,
        replay_diff: true,
        max_samples: 50,
      });
      setDryRunResult(res);
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `Dry-Run 失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setRunningDryRun(false);
    }
  };

  const handlePublish = async () => {
    if (requiresStrongConfirm && forceConfirmText.trim().toUpperCase() !== 'CONFIRM') {
      return;
    }
    setPublishing(true);
    setPublishStatus(null);
    try {
      const res = await client.putPolicies({
        source: draftSource,
        expected_generation: livePolicy?.generation,
        author: publishAuthor.trim() || undefined,
        comment: publishComment.trim() || undefined,
      });
      setPublishOpen(false);
      setForceConfirmText('');
      setPublishComment('');
      setPublishStatus({
        kind: 'ok',
        msg: `原子热下发成功：当前版本 gen-${res.generation}（重放 ${res.replayed_events} 条保留事件）`,
      });
      await onPolicyUpdated();
    } catch (err) {
      if (
        err instanceof GrimselApiError &&
        (err.status === 409 || err.code === 'POLICY_GENERATION_CONFLICT')
      ) {
        setPublishOpen(false);
        try {
          const latest = await client.getPolicies();
          setConflictDiffSource({ serverGen: latest.generation, serverSource: latest.source });
        } catch {
          // ignore secondary fetch failure
        }
        setPublishStatus({
          kind: 'err',
          msg: `409 版本冲突：${err.message}，请对比最新线上版本后再合并发布。`,
        });
      } else {
        setPublishStatus({
          kind: 'err',
          msg: `热下发失败：${err instanceof Error ? err.message : String(err)}`,
        });
      }
    } finally {
      setPublishing(false);
    }
  };

  const openHistoryDrawer = async () => {
    setHistoryOpen(true);
    try {
      const list = await client.getPolicyHistory();
      setHistoryList(list);
      if (list.length >= 2) {
        setLeftGen(list[1].generation);
        setRightGen(list[0].generation);
      } else if (list.length === 1) {
        setLeftGen(list[0].generation);
        setRightGen(list[0].generation);
      }
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `加载策略历史失败：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  };

  useEffect(() => {
    if (!historyOpen) return;
    if (leftGen !== null) {
      void client.getPolicyHistoryDetail(leftGen).then(setLeftDetail).catch(() => {});
    }
    if (rightGen !== null) {
      void client.getPolicyHistoryDetail(rightGen).then(setRightDetail).catch(() => {});
    }
  }, [client, historyOpen, leftGen, rightGen]);

  const handleRollback = async (targetGen: number) => {
    setRollingBack(true);
    try {
      const res = await client.rollbackPolicies({
        target_generation: targetGen,
        expected_generation: livePolicy?.generation,
        author: publishAuthor.trim() || 'console-operator',
        comment: `Console rollback to gen-${targetGen}`,
      });
      setHistoryOpen(false);
      setPublishStatus({
        kind: 'ok',
        msg: `回滚成功：已从 gen-${res.restored_from} 恢复为最新 gen-${res.generation}`,
      });
      await onPolicyUpdated();
    } catch (err) {
      setPublishStatus({
        kind: 'err',
        msg: `回滚失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setRollingBack(false);
    }
  };

  const insertDemoUnsafeRule = () => {
    const snippet = `\n@id("uncond_shell_spawn")\n@description("UNSAFE TEST: unconditional shell:spawn bypassing temporal approval")\npermit (principal, action == Box::Action::"shell:spawn", resource);\n`;
    if (!draftSource.includes('uncond_shell_spawn')) {
      onDraftChange(draftSource + snippet);
    }
  };

  const isDirty = livePolicy ? draftSource !== livePolicy.source : false;

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold text-slate-900">Dogwood 策略工作台 (.dw)</span>
          {livePolicy && (
            <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700">
              线上 gen-{livePolicy.generation} · {shortHash(livePolicy.policy_hash)} · {livePolicy.rule_count} 规则
            </span>
          )}
          {isDirty && (
            <span className="rounded border border-amber-300 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800">
              草稿未发布
            </span>
          )}
          {isDirty && livePolicy && (
            <button
              type="button"
              onClick={() => {
                onDraftChange(livePolicy.source);
                onClearSpanDriftWarning?.();
              }}
              className="text-[11px] text-slate-500 hover:text-slate-800 hover:underline"
            >
              还原为线上版
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {client.isDboxMock() && (
            <button
              type="button"
              onClick={insertDemoUnsafeRule}
              className="rounded border border-dashed border-amber-400 bg-amber-50/70 px-2.5 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100"
              title="在末尾插入无条件放行 shell:spawn 规则，便于测试源码行号标红与无扩权门禁"
            >
              + 插入演示越权规则
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleExplain()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <BookOpen className="h-3.5 w-3.5" />
            策略解读
          </button>
          <button
            type="button"
            disabled={checkingStatic || !draftSource.trim()}
            onClick={() => void handleStaticRiskCheck()}
            className="inline-flex items-center gap-1.5 rounded border border-blue-300 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {checkingStatic ? '静态分析中...' : '静态风险检查'}
          </button>
          <button
            type="button"
            disabled={runningDryRun || !draftSource.trim()}
            onClick={() => void handleDryRun()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {runningDryRun ? '回放中...' : 'Dry-Run 回放 Diff'}
          </button>
          <button
            type="button"
            onClick={() => void openHistoryDrawer()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <History className="h-3.5 w-3.5" />
            版本历史与回滚
          </button>
          <button
            type="button"
            onClick={() => {
              setPublishOpen(true);
              setForceConfirmText('');
            }}
            className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
          >
            <UploadCloud className="h-3.5 w-3.5" />
            原子热下发
          </button>
        </div>
      </div>

      {spanDriftWarning && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          <span>{spanDriftWarning}</span>
          <div className="flex items-center gap-2">
            {livePolicy && (
              <button
                type="button"
                onClick={() => {
                  onDraftChange(livePolicy.source);
                  onClearSpanDriftWarning?.();
                }}
                className="rounded border border-amber-400 bg-white px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100"
              >
                加载线上现役版本对照
              </button>
            )}
            <button
              type="button"
              onClick={() => onClearSpanDriftWarning?.()}
              className="text-[11px] underline"
            >
              忽略
            </button>
          </div>
        </div>
      )}

      {publishStatus && (
        <div
          className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
            publishStatus.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-rose-200 bg-rose-50 text-rose-900'
          }`}
        >
          <span>{publishStatus.msg}</span>
          <button
            type="button"
            onClick={() => setPublishStatus(null)}
            className="text-[11px] underline"
          >
            关闭
          </button>
        </div>
      )}

      {staticError && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          {staticError}
        </div>
      )}

      {/* Main Editor + Diagnostics Split */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <DogwoodCodeEditor
            value={draftSource}
            onChange={onDraftChange}
            findings={activeFindings}
            jumpTarget={jumpTarget}
            height="500px"
          />
        </div>

        {/* Right Side Panel: Static Diagnostics & No-New-Access Summary */}
        <div className="flex h-[500px] flex-col rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between border-b border-slate-200 px-3.5 py-2.5">
            <span className="text-xs font-semibold text-slate-800">
              静态诊断标记 ({activeFindings.length})
            </span>
            <button
              type="button"
              onClick={onOpenPanel2WithDraft}
              className="text-[11px] font-medium text-blue-600 hover:underline"
            >
              在 Panel 2 深度分析 →
            </button>
          </div>

          {analysisStale && (
            <div className="border-b border-amber-200 bg-amber-50 px-3.5 py-2 text-[11px] text-amber-900">
              草稿源码已修改，历史静态分析与门禁结果已自动失效。请重新点击“静态风险检查”。
            </div>
          )}

          {comparisonReport && aggregatedVerdict && (
            <div className="border-b border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-700">无扩权门禁 (LiveUpdate)</span>
                <GreenlightBadge verdict={aggregatedVerdict} showZh={false} />
              </div>
              {aggregatedVerdict === 'not-verified' && (
                <p className="mt-1 text-[11px] text-rose-700">
                  检出已验真扩权反例（TraceWitness），发布前须修复或强确认。
                </p>
              )}
              {aggregatedVerdict === 'inconclusive' && (
                <p className="mt-1 text-[11px] text-amber-900">
                  存在有界未决环境（Inconclusive），严禁视为绿色通过。
                </p>
              )}
            </div>
          )}

          <div className="flex-1 divide-y divide-slate-100 overflow-y-auto">
            {activeFindings.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center p-6 text-center text-xs text-slate-500">
                <CheckCircle2 className="mb-2 h-6 w-6 text-slate-300" />
                {analysisStale
                  ? '旧诊断标记已清空，请对当前修改后的草稿重新执行静态风险检查。'
                  : '点击“静态风险检查”调用 analyzer-service 扫描 6 类缺陷并在源码对应行列号标注波浪线。'}
              </div>
            ) : (
              activeFindings.map((f, idx) => (
                <button
                  key={f.finding_hash || `${f.kind}-${idx}`}
                  type="button"
                  onClick={() => f.span && onJumpToSpan(f.span)}
                  className="block w-full px-3.5 py-3 text-left text-xs hover:bg-slate-50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] font-semibold text-slate-800">
                        {f.kind}
                      </span>
                    </div>
                    {f.span && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                        L{f.span.start_line}:{f.span.start_col}
                      </span>
                    )}
                  </div>
                  {f.policy_id && (
                    <div className="mt-1 font-mono text-[11px] text-indigo-700">@{f.policy_id}</div>
                  )}
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-600">{f.message}</p>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Dry-Run Replay Diff Results */}
      {dryRunResult && (
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-semibold text-slate-900">Dry-Run 历史事件回放影响评估</span>
              <span
                className={`rounded border px-2 py-0.5 font-medium ${
                  dryRunResult.valid
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                    : 'border-rose-200 bg-rose-50 text-rose-800'
                }`}
              >
                {dryRunResult.valid ? '语法与语义校验通过' : `校验失败 (${dryRunResult.errors.length})`}
              </span>
              <span className="text-slate-500">
                规则数: {dryRunResult.rule_count} · 稳定 @id: {dryRunResult.stable_ids ? '完整' : '缺失'}
              </span>
            </div>
            {dryRunResult.replay_diff && (
              <div className="flex items-center gap-3 font-mono text-xs">
                <span className="text-slate-600">
                  回放样本: <strong>{dryRunResult.replay_diff.evaluated_requests}</strong>
                </span>
                <span className="text-rose-700">
                  newly_denied: <strong>{dryRunResult.replay_diff.newly_denied}</strong>
                </span>
                <span className="text-amber-700">
                  newly_allowed: <strong>{dryRunResult.replay_diff.newly_allowed}</strong>
                </span>
              </div>
            )}
          </div>

          {dryRunResult.errors.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-rose-700">
              {dryRunResult.errors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          )}

          {dryRunResult.warnings.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-800">
              {dryRunResult.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}

          {dryRunResult.replay_diff && dryRunResult.replay_diff.samples.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 text-[11px] text-slate-600">
                  <tr>
                    <th className="px-3 py-2">Offset / Agent</th>
                    <th className="px-3 py-2">Action</th>
                    <th className="px-3 py-2">旧裁决 → 新裁决</th>
                    <th className="px-3 py-2">命中规则变化 (old → new)</th>
                    <th className="px-3 py-2">请求参数摘要</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {dryRunResult.replay_diff.samples.map((s, idx) => {
                    const oldPols = s.old_policies ?? [];
                    const newPols = s.new_policies ?? s.determining_policies ?? [];
                    return (
                      <tr key={s.request_id || s.offset || idx}>
                        <td className="px-3 py-2 font-mono">
                          <div>{s.agent_id}</div>
                          <div className="text-[10px] text-slate-400">
                            {s.offset !== undefined ? `#${s.offset} · ` : ''}
                            {s.group_id}
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono">{s.action}</td>
                        <td className="px-3 py-2">
                          <div className="flex items-center gap-1.5">
                            <DecisionBadge decision={s.old_decision} />
                            <span className="text-slate-400">→</span>
                            <DecisionBadge decision={s.new_decision} />
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-700">
                          [{oldPols.join(', ') || 'default'}] → [{newPols.join(', ') || 'default'}]
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                          {JSON.stringify(s.input || {})}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {dryRunResult.replay_diff && dryRunResult.replay_diff.samples.length === 0 && (
            <p className="mt-3 text-xs text-slate-500">
              当前保留窗口内的 {dryRunResult.replay_diff.evaluated_requests} 条请求裁决结果无变化。
            </p>
          )}
        </div>
      )}

      {/* 409 Conflict Diff Resolution Box */}
      {conflictDiffSource && (
        <div className="space-y-3 rounded-lg border border-rose-300 bg-rose-50/50 p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-rose-900">
              <GitCompare className="h-4 w-4" />
              409 版本冲突对比：左侧为服务器最新 gen-{conflictDiffSource.serverGen}，右侧为本地草稿
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={async () => {
                  onDraftChange(conflictDiffSource.serverSource);
                  setConflictDiffSource(null);
                  await onPolicyUpdated();
                }}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                采用服务器最新版
              </button>
              <button
                type="button"
                onClick={async () => {
                  setConflictDiffSource(null);
                  await onPolicyUpdated();
                }}
                className="rounded bg-slate-900 px-2.5 py-1 text-xs font-medium text-white"
              >
                刷新版本号继续编辑草稿
              </button>
            </div>
          </div>
          <DogwoodDiffEditor
            original={conflictDiffSource.serverSource}
            modified={draftSource}
            height="320px"
          />
        </div>
      )}

      {/* Publish Confirmation Modal */}
      <Modal
        open={publishOpen}
        title="原子热下发策略 (PUT /v1/policies)"
        onClose={() => setPublishOpen(false)}
      >
        <div className="space-y-3.5 text-xs">
          <div className="rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700">
            expected_generation: {livePolicy?.generation ?? '未指定'}
          </div>

          {!analysisFresh && isDirty && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-amber-950">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
                提示：当前草稿尚未通过最新一次静态风险检查
              </div>
              <p className="mt-1 text-[11px]">
                建议在发布前先执行“静态风险检查”以核验 6 类缺陷与 LiveUpdate 无扩权门禁。
              </p>
            </div>
          )}

          {requiresStrongConfirm && (
            <div className="space-y-2 rounded-lg border border-rose-300 bg-rose-50 p-3 text-rose-900">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-600" />
                高危风控门禁拦截：检测到未修复风险
              </div>
              <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                {highFindings.length > 0 && (
                  <li>存在 {highFindings.length} 条 High 级别静态缺陷。</li>
                )}
                {hasBlockingVerdict && aggregatedVerdict && (
                  <li>
                    无扩权门禁聚合结论（全环境最严口径）：
                    <code className="ml-1 font-mono font-semibold">{aggregatedVerdict}</code>
                    （存在权限扩大反例或有界未决）。
                  </li>
                )}
              </ul>
              <div>
                <label className="mb-1 block text-[11px] font-medium">
                  如确需强制热下发，请输入 <code className="font-bold">CONFIRM</code>：
                </label>
                <input
                  type="text"
                  value={forceConfirmText}
                  onChange={(e) => setForceConfirmText(e.target.value)}
                  placeholder="CONFIRM"
                  className="w-full rounded border border-rose-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div>
            <label className="mb-1 block font-medium text-slate-700">发布人 (author)</label>
            <input
              type="text"
              value={publishAuthor}
              onChange={(e) => setPublishAuthor(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>
          <div>
            <label className="mb-1 block font-medium text-slate-700">变更说明 (comment)</label>
            <input
              type="text"
              value={publishComment}
              onChange={(e) => setPublishComment(e.target.value)}
              placeholder="例如：限制多跳委托深度并收紧敏感目录读取"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setPublishOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="button"
              disabled={
                publishing ||
                (requiresStrongConfirm && forceConfirmText.trim().toUpperCase() !== 'CONFIRM')
              }
              onClick={() => void handlePublish()}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {publishing ? '下发中...' : '确认热下发'}
            </button>
          </div>
        </div>
      </Modal>

      {/* Explain Drawer */}
      <Drawer
        open={explainOpen}
        title="策略自然语言解读 (POST /v1/analyzer/explain)"
        subtitle="基于 dogwood_language::informalize 逐条输出规则含义"
        onClose={() => setExplainOpen(false)}
      >
        {explaining ? (
          <div className="py-10 text-center text-xs text-slate-500">正在解析规则...</div>
        ) : explainRules.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">暂无规则解读结果</div>
        ) : (
          <div className="space-y-3">
            {explainRules.map((item, idx) => (
              <div
                key={`${item.policy_id}-${idx}`}
                className="rounded-lg border border-slate-200 p-3.5"
              >
                <div className="font-mono text-xs font-semibold text-indigo-700">
                  @id(&quot;{item.policy_id}&quot;)
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-700">{item.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </Drawer>

      {/* Policy History & Monaco Diff Rollback Drawer */}
      <Drawer
        open={historyOpen}
        title="策略版本历史与回滚"
        subtitle="GET /v1/policies/history* · POST /v1/policies/rollback"
        widthClass="max-w-4xl"
        onClose={() => setHistoryOpen(false)}
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {historyList.map((h) => (
              <div
                key={h.generation}
                className="flex items-start justify-between rounded-lg border border-slate-200 p-3 text-xs"
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-slate-900">gen-{h.generation}</span>
                    {livePolicy?.generation === h.generation && (
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                        现役
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-slate-400">
                      {shortHash(h.policy_hash)}
                    </span>
                  </div>
                  <div className="text-slate-700">{h.comment || '无说明'}</div>
                  <div className="text-[11px] text-slate-400">
                    {h.author || '-'} · {formatNsTime(h.created_at_ns)}
                  </div>
                </div>
                {livePolicy?.generation !== h.generation && (
                  <button
                    type="button"
                    disabled={rollingBack}
                    onClick={() => void handleRollback(h.generation)}
                    className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                  >
                    <RotateCcw className="h-3 w-3" />
                    回滚到此版
                  </button>
                )}
              </div>
            ))}
          </div>

          {historyList.length > 0 && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="font-semibold text-slate-800">Monaco 源码对比：</span>
                <select
                  aria-label="左侧版本"
                  value={leftGen ?? ''}
                  onChange={(e) => setLeftGen(Number(e.target.value))}
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-xs"
                >
                  {historyList.map((h) => (
                    <option key={h.generation} value={h.generation}>
                      gen-{h.generation}
                    </option>
                  ))}
                </select>
                <span className="text-slate-400">vs</span>
                <select
                  aria-label="右侧版本"
                  value={rightGen ?? ''}
                  onChange={(e) => setRightGen(Number(e.target.value))}
                  className="rounded border border-slate-300 px-2 py-1 font-mono text-xs"
                >
                  {historyList.map((h) => (
                    <option key={h.generation} value={h.generation}>
                      gen-{h.generation}
                    </option>
                  ))}
                </select>
              </div>
              <DogwoodDiffEditor
                original={leftDetail?.source || ''}
                modified={rightDetail?.source || ''}
                height="400px"
              />
            </div>
          )}
        </div>
      </Drawer>
    </div>
  );
}
