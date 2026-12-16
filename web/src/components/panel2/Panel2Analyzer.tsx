import { AlertTriangle, GitCompare, Grid, Shield } from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import type { DefectFinding, GetPoliciesResponse, SourceSpan } from '../../types/api';
import { ExposureMatrixView } from './ExposureMatrixView';
import { NoNewAccessView } from './NoNewAccessView';
import { PerimeterDefectsView } from './PerimeterDefectsView';

export type Panel2Tab = 'exposure' | 'perimeter' | 'gate';

export function Panel2Analyzer({
  client,
  activeTab,
  onTabChange,
  policyTarget,
  onPolicyTargetChange,
  livePolicy,
  draftSource,
  analyzerUnavailable,
  onEnableAnalyzerFallbackMock,
  onLocateSourceSpan,
  onFindingsSync,
}: {
  client: GrimselApiClient;
  activeTab: Panel2Tab;
  onTabChange: (tab: Panel2Tab) => void;
  policyTarget: 'live' | 'draft';
  onPolicyTargetChange: (t: 'live' | 'draft') => void;
  livePolicy: GetPoliciesResponse | null;
  draftSource: string;
  analyzerUnavailable: boolean;
  onEnableAnalyzerFallbackMock: () => void;
  onLocateSourceSpan: (
    span: SourceSpan,
    findings: DefectFinding[],
    analyzedSource: string,
    sourceKind: 'live' | 'draft',
  ) => void;
  onFindingsSync?: (findings: DefectFinding[], analyzedSource: string) => void;
}) {
  const activeSource = policyTarget === 'draft' ? draftSource : livePolicy?.source || draftSource;
  const baselineSource = livePolicy?.source || draftSource;
  const draftDiffers = Boolean(livePolicy && draftSource !== livePolicy.source);

  const tabs: Array<{ id: Panel2Tab; label: string; icon: typeof Grid }> = [
    { id: 'exposure', label: '三层权限暴露矩阵', icon: Grid },
    { id: 'perimeter', label: '4D 边界与 6 类缺陷台', icon: Shield },
    { id: 'gate', label: '变更无扩权门禁与反例', icon: GitCompare },
  ];

  return (
    <div className="space-y-4">
      {analyzerUnavailable && !client.isAnalyzerMock() && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span>
              当前未检测到在线 <code className="font-mono">analyzer-service</code>，Panel 1 仍保持 Live 直连
              <code className="font-mono">dbox-server</code>。你可以先单独为 Panel 2 启用内置 Mock 引擎进行静态演示。
            </span>
          </div>
          <button
            type="button"
            onClick={onEnableAnalyzerFallbackMock}
            className="rounded border border-amber-400 bg-white px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100"
          >
            单独回退 Analyzer 至 Mock
          </button>
        </div>
      )}

      {/* Sub-navigation + Policy Source Switch */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
        <nav className="flex items-center gap-1" aria-label="Panel 2 导航">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onTabChange(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 text-xs">
          <span className="text-slate-500">分析目标策略：</span>
          <div className="inline-flex rounded-md border border-slate-200 bg-white p-0.5">
            <button
              type="button"
              onClick={() => onPolicyTargetChange('live')}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                policyTarget === 'live'
                  ? 'bg-slate-900 text-white'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              线上现役 (gen-{livePolicy?.generation ?? '-'})
            </button>
            <button
              type="button"
              onClick={() => onPolicyTargetChange('draft')}
              className={`rounded px-2.5 py-1 text-xs font-medium ${
                policyTarget === 'draft'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Panel 1 草稿{draftDiffers ? ' *' : ''}
            </button>
          </div>
        </div>
      </div>

      {activeTab === 'exposure' && (
        <ExposureMatrixView client={client} policySource={activeSource} />
      )}

      {activeTab === 'perimeter' && (
        <PerimeterDefectsView
          client={client}
          policySource={activeSource}
          policyTarget={policyTarget}
          onLocateSourceSpan={onLocateSourceSpan}
          onFindingsSync={onFindingsSync}
        />
      )}

      {activeTab === 'gate' && (
        <NoNewAccessView
          client={client}
          baselineSource={baselineSource}
          candidateSource={activeSource}
          liveGeneration={livePolicy?.generation}
        />
      )}
    </div>
  );
}
