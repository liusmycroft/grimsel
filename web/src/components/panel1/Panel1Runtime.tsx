import { Activity, FileCode2, Layers, Server } from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import type { GetPoliciesResponse, SourceSpan } from '../../types/api';
import type { JumpSpanTarget } from '../common/CodeEditor';
import { AccessGovernanceView } from './AccessGovernanceView';
import { AgentsView } from './AgentsView';
import { AuditStreamView } from './AuditStreamView';
import { PolicyWorkbench, type BoundStaticAnalysis } from './PolicyWorkbench';

export type Panel1Tab = 'agents' | 'policy' | 'governance' | 'audit';

export function Panel1Runtime({
  client,
  activeTab,
  onTabChange,
  hostConversationId,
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
  auditAgentFilter,
  onInspectAgentDenies,
  onNewDenyCount,
}: {
  client: GrimselApiClient;
  activeTab: Panel1Tab;
  onTabChange: (tab: Panel1Tab) => void;
  hostConversationId?: string;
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
  auditAgentFilter?: string;
  onInspectAgentDenies: (agentId: string) => void;
  onNewDenyCount?: (delta: number) => void;
}) {
  const tabs: Array<{ id: Panel1Tab; label: string; icon: typeof Server }> = [
    { id: 'agents', label: '受控 Agent 资产', icon: Server },
    { id: 'policy', label: '策略编排与热下发', icon: FileCode2 },
    { id: 'governance', label: '统一注册表 (Registry)', icon: Layers },
    { id: 'audit', label: '风控拦截流与审批', icon: Activity },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
        <nav className="flex items-center gap-1" aria-label="Panel 1 导航">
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
        {hostConversationId && (
          <div className="rounded border border-blue-200 bg-blue-50 px-2.5 py-1 font-mono text-[11px] text-blue-800">
            宿主会话焦点: {hostConversationId}
          </div>
        )}
      </div>

      {activeTab === 'agents' && (
        <AgentsView
          client={client}
          hostConversationId={hostConversationId}
          onInspectAgentDenies={onInspectAgentDenies}
        />
      )}

      {activeTab === 'policy' && (
        <PolicyWorkbench
          client={client}
          livePolicy={livePolicy}
          draftSource={draftSource}
          onDraftChange={onDraftChange}
          onPolicyUpdated={onPolicyUpdated}
          boundAnalysis={boundAnalysis}
          onAnalysisComplete={onAnalysisComplete}
          jumpTarget={jumpTarget}
          spanDriftWarning={spanDriftWarning}
          onClearSpanDriftWarning={onClearSpanDriftWarning}
          onJumpToSpan={onJumpToSpan}
          onOpenPanel2WithDraft={onOpenPanel2WithDraft}
        />
      )}

      {activeTab === 'governance' && (
        <AccessGovernanceView client={client} onBundleUpdated={onPolicyUpdated} />
      )}

      {activeTab === 'audit' && (
        <AuditStreamView
          client={client}
          initialAgentFilter={auditAgentFilter}
          onNewDenyCount={onNewDenyCount}
        />
      )}
    </div>
  );
}
