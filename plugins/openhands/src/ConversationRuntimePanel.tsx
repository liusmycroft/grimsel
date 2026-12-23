import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ExternalLink,
  FileCode2,
  PlusCircle,
  RefreshCw,
  Server,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { GrimselApiClient } from '@grimsel-web/lib/apiClient';
import { formatNsTime, formatRelativeNs } from '@grimsel-web/lib/format';
import { ErrorBoundary } from '@grimsel-web/components/common/ErrorBoundary';
import { DecisionBadge, RiskBadge } from '@grimsel-web/components/common/StatusBadge';
import type {
  AgentAsset,
  DboxHealthResponse,
  DecisionAuditRecord,
  GetPoliciesResponse,
} from '@grimsel-web/types/api';
import {
  DEFAULT_LOCAL_GRIMSEL_URL,
  loadExtensionConfig,
  matchesConversationId,
  resolveExtensionConfig,
  saveExtensionConfig,
  toExtensionConnectionConfig,
  type CanvasExtensionHost,
  type CanvasStoredConfig,
} from './extensionConfig';

const GRIMSEL_PROTECTED_PROFILES = [
  {
    name: 'Claude Code · Grimsel',
    description: 'Anthropic Claude Code ACP running inside grimsel-box OS sandbox',
  },
  {
    name: 'Codex · Grimsel',
    description: 'OpenAI Codex ACP running inside grimsel-box OS sandbox',
  },
  {
    name: 'OpenCode · Grimsel',
    description: 'OpenCode ACP running inside grimsel-box OS sandbox',
  },
] as const;

type ScopedPanelTab = 'agents' | 'audit' | 'policy';

type PendingContainmentAction =
  | { kind: 'quarantine'; agent: AgentAsset }
  | { kind: 'unquarantine'; agent: AgentAsset }
  | { kind: 'reset_risk'; agent: AgentAsset }
  | { kind: 'close_task'; agent: AgentAsset; taskId: string };

const SESSION_TOKEN_KEY = 'grimsel:session-tokens:v1';

function readSessionAdminKey(): string {
  try {
    const raw = window.sessionStorage?.getItem(SESSION_TOKEN_KEY);
    if (!raw) return '';
    const parsed = JSON.parse(raw) as { adminToken?: unknown };
    return typeof parsed.adminToken === 'string' ? parsed.adminToken : '';
  } catch {
    return '';
  }
}

function writeSessionAdminKey(adminKey: string): void {
  try {
    const existingRaw = window.sessionStorage?.getItem(SESSION_TOKEN_KEY);
    const existing = existingRaw
      ? (JSON.parse(existingRaw) as { adminToken?: string; analyzerApiToken?: string })
      : {};
    const nextAdmin = adminKey.trim();
    const nextAnalyzer = typeof existing.analyzerApiToken === 'string' ? existing.analyzerApiToken : '';
    if (!nextAdmin && !nextAnalyzer) {
      window.sessionStorage?.removeItem(SESSION_TOKEN_KEY);
    } else {
      window.sessionStorage?.setItem(
        SESSION_TOKEN_KEY,
        JSON.stringify({ adminToken: nextAdmin, analyzerApiToken: nextAnalyzer }),
      );
    }
  } catch {
    // ignore storage errors
  }
}

function agentListKey(agent: AgentAsset): string {
  const ws = agent.workspace_id || agent.group_id;
  return `${agent.agent_id}@${ws}:${agent.instance_id ?? ''}`;
}

function shortHash(hash: string, maxLen = 10): string {
  return hash.length > maxLen ? `${hash.slice(0, maxLen)}…` : hash;
}

function mergeAuditRecords(
  earlier: DecisionAuditRecord[],
  later: DecisionAuditRecord[],
): DecisionAuditRecord[] {
  const byId = new Map<number, DecisionAuditRecord>();
  for (const record of [...earlier, ...later]) byId.set(record.audit_id, record);
  return Array.from(byId.values())
    .sort((a, b) => b.ts_ns - a.ts_ns || b.audit_id - a.audit_id)
    .slice(0, 100);
}

export interface ConversationRuntimePanelProps {
  host: CanvasExtensionHost;
  conversationId?: string;
  navigate?: (path: string) => void;
}

export function ConversationRuntimePanel({
  host,
  conversationId,
  navigate,
}: ConversationRuntimePanelProps) {
  const [stored, setStored] = useState<CanvasStoredConfig>({});
  const [storageReady, setStorageReady] = useState(!host.storage?.get);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<DboxHealthResponse | null>(null);
  const [matchedAgents, setMatchedAgents] = useState<AgentAsset[]>([]);
  const [livePolicy, setLivePolicy] = useState<GetPoliciesResponse | null>(null);

  const [activeTab, setActiveTab] = useState<ScopedPanelTab>('agents');
  const [auditRecords, setAuditRecords] = useState<DecisionAuditRecord[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditDecision, setAuditDecision] = useState('');
  const [auditAction, setAuditAction] = useState('');
  const [auditPolicy, setAuditPolicy] = useState('');
  const [auditAutoScroll, setAuditAutoScroll] = useState(true);
  const auditListAnchor = useRef<HTMLDivElement>(null);
  const [selectedAuditAgentId, setSelectedAuditAgentId] = useState<string>('');

  const [actionBusyAgentId, setActionBusyAgentId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingContainmentAction | null>(null);

  const [sessionAdminKey, setSessionAdminKey] = useState<string>(() => readSessionAdminKey());
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [draftGrimselUrl, setDraftGrimselUrl] = useState('');
  const [draftUseMock, setDraftUseMock] = useState(false);
  const [draftAdminKey, setDraftAdminKey] = useState('');
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [settingsRetryable, setSettingsRetryable] = useState(false);

  useEffect(() => {
    let cancelled = false;
    if (!host.storage?.get) {
      setStorageReady(true);
      return;
    }
    void loadExtensionConfig(host.storage).then((loaded) => {
      if (cancelled) return;
      setStored(loaded);
      setStorageReady(true);
    });
    return () => {
      cancelled = true;
    };
  }, [host.storage]);

  const resolved = useMemo(
    () => resolveExtensionConfig(stored, { host }),
    [stored, host],
  );

  const effectiveAdminKey = resolved.adminKey || sessionAdminKey;

  const client = useMemo(
    () =>
      new GrimselApiClient({
        ...toExtensionConnectionConfig(resolved),
        adminToken: effectiveAdminKey,
      }),
    [resolved, effectiveAdminKey],
  );

  const normalizedConvId = (conversationId || '').trim();
  const [previousConversationId, setPreviousConversationId] = useState(conversationId);
  if (conversationId !== previousConversationId) {
    setPreviousConversationId(conversationId);
    setSelectedAuditAgentId('');
    setAuditRecords([]);
    setAuditLoading(false);
    setMatchedAgents([]);
    setHealth(null);
    setLivePolicy(null);
    setError(null);
    setLoading(true);
  }

  const conversationScope = useMemo(() => ({}), [client, conversationId, storageReady]);
  const committedScope = useRef<typeof conversationScope | null>(null);
  useLayoutEffect(() => {
    committedScope.current = conversationScope;
    return () => {
      committedScope.current = null;
    };
  }, [conversationScope]);

  const refreshConversationAgents = useCallback(async () => {
    const isCurrent = () => committedScope.current === conversationScope;
    if (!storageReady || !isCurrent()) return;
    if (!normalizedConvId) {
      setMatchedAgents([]);
      setHealth(null);
      setLivePolicy(null);
      setError(null);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [h, allAgents] = await Promise.all([
        client.getDboxHealth(),
        client.listAgents(),
      ]);
      if (!isCurrent()) return;
      setHealth(h);
      // Strictly scope to agents belonging to THIS conversationId only.
      const scoped = allAgents.filter((agent) =>
        matchesConversationId(agent.conversation_id, normalizedConvId),
      );
      setMatchedAgents(scoped);

      if (scoped.length > 0 && !h.poisoned) {
        try {
          const pol = await client.getPolicies();
          if (isCurrent()) setLivePolicy(pol);
        } catch {
          // Keep runtime panel usable even if policies endpoint fails
        }
      } else {
        setLivePolicy(null);
      }
    } catch (err) {
      if (!isCurrent()) return;
      setMatchedAgents([]);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [client, conversationScope, normalizedConvId, storageReady]);

  useEffect(() => {
    if (!storageReady) return;
    void refreshConversationAgents();
    const timer = setInterval(() => void refreshConversationAgents(), 15000);
    return () => clearInterval(timer);
  }, [refreshConversationAgents, storageReady]);

  const matchedAgentIdsKey = JSON.stringify([...new Set(matchedAgents.map((a) => a.agent_id))]);
  const matchedAgentIds = useMemo(
    () => JSON.parse(matchedAgentIdsKey) as string[],
    [matchedAgentIdsKey],
  );
  const lastAuditIdByAgentRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    lastAuditIdByAgentRef.current.clear();
  }, [conversationScope]);

  // Load and stream audit decisions strictly for agents bound to this conversation.
  useEffect(() => {
    if (!storageReady || matchedAgentIds.length === 0) {
      setAuditRecords([]);
      setAuditLoading(false);
      return;
    }

    const targetIds = matchedAgentIds.includes(selectedAuditAgentId)
      ? [selectedAuditAgentId]
      : matchedAgentIds;
    const targetIdSet = new Set(targetIds);
    const ac = new AbortController();
    const isCurrent = () =>
      !ac.signal.aborted && committedScope.current === conversationScope;

    const trackAuditId = (rec: DecisionAuditRecord) => {
      const last = lastAuditIdByAgentRef.current.get(rec.agent_id) ?? 0;
      if (rec.audit_id > last) {
        lastAuditIdByAgentRef.current.set(rec.agent_id, rec.audit_id);
      }
    };

    setAuditRecords((prev) => prev.filter((rec) => targetIdSet.has(rec.agent_id)));
    setAuditLoading(true);
    void Promise.all(
      targetIds.map((agentId) =>
        client.queryAuditDecisions({ agent_id: agentId, limit: 50 }),
      ),
    )
      .then((responses) => {
        if (!isCurrent()) return;
        const history = responses.flatMap((res) =>
          res.items.filter((rec) => targetIdSet.has(rec.agent_id)),
        );
        history.forEach(trackAuditId);
        setAuditRecords((prev) => mergeAuditRecords(history, prev));
      })
      .catch(() => {
        // The stream can still supply records if history is unavailable.
      })
      .finally(() => {
        if (isCurrent()) setAuditLoading(false);
      });

    for (const agentId of targetIds) {
      client.subscribeAuditStream(
        {
          agent_id: agentId,
          getLastEventId: () => {
            const last = lastAuditIdByAgentRef.current.get(agentId) ?? 0;
            return last > 0 ? String(last) : undefined;
          },
        },
        {
          onDecision: (rec) => {
            if (!isCurrent() || !targetIdSet.has(rec.agent_id)) return;
            trackAuditId(rec);
            setAuditRecords((prev) => mergeAuditRecords(prev, [rec]));
            auditListAnchor.current?.scrollIntoView?.({ block: 'nearest' });
          },
        },
        ac.signal,
      );
    }

    return () => ac.abort();
  }, [client, conversationScope, matchedAgentIds, selectedAuditAgentId, storageReady]);

  const auditAgentFilter = matchedAgentIds.includes(selectedAuditAgentId) ? selectedAuditAgentId : '';
  const selectedAuditRecords = auditRecords.filter((rec) =>
    matchedAgentIds.includes(rec.agent_id) && (!auditAgentFilter || rec.agent_id === auditAgentFilter),
  );
  const actionQuery = auditAction.toLowerCase();
  const policyQuery = auditPolicy.toLowerCase();
  const filteredAuditRecords = selectedAuditRecords.filter((rec) =>
    (!auditDecision || rec.decision === auditDecision) &&
    rec.action.toLowerCase().includes(actionQuery) &&
    (!policyQuery || rec.determining_policies.some((id) => id.toLowerCase().includes(policyQuery))),
  );

  const handleQuarantineAgent = async (agent: AgentAsset) => {
    setActionBusyAgentId(agent.agent_id);
    setActionError(null);
    try {
      await client.quarantineAgent(
        agent.agent_id,
        `OpenHands conversation panel containment (${normalizedConvId})`,
      );
      await refreshConversationAgents();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyAgentId(null);
    }
  };

  const handleUnquarantineAgent = async (agent: AgentAsset) => {
    setActionBusyAgentId(agent.agent_id);
    setActionError(null);
    try {
      await client.unquarantineAgent(agent.agent_id);
      await refreshConversationAgents();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyAgentId(null);
    }
  };

  const handleResetAgentRisk = async (agent: AgentAsset) => {
    setActionBusyAgentId(agent.agent_id);
    setActionError(null);
    try {
      await client.resetAgentRisk(agent.agent_id);
      await refreshConversationAgents();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyAgentId(null);
    }
  };

  const handleCloseTask = async (agent: AgentAsset, taskId: string) => {
    setActionBusyAgentId(agent.agent_id);
    setActionError(null);
    try {
      await client.closeTask(taskId);
      await refreshConversationAgents();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyAgentId(null);
    }
  };

  const handleConfirmPendingAction = async () => {
    if (!pendingAction) return;
    const action = pendingAction;
    setPendingAction(null);
    if (action.kind === 'quarantine') {
      await handleQuarantineAgent(action.agent);
    } else if (action.kind === 'unquarantine') {
      await handleUnquarantineAgent(action.agent);
    } else if (action.kind === 'reset_risk') {
      await handleResetAgentRisk(action.agent);
    } else if (action.kind === 'close_task') {
      await handleCloseTask(action.agent, action.taskId);
    }
  };

  const performSaveSettings = async () => {
    setSettingsError(null);
    setSettingsRetryable(false);
    const result = await saveExtensionConfig(
      host.storage,
      {
        grimselUrl: draftGrimselUrl.trim() || '/',
        useMock: draftUseMock,
      },
      stored,
    );
    if (!result.ok) {
      setSettingsError(result.error);
      setSettingsRetryable(result.retryable);
      return;
    }
    if (!resolved.adminKey) {
      const trimmedKey = draftAdminKey.trim();
      setSessionAdminKey(trimmedKey);
      writeSessionAdminKey(trimmedKey);
    }
    setStored(result.config);
    setSettingsOpen(false);
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    await performSaveSettings();
  };

  const openSettings = () => {
    setDraftGrimselUrl(resolved.grimselUrl);
    setDraftUseMock(resolved.useMock);
    setDraftAdminKey(sessionAdminKey);
    setSettingsError(null);
    setSettingsRetryable(false);
    setSettingsOpen((prev) => !prev);
  };

  const healthStorageError =
    health !== null && (health.status === 'storage_error' || Boolean(health.storage_error));
  const healthUnhealthy =
    health !== null && (health.poisoned || healthStorageError || health.status !== 'ok');

  const renderSettingsForm = () =>
    settingsOpen && (
      <form
        onSubmit={(e) => void handleSaveSettings(e)}
        className="space-y-2 rounded-lg border border-slate-200 bg-white p-3 text-xs"
        data-testid="conversation-panel-settings-form"
      >
        <div className="font-semibold text-slate-800">Grimsel 端点配置</div>
        <input
          type="text"
          aria-label="Grimsel URL"
          value={draftGrimselUrl}
          onChange={(e) => setDraftGrimselUrl(e.target.value)}
          placeholder="http://127.0.0.1:8000 或 /"
          className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
        />
        {!resolved.adminKey && (
          <div className="space-y-1">
            <label
              className="block text-[11px] font-medium text-slate-700"
              htmlFor="conversation-session-admin-key"
            >
              Session Admin Key（仅存当前会话内存 / sessionStorage，绝不写入 config.json）
            </label>
            <input
              id="conversation-session-admin-key"
              type="password"
              aria-label="Session Admin Key"
              autoComplete="off"
              value={draftAdminKey}
              onChange={(e) => setDraftAdminKey(e.target.value)}
              placeholder="输入 dbox-server Admin Key（当宿主机未注入时）"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
          </div>
        )}
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setDraftGrimselUrl('/')}
            className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-100"
          >
            /api/dbox
          </button>
          <button
            type="button"
            onClick={() => setDraftGrimselUrl(DEFAULT_LOCAL_GRIMSEL_URL)}
            className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-100"
          >
            {DEFAULT_LOCAL_GRIMSEL_URL}
          </button>
          <label className="ml-auto inline-flex items-center gap-1 text-[11px] text-slate-700">
            <input
              type="checkbox"
              checked={draftUseMock}
              onChange={(e) => setDraftUseMock(e.target.checked)}
            />
            Mock
          </label>
        </div>
        {settingsError && (
          <div
            className="flex flex-wrap items-center justify-between gap-2 rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-700"
            role="alert"
            data-testid="conversation-settings-error"
          >
            <span>{settingsError}</span>
            {settingsRetryable && (
              <button
                type="button"
                data-testid="conversation-settings-retry"
                onClick={() => void performSaveSettings()}
                className="rounded border border-rose-300 bg-white px-2 py-0.5 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
              >
                重试保存
              </button>
            )}
          </div>
        )}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            className="rounded border border-slate-200 px-2.5 py-1 text-[11px] text-slate-600 hover:bg-slate-50"
          >
            取消
          </button>
          <button
            type="submit"
            className="rounded bg-blue-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-blue-700"
          >
            保存
          </button>
        </div>
      </form>
    );

  return (
    <ErrorBoundary fallbackTitle="Grimsel 会话运行时面板渲染异常">
      <div
        className="flex h-full flex-col gap-3 bg-slate-50 p-3 text-xs text-slate-900"
        data-testid="grimsel-conversation-panel"
      >
        {/* Top bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2">
          <div className="flex items-center gap-2">
            <div
              className={`flex h-6 w-6 items-center justify-center rounded ${
                healthUnhealthy
                  ? 'bg-rose-600 text-white'
                  : matchedAgents.length > 0
                    ? 'bg-emerald-600 text-white'
                    : 'bg-slate-200 text-slate-600'
              }`}
            >
              <Shield className="h-3.5 w-3.5" />
            </div>
            <div>
              <div className="font-semibold text-slate-900">Grimsel</div>
              <div className="font-mono text-[10px] text-slate-500">
                {normalizedConvId ? `conversation: ${normalizedConvId}` : '未绑定会话'}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            {health && matchedAgents.length > 0 && (
              <>
                <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                  gen-{health.generation}
                </span>
                {health.model_hash && (
                  <span
                    className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-600"
                    title={health.model_hash}
                  >
                    model:{shortHash(health.model_hash)}
                  </span>
                )}
              </>
            )}
            <button
              type="button"
              onClick={() => void refreshConversationAgents()}
              aria-label="刷新状态"
              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              刷新
            </button>
            <button
              type="button"
              onClick={openSettings}
              aria-label="端点设置"
              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-50"
            >
              <Settings2 className="h-3 w-3" />
            </button>
            {navigate && (
              <button
                type="button"
                onClick={() => navigate('/grimsel')}
                className="inline-flex items-center gap-1 rounded border border-blue-200 bg-blue-50 px-2 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-100"
              >
                完整控制台
                <ExternalLink className="h-3 w-3" />
              </button>
            )}
          </div>
        </div>

        {renderSettingsForm()}

        {!storageReady || loading ? (
          <div
            className="flex flex-1 items-center justify-center rounded-lg border border-slate-200 bg-white p-6 text-slate-500"
            data-testid="conversation-panel-loading"
          >
            正在检查当前会话的 Grimsel 保护状态…
          </div>
        ) : error ? (
          <div
            className="space-y-3 rounded-lg border border-rose-200 bg-rose-50 p-4 text-rose-900"
            data-testid="conversation-panel-error"
          >
            <div className="flex items-center gap-2 font-semibold">
              <AlertOctagon className="h-4 w-4 text-rose-600" />
              无法连接到 Grimsel ({resolved.dboxBaseUrl})
            </div>
            <p className="text-[11px] text-rose-800">{error}</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void refreshConversationAgents()}
                className="rounded border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
              >
                重试连接
              </button>
              <button
                type="button"
                onClick={openSettings}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
              >
                配置 Grimsel 地址 / Admin Key
              </button>
            </div>
          </div>
        ) : matchedAgents.length === 0 ? (
          /* CRITICAL UX RULE: Unmanaged conversation empty state — NEVER display unrelated agents */
          <div className="space-y-3">
            {healthUnhealthy && (
              <div
                role="alert"
                data-testid="conversation-health-error"
                className="flex items-center gap-2 rounded-lg border border-rose-400 bg-rose-100 px-3 py-2 text-[11px] font-semibold text-rose-950"
              >
                <AlertOctagon className="h-4 w-4 shrink-0 text-rose-700" />
                {health?.poisoned
                  ? 'dbox-server 处于 Poisoned（Fail-Closed）状态'
                  : healthStorageError
                    ? `STORAGE ERROR：dbox-server 存储异常（${health?.storage_error || 'storage_error'}），控制面处于降级故障态`
                    : `dbox-server 状态异常（status=${health?.status}），请检查控制面健康状态`}
              </div>
            )}
            <div
              className="space-y-4 rounded-lg border border-amber-200 bg-white p-4"
              data-testid="grimsel-unmanaged-conversation"
            >
            <div className="flex items-start gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-amber-100 text-amber-700">
                <ShieldOff className="h-5 w-5" />
              </div>
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-slate-900">
                  当前会话未启用 Grimsel 保护
                </h3>
                <p className="text-[11px] font-medium text-slate-600">
                  Grimsel protection is not active for this conversation
                </p>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  {normalizedConvId
                    ? `未找到与会话 ${normalizedConvId} 绑定的受控 Grimsel 沙箱 Agent。请新建会话并选择以下任一 Grimsel 托管 Profile 以启用内核级隔离与运行时策略治理：`
                    : '当前未关联有效的 OpenHands 会话 ID。请新建会话并选择以下任一 Grimsel 托管 Profile 以启用运行时保护：'}
                </p>
              </div>
            </div>

            <div className="space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3">
              <div className="text-[11px] font-semibold text-slate-700">
                使用以下受保护预设启动新会话 / Start a protected conversation with:
              </div>
              <ul className="space-y-1.5">
                {GRIMSEL_PROTECTED_PROFILES.map((profile) => (
                  <li
                    key={profile.name}
                    className="flex items-start gap-2 rounded border border-slate-200 bg-white px-2.5 py-2"
                  >
                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                    <div>
                      <div className="font-semibold text-slate-900">{profile.name}</div>
                      <div className="text-[10px] text-slate-500">{profile.description}</div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {navigate && (
                <button
                  type="button"
                  onClick={() => navigate('/')}
                  data-testid="start-protected-conversation-btn"
                  className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-blue-700"
                >
                  <PlusCircle className="h-3.5 w-3.5" />
                  新建受保护会话 / New Conversation
                </button>
              )}
              {navigate && (
                <button
                  type="button"
                  onClick={() => navigate('/grimsel')}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                >
                  <ExternalLink className="h-3 w-3" />
                  查看全局控制台
                </button>
              )}
              <button
                type="button"
                onClick={() => void refreshConversationAgents()}
                className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] text-slate-600 hover:bg-slate-50"
              >
                <RefreshCw className="h-3 w-3" />
                重新检测
              </button>
            </div>
          </div>
          </div>
        ) : (
          /* Protected Conversation View (Strictly Scoped Panel 1) */
          <div className="flex flex-1 flex-col gap-3" data-testid="grimsel-protected-conversation">
            {health?.poisoned && (
              <div
                role="alert"
                data-testid="conversation-health-error"
                className="flex items-center gap-2 rounded-lg border border-rose-400 bg-rose-100 px-3 py-2 text-[11px] font-semibold text-rose-950"
              >
                <AlertOctagon className="h-4 w-4 shrink-0 text-rose-700" />
                dbox-server 处于 Poisoned（Fail-Closed）状态
              </div>
            )}

            {healthStorageError && !health?.poisoned && (
              <div
                role="alert"
                data-testid="conversation-health-error"
                className="flex items-center gap-2 rounded-lg border border-rose-400 bg-rose-100 px-3 py-2 text-[11px] font-semibold text-rose-950"
              >
                <AlertOctagon className="h-4 w-4 shrink-0 text-rose-700" />
                STORAGE ERROR：dbox-server 存储异常（{health?.storage_error || 'storage_error'}），控制面处于降级故障态
              </div>
            )}

            {health && !health.poisoned && !healthStorageError && health.status !== 'ok' && (
              <div
                role="alert"
                data-testid="conversation-health-error"
                className="flex items-center gap-2 rounded-lg border border-rose-400 bg-rose-100 px-3 py-2 text-[11px] font-semibold text-rose-950"
              >
                <AlertOctagon className="h-4 w-4 shrink-0 text-rose-700" />
                dbox-server 状态异常（status={health.status}），请检查控制面健康状态
              </div>
            )}

            {healthUnhealthy ? (
              <div
                data-testid="conversation-status-degraded"
                className="flex items-center justify-between rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-[11px] text-rose-900"
              >
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <ShieldAlert className="h-4 w-4 text-rose-600" />
                  Grimsel 控制面异常（已降级 · {health?.status}）· {matchedAgents.length} 个受控 Agent
                </span>
                <span className="font-mono text-[10px] text-rose-700">
                  Deny 总计: {matchedAgents.reduce((acc, a) => acc + a.deny_count, 0)}
                </span>
              </div>
            ) : (
              <div
                data-testid="conversation-status-healthy"
                className="flex items-center justify-between rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-[11px] text-emerald-900"
              >
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <ShieldCheck className="h-4 w-4 text-emerald-600" />
                  Grimsel 保护已启用 · {matchedAgents.length} 个受控 Agent
                </span>
                <span className="font-mono text-[10px] text-emerald-700">
                  Deny 总计: {matchedAgents.reduce((acc, a) => acc + a.deny_count, 0)}
                </span>
              </div>
            )}

            <nav className="flex items-center gap-1 border-b border-slate-200 pb-2">
              {(
                [
                  { id: 'agents', label: `受控 Agent (${matchedAgents.length})`, icon: Server },
                  { id: 'audit', label: `拦截审计 (${auditRecords.length})`, icon: Activity },
                  { id: 'policy', label: '现役策略', icon: FileCode2 },
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium transition ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="h-3 w-3" />
                    {tab.label}
                  </button>
                );
              })}
            </nav>

            {actionError && (
              <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-800">
                操作失败：{actionError}
              </div>
            )}

            {pendingAction && (
              <div
                role="alertdialog"
                aria-label="确认风控处置操作"
                data-testid="containment-confirm-dialog"
                className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-[11px] text-amber-950"
              >
                <div className="font-semibold">
                  {pendingAction.kind === 'quarantine'
                    ? `确认手动隔离主体 ${pendingAction.agent.agent_id}？`
                    : pendingAction.kind === 'unquarantine'
                      ? `确认解除主体 ${pendingAction.agent.agent_id} 的手动隔离？`
                      : pendingAction.kind === 'reset_risk'
                        ? `确认重置主体 ${pendingAction.agent.agent_id} 的委托风险分？`
                        : `确认关闭超期任务 ${pendingAction.taskId}（主体 ${pendingAction.agent.agent_id}）？`}
                </div>
                <div className="text-amber-900">
                  {pendingAction.kind === 'quarantine'
                    ? `将调用 POST /v1/agent/${pendingAction.agent.agent_id}/quarantine，立即阻断该主体的后续受控调用。`
                    : pendingAction.kind === 'unquarantine'
                      ? `将调用 DELETE /v1/agent/${pendingAction.agent.agent_id}/quarantine，仅解除管理员手动隔离（不影响委托风险分或任务超期限制）。`
                      : pendingAction.kind === 'reset_risk'
                        ? `将调用 POST /v1/agent/${pendingAction.agent.agent_id}/risk/reset，将该主体委托风险分归零（不会解除管理员手动隔离）。`
                        : `将调用 POST /v1/task/${pendingAction.taskId}/close，关闭该任务并释放对应的 task_ttl 限制。`}
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setPendingAction(null)}
                    className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    data-testid="containment-confirm-submit"
                    disabled={actionBusyAgentId === pendingAction.agent.agent_id}
                    onClick={() => void handleConfirmPendingAction()}
                    className={`rounded px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50 ${
                      pendingAction.kind === 'quarantine'
                        ? 'bg-rose-600 hover:bg-rose-700'
                        : 'bg-amber-700 hover:bg-amber-800'
                    }`}
                  >
                    确认执行
                  </button>
                </div>
              </div>
            )}

            {activeTab === 'agents' && (
              <div className="space-y-2.5" data-testid="scoped-agents-list">
                {matchedAgents.map((agent) => {
                  const restrictions = agent.restrictions ?? [];
                  const hasRestrictionsField = agent.restrictions_present !== false;
                  const hasAdminRestriction = hasRestrictionsField
                    ? restrictions.some((r) => r.source === 'admin')
                    : agent.quarantined;
                  const hasDelegationRisk = hasRestrictionsField
                    ? restrictions.some((r) => r.source === 'delegation_risk')
                    : agent.risk > 0;
                  const taskTtlRestrictions = restrictions.filter(
                    (r) => r.source === 'task_ttl' && Boolean(r.scope),
                  );
                  return (
                  <div
                    key={agentListKey(agent)}
                    data-testid={`scoped-agent-${agent.agent_id}`}
                    className="space-y-2 rounded-lg border border-slate-200 bg-white p-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono text-xs font-semibold text-slate-900">
                          {agent.agent_id}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700">
                            {agent.mode}
                          </span>
                          <span className="font-mono">group: {agent.group_id}</span>
                          {agent.workload && (
                            <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-indigo-700">
                              {agent.workload}
                            </span>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-col items-end gap-1">
                        <RiskBadge risk={agent.risk} quarantined={agent.quarantined} />
                        <span className="text-[10px] text-slate-500">
                          <span
                            className={`mr-1 inline-block h-1.5 w-1.5 rounded-full ${
                              agent.status === 'online' ? 'bg-emerald-500' : 'bg-slate-300'
                            }`}
                          />
                          {agent.status} · {formatRelativeNs(agent.last_seen_ns)}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-600">
                        gen-{agent.policy_generation}
                      </span>
                      <span className="text-slate-500">
                        拦截:{' '}
                        <strong className={agent.deny_count > 0 ? 'text-rose-700' : 'text-slate-700'}>
                          {agent.deny_count}
                        </strong>
                      </span>
                      {agent.taints.conf.map((c) => (
                        <span
                          key={`c-${c}`}
                          className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 font-mono text-purple-800"
                        >
                          C:{c}
                        </span>
                      ))}
                      {agent.taints.integ.map((i) => (
                        <span
                          key={`i-${i}`}
                          className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-mono text-amber-800"
                        >
                          I:{i}
                        </span>
                      ))}
                      {agent.taints.conf.length === 0 && agent.taints.integ.length === 0 && (
                        <span className="text-slate-400">Clean</span>
                      )}
                    </div>

                    {restrictions.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                        {restrictions.map((r, idx) => (
                          <span
                            key={`r-${r.source}-${r.scope ?? idx}`}
                            title={r.reason}
                            className={`rounded border px-1.5 py-0.5 font-mono ${
                              r.source === 'delegation_risk'
                                ? 'border-amber-200 bg-amber-50 text-amber-800'
                                : 'border-rose-200 bg-rose-50 text-rose-800'
                            }`}
                          >
                            {r.source}
                            {r.scope ? `:${r.scope}` : ''}
                            {r.expires_at_ns ? ` · 至 ${formatNsTime(r.expires_at_ns)}` : ''}
                          </span>
                        ))}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-end gap-1.5 border-t border-slate-100 pt-2">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedAuditAgentId(agent.agent_id);
                          setActiveTab('audit');
                        }}
                        className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                      >
                        查看拦截
                      </button>
                      {hasAdminRestriction ? (
                        <button
                          type="button"
                          disabled={actionBusyAgentId === agent.agent_id}
                          onClick={() => setPendingAction({ kind: 'unquarantine', agent })}
                          className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100"
                        >
                          <ShieldCheck className="h-3 w-3" />
                          解除手动隔离
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={actionBusyAgentId === agent.agent_id}
                          onClick={() => setPendingAction({ kind: 'quarantine', agent })}
                          className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
                        >
                          <ShieldAlert className="h-3 w-3" />
                          隔离
                        </button>
                      )}
                      {hasDelegationRisk && (
                        <button
                          type="button"
                          disabled={actionBusyAgentId === agent.agent_id}
                          onClick={() => setPendingAction({ kind: 'reset_risk', agent })}
                          className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                        >
                          <RefreshCw className="h-3 w-3" />
                          重置风险分
                        </button>
                      )}
                      {taskTtlRestrictions.map((r) => (
                        <button
                          key={`close-${r.scope}`}
                          type="button"
                          disabled={actionBusyAgentId === agent.agent_id}
                          onClick={() =>
                            setPendingAction({ kind: 'close_task', agent, taskId: r.scope! })
                          }
                          className="inline-flex items-center gap-1 rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-800 hover:bg-indigo-100"
                        >
                          关闭任务 ({r.scope})
                        </button>
                      ))}
                    </div>
                  </div>
                  );
                })}
              </div>
            )}

            {activeTab === 'audit' && (
              <div className="space-y-2" data-testid="scoped-audit-list">
                {matchedAgents.length > 1 && (
                  <div className="flex items-center gap-2">
                    <label className="text-[11px] text-slate-500">Agent:</label>
                    <select
                      aria-label="筛选会话 Agent"
                      value={selectedAuditAgentId}
                      onChange={(e) => setSelectedAuditAgentId(e.target.value)}
                      className="rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px]"
                    >
                      <option value="">当前会话全部 Agent</option>
                      {matchedAgents.map((a) => (
                        <option key={agentListKey(a)} value={a.agent_id}>
                          {a.agent_id}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    data-testid="audit-filter-decision"
                    aria-label="筛选决策"
                    className="rounded border border-slate-200 bg-white px-2 py-1"
                    value={auditDecision}
                    onChange={(event) => setAuditDecision(event.target.value)}
                  >
                    <option value="">全部决策</option>
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                  </select>
                  <input
                    data-testid="audit-filter-action"
                    aria-label="筛选操作"
                    placeholder="操作"
                    className="min-w-0 rounded border border-slate-200 px-2 py-1"
                    value={auditAction}
                    onChange={(event) => setAuditAction(event.target.value)}
                  />
                  <input
                    data-testid="audit-filter-policy"
                    aria-label="筛选策略 ID"
                    placeholder="策略 ID"
                    className="min-w-0 rounded border border-slate-200 px-2 py-1"
                    value={auditPolicy}
                    onChange={(event) => setAuditPolicy(event.target.value)}
                  />
                  <span data-testid="audit-filtered-count">
                    {`${filteredAuditRecords.length} / ${selectedAuditRecords.length}`}
                  </span>
                  <button
                    type="button"
                    data-testid="audit-autoscroll-toggle"
                    aria-pressed={auditAutoScroll}
                    onClick={() => setAuditAutoScroll((active) => !active)}
                    className="rounded border border-slate-200 bg-white px-2 py-1 aria-pressed:bg-blue-50"
                  >
                    自动滚动
                  </button>
                </div>

                <div ref={auditAutoScroll ? auditListAnchor : null} aria-hidden="true" />
                {auditLoading && filteredAuditRecords.length === 0 ? (
                  <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-slate-400">
                    正在加载当前会话审计流…
                  </div>
                ) : filteredAuditRecords.length === 0 ? (
                  <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-slate-500">
                    {selectedAuditRecords.length === 0 ? '当前会话暂无策略决策审计记录' : '暂无符合筛选条件的审计记录'}
                  </div>
                ) : (
                  <div className="divide-y divide-slate-100 rounded-lg border border-slate-200 bg-white">
                    {filteredAuditRecords.map((rec) => {
                      const taints = rec.taints;
                      const confClasses =
                        taints?.conf_classes && taints.conf_classes.length > 0
                          ? taints.conf_classes
                          : (taints?.conf ?? []);
                      const integClasses =
                        taints?.integ_classes && taints.integ_classes.length > 0
                          ? taints.integ_classes
                          : (taints?.integ ?? []);
                      const payloadConf =
                        taints?.payload_conf_classes && taints.payload_conf_classes.length > 0
                          ? taints.payload_conf_classes
                          : (taints?.payload_conf ?? []);
                      const resTags = rec.resource_tags ?? [];

                      return (
                        <div
                          key={rec.audit_id}
                          data-testid={`audit-row-${rec.audit_id}`}
                          className="space-y-1 p-2.5 text-[11px]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <DecisionBadge decision={rec.decision} />
                              <span className="font-mono font-semibold text-slate-900">
                                {rec.action}
                              </span>
                            </div>
                            <span className="font-mono text-[10px] text-slate-400">
                              {formatNsTime(rec.ts_ns)}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-slate-600">
                            <span>{rec.agent_id}</span>
                            {rec.determining_policies.length > 0 && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-700">
                                {rec.determining_policies.join(', ')}
                              </span>
                            )}
                            {rec.model_hash && (
                              <span
                                className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-slate-500"
                                title={rec.model_hash}
                              >
                                model:{shortHash(rec.model_hash)}
                              </span>
                            )}
                          </div>
                          {(confClasses.length > 0 ||
                            integClasses.length > 0 ||
                            payloadConf.length > 0 ||
                            resTags.length > 0) && (
                            <div className="flex flex-wrap items-center gap-1 font-mono text-[10px]">
                              {confClasses.map((c) => (
                                <span
                                  key={`cc-${rec.audit_id}-${c}`}
                                  className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 text-purple-800"
                                >
                                  conf:{c}
                                </span>
                              ))}
                              {payloadConf.map((pc) => (
                                <span
                                  key={`pc-${rec.audit_id}-${pc}`}
                                  className="rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 text-rose-800"
                                >
                                  payload:{pc}
                                </span>
                              ))}
                              {integClasses.map((ic) => (
                                <span
                                  key={`ic-${rec.audit_id}-${ic}`}
                                  className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-amber-800"
                                >
                                  integ:{ic}
                                </span>
                              ))}
                              {resTags.map((tag) => (
                                <span
                                  key={`rt-${rec.audit_id}-${tag}`}
                                  className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 text-sky-800"
                                >
                                  res:{tag}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {activeTab === 'policy' && (
              <div className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
                {livePolicy ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                      <span className="font-semibold text-slate-800">
                        现役策略 gen-{livePolicy.generation}（{livePolicy.rule_count} 条规则）
                      </span>
                      {navigate && (
                        <button
                          type="button"
                          onClick={() => navigate('/grimsel')}
                          className="inline-flex items-center gap-1 text-blue-700 hover:underline"
                        >
                          在策略工作台编辑
                          <ExternalLink className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                    <pre className="max-h-72 overflow-auto rounded border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] leading-relaxed text-slate-800">
                      {livePolicy.source}
                    </pre>
                  </>
                ) : (
                  <div className="py-4 text-center text-slate-500">
                    暂未加载到现役策略内容
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </ErrorBoundary>
  );
}
