import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Search,
  Trash2,
  Plus,
  ExternalLink,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import { formatBytes, formatNsTime, formatRelativeNs } from '../../lib/format';
import type {
  AgentAsset,
  CreateTokenResponse,
  GroupSummary,
  ScopedTokenInfo,
  TokenLifecycleStatus,
} from '../../types/api';
import { CopyButton } from '../common/CopyButton';
import { Drawer, Modal } from '../common/Drawer';
import { RiskBadge } from '../common/StatusBadge';

function computeEgressBudget(g: GroupSummary): {
  enabled: boolean;
  used: number;
  reserved: number;
  max: number;
  pct: number;
} {
  if (g.egress_budget_max_bytes === undefined || g.egress_budget_max_bytes === null) {
    return { enabled: false, used: 0, reserved: 0, max: 0, pct: 0 };
  }
  const max = g.egress_budget_max_bytes;
  const used = g.egress_budget_used_bytes ?? 0;
  const reserved = g.egress_budget_reserved_bytes ?? 0;
  const pct = max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 0;
  return { enabled: true, used, reserved, max, pct };
}

function TokenStatusPill({ status }: { status: TokenLifecycleStatus }) {
  if (status === 'active') {
    return (
      <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700">
        active
      </span>
    );
  }
  if (status === 'expired') {
    return (
      <span className="rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800">
        expired
      </span>
    );
  }
  return (
    <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500">
      revoked
    </span>
  );
}

export function AgentsView({
  client,
  hostConversationId,
  onInspectAgentDenies,
}: {
  client: GrimselApiClient;
  hostConversationId?: string;
  onInspectAgentDenies: (agentId: string) => void;
}) {
  const [agents, setAgents] = useState<AgentAsset[]>([]);
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [groupFilter, setGroupFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState<'' | 'online' | 'offline'>('');
  const [convFilter, setConvFilter] = useState(hostConversationId || '');
  const [searchText, setSearchText] = useState('');

  // Quarantine / Reset modal
  const [actionAgent, setActionAgent] = useState<AgentAsset | null>(null);
  const [actionType, setActionType] = useState<'quarantine' | 'reset'>('quarantine');
  const [quarantineReason, setQuarantineReason] = useState('');
  const [submittingAction, setSubmittingAction] = useState(false);

  // Token drawer
  const [tokenDrawerOpen, setTokenDrawerOpen] = useState(false);
  const [tokens, setTokens] = useState<ScopedTokenInfo[]>([]);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokenForm, setTokenForm] = useState({
    agent_id: '',
    group_id: 'team-dev',
    ambient: true,
    ttl_secs: '86400',
    note: '',
  });
  const [createdToken, setCreatedToken] = useState<CreateTokenResponse | null>(null);
  const [tokenError, setTokenError] = useState<string | null>(null);

  useEffect(() => {
    if (hostConversationId !== undefined) {
      setConvFilter(hostConversationId);
    }
  }, [hostConversationId]);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [agentList, groupList] = await Promise.all([
        client.listAgents({
          group_id: groupFilter || undefined,
          status: statusFilter || undefined,
        }),
        client.listGroups(),
      ]);
      setAgents(agentList);
      setGroups(groupList);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [client, groupFilter, statusFilter]);

  useEffect(() => {
    void loadData();
    const timer = setInterval(() => void loadData(), 15000);
    return () => clearInterval(timer);
  }, [loadData]);

  const groupMap = useMemo(() => {
    const m = new Map<string, GroupSummary>();
    for (const g of groups) m.set(g.group_id, g);
    return m;
  }, [groups]);

  const filteredAgents = useMemo(() => {
    return agents.filter((a) => {
      if (convFilter.trim() && !(a.conversation_id || '').includes(convFilter.trim())) {
        return false;
      }
      if (searchText.trim()) {
        const q = searchText.trim().toLowerCase();
        const hay = `${a.agent_id} ${a.group_id} ${a.host || ''} ${a.workload || ''} ${a.conversation_id || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [agents, convFilter, searchText]);

  const openTokenDrawer = async () => {
    setTokenDrawerOpen(true);
    setCreatedToken(null);
    setTokenError(null);
    setTokensLoading(true);
    try {
      const list = await client.listTokens();
      setTokens(list);
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : String(err));
    } finally {
      setTokensLoading(false);
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenForm.agent_id.trim() || !tokenForm.group_id.trim()) {
      setTokenError('agent_id 与 group_id 为必填项。');
      return;
    }
    setTokenError(null);
    const ttlTrimmed = tokenForm.ttl_secs.trim();
    const ttlParsed = ttlTrimmed ? Number(ttlTrimmed) : null;
    if (ttlParsed !== null && (!Number.isFinite(ttlParsed) || ttlParsed <= 0)) {
      setTokenError('TTL 须为正整数秒，或留空表示永不过期。');
      return;
    }

    try {
      const res = await client.createToken({
        agent_id: tokenForm.agent_id.trim(),
        group_id: tokenForm.group_id.trim(),
        ambient: tokenForm.ambient,
        ttl_secs: ttlParsed,
        note: tokenForm.note.trim() || undefined,
      });
      setCreatedToken(res);
      const list = await client.listTokens();
      setTokens(list);
      setTokenForm((prev) => ({ ...prev, agent_id: '', note: '' }));
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRevokeToken = async (tokenId: string) => {
    setTokenError(null);
    try {
      await client.revokeToken(tokenId);
      const list = await client.listTokens();
      setTokens(list);
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmAgentAction = async () => {
    if (!actionAgent) return;
    setSubmittingAction(true);
    try {
      if (actionType === 'quarantine') {
        await client.quarantineAgent(
          actionAgent.agent_id,
          quarantineReason.trim() || 'Console manual containment',
        );
      } else {
        await client.resetAgentRisk(actionAgent.agent_id);
      }
      setActionAgent(null);
      setQuarantineReason('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmittingAction(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Group overview cards with accurate egress budget fields */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {groups.map((g) => {
          const budget = computeEgressBudget(g);
          const eventPct =
            g.max_retained_events > 0
              ? Math.min(100, Math.round((g.retained_events / g.max_retained_events) * 100))
              : 0;
          return (
            <div
              key={g.group_id}
              onClick={() => setGroupFilter((prev) => (prev === g.group_id ? '' : g.group_id))}
              className={`cursor-pointer rounded-lg border bg-white p-3.5 transition ${
                groupFilter === g.group_id
                  ? 'border-blue-500 ring-1 ring-blue-500/30'
                  : 'border-slate-200 hover:border-slate-300'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-sm font-semibold text-slate-900">{g.group_id}</span>
                <span className="text-xs text-slate-500">
                  在线/注册: <strong className="text-slate-800">{g.online_agents}</strong> / {g.active_agents}
                </span>
              </div>
              <div className="mt-2.5 space-y-2 text-xs">
                <div>
                  <div className="flex justify-between text-slate-600">
                    <span>硬出站字节预算</span>
                    {budget.enabled ? (
                      <span className="font-mono">
                        {formatBytes(budget.used)} / {formatBytes(budget.max)} ({budget.pct}%)
                      </span>
                    ) : (
                      <span className="text-slate-400">未启用配额</span>
                    )}
                  </div>
                  {budget.enabled ? (
                    <>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                        <div
                          className={`h-full rounded-full ${
                            budget.pct >= 85
                              ? 'bg-rose-500'
                              : budget.pct >= 65
                                ? 'bg-amber-500'
                                : 'bg-blue-600'
                          }`}
                          style={{ width: `${budget.pct}%` }}
                        />
                      </div>
                      {budget.reserved > 0 && (
                        <div className="mt-0.5 text-[10px] text-slate-400">
                          在途预留: {formatBytes(budget.reserved)}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="mt-1 h-1.5 w-full rounded-full bg-slate-100" />
                  )}
                </div>
                <div className="flex justify-between text-[11px] text-slate-500">
                  <span>
                    保留事件: {g.retained_events} / {g.max_retained_events} ({eventPct}%)
                  </span>
                  <span>占用: {formatBytes(g.retained_bytes)}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Filter & Actions toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder="搜索 Agent / Host / Workload..."
              className="w-56 rounded border border-slate-200 py-1.5 pl-8 pr-2.5 text-xs focus:border-blue-500 focus:outline-none"
            />
          </div>
          <input
            type="text"
            value={convFilter}
            onChange={(e) => setConvFilter(e.target.value)}
            placeholder="conversation_id 筛选"
            className="w-40 rounded border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-500 focus:outline-none"
          />
          <select
            aria-label="按分组筛选"
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            className="rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-500 focus:outline-none"
          >
            <option value="">全部分组</option>
            {groups.map((g) => (
              <option key={g.group_id} value={g.group_id}>
                {g.group_id}
              </option>
            ))}
          </select>
          <select
            aria-label="按状态筛选"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as '' | 'online' | 'offline')}
            className="rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-500 focus:outline-none"
          >
            <option value="">全部状态</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
          </select>
          {(groupFilter || statusFilter || convFilter || searchText) && (
            <button
              type="button"
              onClick={() => {
                setGroupFilter('');
                setStatusFilter('');
                setConvFilter('');
                setSearchText('');
              }}
              className="text-xs text-blue-600 hover:underline"
            >
              重置筛选
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void openTokenDrawer()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Token 管理
          </button>
          <button
            type="button"
            onClick={() => void loadData()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          获取受控 Agent 失败：{error}
        </div>
      )}

      {/* Agents Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
          <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th className="px-3.5 py-2.5">Agent / 接入端</th>
              <th className="px-3 py-2.5">分组 &amp; 预算</th>
              <th className="px-3 py-2.5">会话 &amp; 工作负载</th>
              <th className="px-3 py-2.5">状态 / 心跳</th>
              <th className="px-3 py-2.5">策略版本</th>
              <th className="px-3 py-2.5">实时污点 (Conf / Integ)</th>
              <th className="px-3 py-2.5">风险 &amp; Deny</th>
              <th className="px-3.5 py-2.5 text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filteredAgents.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                  {loading ? '正在加载受控 Agent...' : '无匹配的受控 Agent 记录'}
                </td>
              </tr>
            ) : (
              filteredAgents.map((agent) => {
                const grp = groupMap.get(agent.group_id);
                const budget = grp ? computeEgressBudget(grp) : null;
                return (
                  <tr key={agent.agent_id} className="hover:bg-slate-50/70">
                    <td className="px-3.5 py-3">
                      <div className="font-mono font-semibold text-slate-900">{agent.agent_id}</div>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-slate-500">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700">
                          {agent.mode}
                        </span>
                        {agent.host && <span>{agent.host}</span>}
                        {agent.pid && <span>PID:{agent.pid}</span>}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono text-slate-800">{agent.group_id}</div>
                      {budget && budget.enabled ? (
                        <div className="mt-1 w-28">
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                            <div
                              className={`h-full ${
                                budget.pct >= 85
                                  ? 'bg-rose-500'
                                  : budget.pct >= 65
                                    ? 'bg-amber-500'
                                    : 'bg-blue-600'
                              }`}
                              style={{ width: `${budget.pct}%` }}
                            />
                          </div>
                          <div className="mt-0.5 text-[10px] text-slate-400">出站 {budget.pct}%</div>
                        </div>
                      ) : (
                        <div className="mt-0.5 text-[10px] text-slate-400">未启用配额</div>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-mono text-slate-700">
                        {agent.conversation_id || <span className="text-slate-400">-</span>}
                      </div>
                      {agent.workload && (
                        <span className="mt-0.5 inline-block rounded bg-indigo-50 px-1.5 py-0.5 text-[11px] text-indigo-700">
                          {agent.workload}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`h-2 w-2 rounded-full ${
                            agent.status === 'online' ? 'bg-emerald-500' : 'bg-slate-300'
                          }`}
                        />
                        <span
                          className={
                            agent.status === 'online'
                              ? 'font-medium text-emerald-700'
                              : 'text-slate-500'
                          }
                        >
                          {agent.status}
                        </span>
                      </div>
                      <div
                        className="mt-0.5 text-[11px] text-slate-400"
                        title={formatNsTime(agent.last_seen_ns)}
                      >
                        {formatRelativeNs(agent.last_seen_ns)}
                      </div>
                    </td>
                    <td className="px-3 py-3 font-mono text-slate-700">
                      gen-{agent.policy_generation}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex max-w-[200px] flex-wrap gap-1">
                        {agent.taints.conf.map((c) => (
                          <span
                            key={`c-${c}`}
                            className="rounded border border-purple-200 bg-purple-50 px-1.5 py-0.5 font-mono text-[10px] text-purple-800"
                          >
                            C:{c}
                          </span>
                        ))}
                        {agent.taints.integ.map((i) => (
                          <span
                            key={`i-${i}`}
                            className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-800"
                          >
                            I:{i}
                          </span>
                        ))}
                        {agent.taints.conf.length === 0 && agent.taints.integ.length === 0 && (
                          <span className="text-[11px] text-slate-400">Clean</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-col items-start gap-1">
                        <RiskBadge risk={agent.risk} quarantined={agent.quarantined} />
                        <span className="text-[11px] text-slate-500">
                          拦截:{' '}
                          <strong className={agent.deny_count > 0 ? 'text-rose-700' : ''}>
                            {agent.deny_count}
                          </strong>
                        </span>
                      </div>
                    </td>
                    <td className="px-3.5 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onInspectAgentDenies(agent.agent_id)}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <ExternalLink className="h-3 w-3" />
                          查看拦截
                        </button>
                        {agent.quarantined ? (
                          <button
                            type="button"
                            onClick={() => {
                              setActionAgent(agent);
                              setActionType('reset');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100"
                          >
                            <ShieldCheck className="h-3 w-3" />
                            解封
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setActionAgent(agent);
                              setActionType('quarantine');
                              setQuarantineReason('');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
                          >
                            <ShieldAlert className="h-3 w-3" />
                            隔离
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Quarantine / Reset Confirmation Modal */}
      <Modal
        open={Boolean(actionAgent)}
        title={
          actionType === 'quarantine'
            ? `确认隔离 Agent: ${actionAgent?.agent_id}`
            : `确认解封并重置风险态: ${actionAgent?.agent_id}`
        }
        onClose={() => setActionAgent(null)}
      >
        {actionAgent && (
          <div className="space-y-4 text-xs text-slate-700">
            {actionType === 'quarantine' ? (
              <>
                <p>
                  隔离操作将调用{' '}
                  <code className="rounded bg-slate-100 px-1">
                    POST /v1/agent/{actionAgent.agent_id}/quarantine
                  </code>
                  ，将该 Agent 置为最高风险态并持久化，下游委托链将同步冻结。
                </p>
                <div>
                  <label className="mb-1 block font-medium text-slate-800">隔离原因</label>
                  <input
                    type="text"
                    value={quarantineReason}
                    onChange={(e) => setQuarantineReason(e.target.value)}
                    placeholder="例如：检测到读取 .env 后尝试未授权外发"
                    className="w-full rounded border border-slate-300 px-3 py-2 text-xs focus:border-rose-500 focus:outline-none"
                  />
                </div>
              </>
            ) : (
              <p>
                解封操作将调用{' '}
                <code className="rounded bg-slate-100 px-1">
                  POST /v1/agent/{actionAgent.agent_id}/risk/reset
                </code>
                ，清除隔离标记并将该 Agent 风险等级归零。确认已完成异常排查？
              </p>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setActionAgent(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={submittingAction}
                onClick={() => void handleConfirmAgentAction()}
                className={`rounded px-3 py-1.5 text-xs font-semibold text-white ${
                  actionType === 'quarantine'
                    ? 'bg-rose-600 hover:bg-rose-700'
                    : 'bg-emerald-600 hover:bg-emerald-700'
                }`}
              >
                {submittingAction ? '提交中...' : actionType === 'quarantine' ? '确认隔离' : '确认解封'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* ScopedToken Management Drawer */}
      <Drawer
        open={tokenDrawerOpen}
        title="动态 ScopedToken 管理"
        subtitle="POST / GET / DELETE /v1/tokens — 明文仅签发时返回一次，服务端仅保存 SHA-256 哈希"
        onClose={() => setTokenDrawerOpen(false)}
      >
        <div className="space-y-5">
          <form
            onSubmit={(e) => void handleCreateToken(e)}
            className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
          >
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
              <Plus className="h-3.5 w-3.5" />
              签发新 ScopedToken
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-600">Agent ID</label>
                <input
                  type="text"
                  required
                  value={tokenForm.agent_id}
                  onChange={(e) => setTokenForm({ ...tokenForm, agent_id: e.target.value })}
                  placeholder="oh-agent-gamma-09"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-600">Group ID</label>
                <input
                  type="text"
                  required
                  value={tokenForm.group_id}
                  onChange={(e) => setTokenForm({ ...tokenForm, group_id: e.target.value })}
                  placeholder="team-dev"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-600">TTL (秒，留空为永不过期)</label>
                <input
                  type="number"
                  min={60}
                  value={tokenForm.ttl_secs}
                  onChange={(e) => setTokenForm({ ...tokenForm, ttl_secs: e.target.value })}
                  placeholder="留空永不过期"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-600">备注 Note</label>
                <input
                  type="text"
                  value={tokenForm.note}
                  onChange={(e) => setTokenForm({ ...tokenForm, note: e.target.value })}
                  placeholder="openhands-conv-88"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                />
              </div>
            </div>

            <label className="flex items-start gap-2 rounded border border-slate-200 bg-white p-2.5 text-xs">
              <input
                type="checkbox"
                checked={!tokenForm.ambient}
                onChange={(e) => setTokenForm({ ...tokenForm, ambient: !e.target.checked })}
                className="mt-0.5"
              />
              <span>
                <strong className="text-slate-800">禁用 Ambient 权限（ambient = false）</strong>
                <span className="block text-[11px] text-slate-500">
                  适用于高权限服务型 Agent：必须携带上游有效委托凭证方可执行受控动作，阻断空委托直接调用。
                </span>
              </span>
            </label>

            {tokenError && (
              <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                {tokenError}
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
              >
                签发 Token
              </button>
            </div>
          </form>

          {createdToken && (
            <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-4 text-xs">
              <div className="flex items-center justify-between">
                <strong className="text-emerald-900">新 Token 已签发（仅展示一次，请立即保存）</strong>
                <CopyButton text={createdToken.token} label="复制明文 Token" />
              </div>
              <pre className="mt-2 overflow-x-auto rounded border border-emerald-200 bg-white p-2.5 font-mono text-xs text-emerald-950">
                {createdToken.token}
              </pre>
              <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-emerald-800">
                <span>ID: {createdToken.token_id}</span>
                <span>Agent: {createdToken.agent_id}</span>
                <span>ambient={String(createdToken.ambient)}</span>
                <span>
                  过期: {createdToken.expires_at_ns ? formatNsTime(createdToken.expires_at_ns) : '永不过期'}
                </span>
              </div>
            </div>
          )}

          <div>
            <h4 className="mb-2 text-xs font-semibold text-slate-700">已签发动态 Token 列表</h4>
            {tokensLoading ? (
              <div className="py-6 text-center text-xs text-slate-500">加载中...</div>
            ) : (
              <div className="divide-y divide-slate-200 rounded-lg border border-slate-200">
                {tokens.map((tok) => (
                  <div key={tok.token_id} className="flex items-center justify-between p-3 text-xs">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-slate-900">{tok.token_id}</span>
                        <TokenStatusPill status={tok.status} />
                        {!tok.ambient && (
                          <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] text-indigo-800">
                            ambient=false
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-[11px] text-slate-600">
                        {tok.agent_id} @ {tok.group_id}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        过期: {tok.expires_at_ns ? formatNsTime(tok.expires_at_ns) : '永不过期'}{' '}
                        {tok.note ? `· ${tok.note}` : ''}
                      </div>
                    </div>
                    {tok.status === 'active' && (
                      <button
                        type="button"
                        onClick={() => void handleRevokeToken(tok.token_id)}
                        className="ml-3 inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                      >
                        <Trash2 className="h-3 w-3" />
                        吊销
                      </button>
                    )}
                  </div>
                ))}
                {tokens.length === 0 && (
                  <div className="p-4 text-center text-xs text-slate-400">暂无动态 Token</div>
                )}
              </div>
            )}
          </div>
        </div>
      </Drawer>
    </div>
  );
}
