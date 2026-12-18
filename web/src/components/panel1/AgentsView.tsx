import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Clock,
  ExternalLink,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCog,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import { formatBytes, formatNsTime, formatRelativeNs } from '../../lib/format';
import {
  GrimselApiError,
  type AgentAsset,
  type AgentKeyInfo,
  type AgentRegistryEntry,
  type AgentRestriction,
  type AgentRolesResponse,
  type CreateKeyResponse,
  type GroupSummary,
  type IssueDelegationResponse,
  type KeyLifecycleStatus,
  type RoleSummary,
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

function KeyStatusPill({ status }: { status: KeyLifecycleStatus }) {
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

const RESTRICTION_META: Record<
  AgentRestriction['source'],
  { label: string; cls: string }
> = {
  admin: {
    label: '管理员隔离',
    cls: 'border-rose-300 bg-rose-100 text-rose-900 font-semibold',
  },
  task_ttl: {
    label: '任务超期',
    cls: 'border-amber-300 bg-amber-100 text-amber-900 font-medium',
  },
  delegation_risk: {
    label: '委托风险',
    cls: 'border-orange-300 bg-orange-50 text-orange-900 font-medium',
  },
};

function RestrictionBadge({ restriction }: { restriction: AgentRestriction }) {
  const meta = RESTRICTION_META[restriction.source];
  const expiresFormatted = restriction.expires_at_ns
    ? formatNsTime(restriction.expires_at_ns)
    : null;
  return (
    <span
      data-restriction-source={restriction.source}
      title={`${restriction.reason}${restriction.scope ? ` (${restriction.scope})` : ''}${expiresFormatted ? ` · 过期: ${expiresFormatted}` : ''}`}
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${meta.cls}`}
    >
      {meta.label}
      {restriction.scope && (
        <span className="font-mono opacity-80">:{restriction.scope}</span>
      )}
      {expiresFormatted && (
        <span className="font-mono opacity-75">· 至 {expiresFormatted}</span>
      )}
    </span>
  );
}

type AgentControlAction = 'quarantine' | 'unquarantine' | 'reset_risk' | 'close_task';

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
  const [registryAgents, setRegistryAgents] = useState<AgentRegistryEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  // Filters
  const [groupFilter, setGroupFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState<'' | 'online' | 'offline'>('');
  const [convFilter, setConvFilter] = useState(hostConversationId || '');
  const [searchText, setSearchText] = useState('');

  // Structured 3-way control modal (quarantine / unquarantine / reset_risk / close_task)
  const [actionAgent, setActionAgent] = useState<AgentAsset | null>(null);
  const [actionType, setActionType] = useState<AgentControlAction>('quarantine');
  const [quarantineReason, setQuarantineReason] = useState('');
  const [closeTaskIdInput, setCloseTaskIdInput] = useState('');
  const [submittingAction, setSubmittingAction] = useState(false);

  // Agent Key & Delegation Permit drawer
  const [keyDrawerOpen, setKeyDrawerOpen] = useState(false);
  const [keyDrawerTab, setKeyDrawerTab] = useState<'keys' | 'permit'>('keys');
  const [keys, setKeys] = useState<AgentKeyInfo[]>([]);
  const [keysLoading, setKeysLoading] = useState(false);
  const [availableRoles, setAvailableRoles] = useState<RoleSummary[]>([]);
  const [keyForm, setKeyForm] = useState({
    agent_id: '',
    workspace_id: 'team-dev',
    require_delegation: false,
    ttl_secs: '86400',
    note: '',
    roles: [] as string[],
  });
  const [createdKey, setCreatedKey] = useState<CreateKeyResponse | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);

  // Delegation Permit issuance form
  const [permitForm, setPermitForm] = useState({
    origin: 'user:admin',
    task_id: 'task-deleg-01',
    to_agent: 'svc-deploy-bot',
    to_group: 'prod-release',
    scopes: 'fs:read, http:request',
    max_hops: 2,
    ttl_secs: 900,
    redelegate: false,
    cross_group_allowed: false,
  });
  const [issuedPermit, setIssuedPermit] = useState<IssueDelegationResponse | null>(null);
  const [permitError, setPermitError] = useState<string | null>(null);

  // Quick role assignment modal
  const [roleAssignAgent, setRoleAssignAgent] = useState<AgentAsset | null>(null);
  const [roleAssignScope, setRoleAssignScope] = useState<'global' | 'workspace'>('global');
  const [roleAssignDetail, setRoleAssignDetail] = useState<AgentRolesResponse | null>(null);
  const [roleAssignSelected, setRoleAssignSelected] = useState<string[]>([]);
  const [roleAssignLoading, setRoleAssignLoading] = useState(false);
  const [roleAssignSaving, setRoleAssignSaving] = useState(false);
  const [roleAssignError, setRoleAssignError] = useState<string | null>(null);

  useEffect(() => {
    if (hostConversationId !== undefined) {
      setConvFilter(hostConversationId);
    }
  }, [hostConversationId]);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [agentList, groupList, regRes] = await Promise.all([
        client.listAgents({
          group_id: groupFilter || undefined,
          status: statusFilter || undefined,
        }),
        client.listGroups(),
        client.getRegistry().catch(() => null),
      ]);
      setAgents(agentList);
      setGroups(groupList);
      if (regRes) {
        setRegistryAgents(regRes.registry.agents);
      }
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

  const registryAgentMap = useMemo(() => {
    const m = new Map<string, AgentRegistryEntry>();
    for (const entry of registryAgents) {
      m.set(entry.id, entry);
    }
    return m;
  }, [registryAgents]);

  const filteredAgents = useMemo(() => {
    return agents.filter((a) => {
      if (convFilter.trim() && !(a.conversation_id || '').includes(convFilter.trim())) {
        return false;
      }
      if (searchText.trim()) {
        const q = searchText.trim().toLowerCase();
        const hay =
          `${a.agent_id} ${a.workspace_id || a.group_id} ${a.host || ''} ${a.workload || ''} ${a.conversation_id || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [agents, convFilter, searchText]);

  const openRoleAssignModal = async (agent: AgentAsset) => {
    setRoleAssignAgent(agent);
    setRoleAssignScope('workspace');
    setRoleAssignError(null);
    setRoleAssignLoading(true);
    try {
      const [rolesRes, agentRoles] = await Promise.all([
        client.listRegistryRoles().catch(() => client.listRoles()),
        client.getAgentRoles(agent.agent_id),
      ]);
      setAvailableRoles(rolesRes.roles);
      setRoleAssignDetail(agentRoles);
      const ws = agent.workspace_id || agent.group_id;
      const wsRoles = agentRoles.workspace_roles[ws];
      if (wsRoles && wsRoles.length > 0) {
        setRoleAssignScope('workspace');
        setRoleAssignSelected([...wsRoles]);
      } else {
        setRoleAssignScope('global');
        setRoleAssignSelected([...agentRoles.global_roles]);
      }
    } catch (err) {
      if (err instanceof GrimselApiError && (err.status === 404 || err.status === 405)) {
        setRoleAssignError('当前后端尚未启用角色管理接口。');
      } else {
        setRoleAssignError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setRoleAssignLoading(false);
    }
  };

  const handleRoleAssignScopeChange = (nextScope: 'global' | 'workspace') => {
    setRoleAssignScope(nextScope);
    if (!roleAssignDetail || !roleAssignAgent) return;
    if (nextScope === 'global') {
      setRoleAssignSelected([...roleAssignDetail.global_roles]);
    } else {
      const ws = roleAssignAgent.workspace_id || roleAssignAgent.group_id;
      setRoleAssignSelected([...(roleAssignDetail.workspace_roles[ws] || [])]);
    }
  };

  const handleSaveRoleAssign = async () => {
    if (!roleAssignAgent) return;
    setRoleAssignSaving(true);
    setRoleAssignError(null);
    try {
      const ws = roleAssignAgent.workspace_id || roleAssignAgent.group_id;
      await client.setAgentRoles(roleAssignAgent.agent_id, {
        roles: roleAssignSelected,
        group_id: roleAssignScope === 'workspace' ? ws : null,
      });
      setRoleAssignAgent(null);
      await loadData();
    } catch (err) {
      setRoleAssignError(err instanceof Error ? err.message : String(err));
    } finally {
      setRoleAssignSaving(false);
    }
  };

  const openKeyDrawer = async (initialTab: 'keys' | 'permit' = 'keys') => {
    setKeyDrawerOpen(true);
    setKeyDrawerTab(initialTab);
    setCreatedKey(null);
    setKeyError(null);
    setIssuedPermit(null);
    setPermitError(null);
    setKeysLoading(true);
    try {
      const [list, rolesRes] = await Promise.all([
        client.listKeys(),
        client
          .listRegistryRoles()
          .catch(() => client.listRoles())
          .catch(() => ({ roles: [] as RoleSummary[], bindings: [] })),
      ]);
      setKeys(list);
      setAvailableRoles(rolesRes.roles);
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeysLoading(false);
    }
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyForm.agent_id.trim() || !keyForm.workspace_id.trim()) {
      setKeyError('主体 ID (agent_id) 与工作区 ID (workspace_id) 为必填项。');
      return;
    }
    setKeyError(null);
    const ttlTrimmed = keyForm.ttl_secs.trim();
    const ttlParsed = ttlTrimmed ? Number(ttlTrimmed) : null;
    if (ttlParsed !== null && (!Number.isFinite(ttlParsed) || ttlParsed <= 0)) {
      setKeyError('有效期须为正整数秒，或留空表示永不过期。');
      return;
    }

    try {
      const res = await client.createKey({
        agent_id: keyForm.agent_id.trim(),
        workspace_id: keyForm.workspace_id.trim(),
        require_delegation: keyForm.require_delegation,
        ttl_secs: ttlParsed,
        note: keyForm.note.trim() || undefined,
        roles: keyForm.roles.length > 0 ? keyForm.roles : undefined,
      });
      setCreatedKey(res);
      const list = await client.listKeys();
      setKeys(list);
      setKeyForm((prev) => ({ ...prev, agent_id: '', note: '', roles: [] }));
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRevokeKey = async (keyId: string) => {
    setKeyError(null);
    try {
      await client.revokeKey(keyId);
      const list = await client.listKeys();
      setKeys(list);
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleIssuePermit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPermitError(null);
    const scopes = permitForm.scopes
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (!permitForm.task_id.trim() || !permitForm.to_agent.trim() || scopes.length === 0) {
      setPermitError('task_id、目标主体与至少一条 scope 表达式为必填项。');
      return;
    }
    try {
      const res = await client.issueDelegationPermit({
        origin: permitForm.origin.trim() || 'user:admin',
        task_id: permitForm.task_id.trim(),
        to_agent: permitForm.to_agent.trim(),
        to_group: permitForm.to_group.trim() || 'default',
        scopes,
        max_hops: Number(permitForm.max_hops) || 2,
        max_fanout: 4,
        max_total: 16,
        ttl_secs: Number(permitForm.ttl_secs) || 900,
        redelegate: permitForm.redelegate,
        cross_group_allowed: permitForm.cross_group_allowed,
      });
      setIssuedPermit(res);
    } catch (err) {
      setPermitError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmAgentAction = async () => {
    if (!actionAgent) return;
    setSubmittingAction(true);
    setActionBanner(null);
    try {
      if (actionType === 'quarantine') {
        await client.quarantineAgent(
          actionAgent.agent_id,
          quarantineReason.trim() || '控制台管理员手动隔离',
        );
        setActionBanner(`已对主体 ${actionAgent.agent_id} 施加手动隔离。`);
      } else if (actionType === 'unquarantine') {
        const res = await client.unquarantineAgent(actionAgent.agent_id);
        setActionBanner(
          `已解除主体 ${actionAgent.agent_id} 的手动隔离（当前风险分 ${res.risk}，${res.quarantined ? '仍存在其他限制' : '无隔离限制'}）。`,
        );
      } else if (actionType === 'reset_risk') {
        const res = await client.resetAgentRisk(actionAgent.agent_id);
        setActionBanner(
          `已将主体 ${actionAgent.agent_id} 的委托风险分从 ${res.previous_risk} 重置为 ${res.risk}${res.quarantined ? '（手动隔离或任务超期状态保持不变）' : ''}。`,
        );
      } else if (actionType === 'close_task') {
        const tid = closeTaskIdInput.trim();
        if (!tid) {
          setError('请填写要关闭的超期 task_id。');
          setSubmittingAction(false);
          return;
        }
        await client.closeTask(tid);
        setActionBanner(`已关闭超期任务 ${tid}，对应任务超期限制已解除。`);
      }
      setActionAgent(null);
      setQuarantineReason('');
      setCloseTaskIdInput('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmittingAction(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Workspace overview cards with accurate egress budget fields */}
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
                <span className="font-mono text-sm font-semibold text-slate-900">
                  {g.group_id}
                </span>
                <span className="text-xs text-slate-500">
                  在线/注册: <strong className="text-slate-800">{g.online_agents}</strong> /{' '}
                  {g.active_agents}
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
            aria-label="按工作区筛选"
            value={groupFilter}
            onChange={(e) => setGroupFilter(e.target.value)}
            className="rounded border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-500 focus:outline-none"
          >
            <option value="">全部工作区</option>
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
            onClick={() => void openKeyDrawer('keys')}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <KeyRound className="h-3.5 w-3.5" />
            主体密钥管理
          </button>
          <button
            type="button"
            onClick={() => void openKeyDrawer('permit')}
            className="inline-flex items-center gap-1.5 rounded border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-xs font-medium text-indigo-800 hover:bg-indigo-100"
          >
            <ScrollText className="h-3.5 w-3.5" />
            签发任务委托单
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

      {actionBanner && (
        <div className="flex items-center justify-between rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2 text-xs text-emerald-900">
          <span>{actionBanner}</span>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            className="text-[11px] underline"
          >
            关闭
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          操作或获取受控 Agent 失败：{error}
        </div>
      )}

      {/* Agents Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
        <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
          <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            <tr>
              <th className="px-3.5 py-2.5">Agent / 实例</th>
              <th className="px-3 py-2.5">工作区成员 &amp; 预算</th>
              <th className="px-3 py-2.5">生效角色</th>
              <th className="px-3 py-2.5">状态 / 心跳</th>
              <th className="px-3 py-2.5">实时污点 (Conf / Integ)</th>
              <th className="px-3 py-2.5">风险与结构化限制</th>
              <th className="px-3.5 py-2.5 text-right">独立风控处置</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filteredAgents.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  {loading ? '正在加载受控 Agent...' : '无匹配的受控 Agent 记录'}
                </td>
              </tr>
            ) : (
              filteredAgents.map((agent) => {
                const wsId = agent.workspace_id || agent.group_id;
                const grp = groupMap.get(wsId);
                const budget = grp ? computeEgressBudget(grp) : null;
                const regEntry = registryAgentMap.get(agent.agent_id);
                const multiWsEntries = regEntry?.workspaces
                  ? Object.entries(regEntry.workspaces)
                  : [];

                const hasRestrictionsField = agent.restrictions_present !== false;
                const hasAdminRestriction = hasRestrictionsField
                  ? agent.restrictions.some((r) => r.source === 'admin')
                  : agent.quarantined;
                const taskTtlRestrictions = agent.restrictions.filter(
                  (r) => r.source === 'task_ttl',
                );
                const hasDelegationRisk = hasRestrictionsField
                  ? agent.restrictions.some((r) => r.source === 'delegation_risk')
                  : agent.risk > 0;

                return (
                  <tr
                    key={`${agent.agent_id}@${wsId}:${agent.instance_id ?? ''}`}
                    className="hover:bg-slate-50/70"
                  >
                    <td className="px-3.5 py-3">
                      <div className="font-mono font-semibold text-slate-900">{agent.agent_id}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700">
                          {agent.mode}
                        </span>
                        {agent.host && <span>{agent.host}</span>}
                        {agent.workload && (
                          <span className="rounded bg-indigo-50 px-1.5 py-0.2 text-[10px] text-indigo-700">
                            {agent.workload}
                          </span>
                        )}
                      </div>
                      {agent.conversation_id && (
                        <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                          conv: {agent.conversation_id}
                        </div>
                      )}
                    </td>

                    <td className="px-3 py-3">
                      <div className="font-mono font-medium text-slate-800">{wsId}</div>
                      {multiWsEntries.length > 1 && (
                        <div
                          className="mt-1 flex flex-wrap gap-1"
                          data-testid={`multi-workspace-${agent.agent_id}`}
                        >
                          {multiWsEntries.map(([ws, rs]) => (
                            <span
                              key={ws}
                              className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.2 font-mono text-[10px] text-sky-800"
                            >
                              {ws}:{rs.join(',') || '-'}
                            </span>
                          ))}
                        </div>
                      )}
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
                      <div className="flex max-w-[150px] flex-wrap items-center gap-1">
                        {agent.roles && agent.roles.length > 0 ? (
                          agent.roles.map((r) => (
                            <span
                              key={r}
                              className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-indigo-800"
                            >
                              {r}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-slate-400">无角色</span>
                        )}
                      </div>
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
                        {formatRelativeNs(agent.last_seen_ns)} · gen-{agent.policy_generation}
                      </div>
                    </td>

                    <td className="px-3 py-3">
                      <div className="flex max-w-[180px] flex-wrap gap-1">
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
                        <div className="flex items-center gap-1.5">
                          <RiskBadge risk={agent.risk} quarantined={agent.quarantined} />
                          <span className="text-[11px] text-slate-500">
                            拦截:{' '}
                            <strong className={agent.deny_count > 0 ? 'text-rose-700' : ''}>
                              {agent.deny_count}
                            </strong>
                          </span>
                        </div>
                        {agent.restrictions.length > 0 && (
                          <div className="flex max-w-[220px] flex-wrap gap-1">
                            {agent.restrictions.map((r, idx) => (
                              <RestrictionBadge key={`${r.source}-${idx}`} restriction={r} />
                            ))}
                          </div>
                        )}
                      </div>
                    </td>

                    <td className="px-3.5 py-3 text-right">
                      <div className="flex flex-wrap items-center justify-end gap-1">
                        <button
                          type="button"
                          onClick={() => void openRoleAssignModal(agent)}
                          className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2 py-1 text-[11px] font-medium text-indigo-800 hover:bg-indigo-100"
                        >
                          <UserCog className="h-3 w-3" />
                          角色
                        </button>
                        <button
                          type="button"
                          onClick={() => onInspectAgentDenies(agent.agent_id)}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <ExternalLink className="h-3 w-3" />
                          查看拦截
                        </button>
                        {hasDelegationRisk && (
                          <button
                            type="button"
                            onClick={() => {
                              setActionAgent(agent);
                              setActionType('reset_risk');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-orange-300 bg-orange-50 px-2 py-1 text-[11px] font-medium text-orange-900 hover:bg-orange-100"
                          >
                            <RotateCcw className="h-3 w-3" />
                            重置风险分
                          </button>
                        )}
                        {hasAdminRestriction ? (
                          <button
                            type="button"
                            onClick={() => {
                              setActionAgent(agent);
                              setActionType('unquarantine');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-[11px] font-medium text-emerald-800 hover:bg-emerald-100"
                          >
                            <ShieldCheck className="h-3 w-3" />
                            解除手动隔离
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
                            手动隔离
                          </button>
                        )}
                        {taskTtlRestrictions.map((ttlRestriction, ttlIdx) => (
                          <button
                            key={`close-task-${ttlRestriction.scope || ttlIdx}`}
                            type="button"
                            onClick={() => {
                              setActionAgent(agent);
                              setActionType('close_task');
                              setCloseTaskIdInput(ttlRestriction.scope || '');
                            }}
                            className="inline-flex items-center gap-1 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                          >
                            <Clock className="h-3 w-3" />
                            {taskTtlRestrictions.length > 1 && ttlRestriction.scope
                              ? `关闭超期任务 (${ttlRestriction.scope})`
                              : '关闭超期任务'}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Explicit 4-Action Runtime Control Modal */}
      <Modal
        open={Boolean(actionAgent)}
        title={
          actionType === 'quarantine'
            ? `手动隔离主体：${actionAgent?.agent_id ?? ''}`
            : actionType === 'unquarantine'
              ? `解除手动隔离：${actionAgent?.agent_id ?? ''}`
              : actionType === 'reset_risk'
                ? `重置委托风险分：${actionAgent?.agent_id ?? ''}`
                : `关闭超期任务：${actionAgent?.agent_id ?? ''}`
        }
        onClose={() => setActionAgent(null)}
      >
        {actionAgent && (
          <div className="space-y-4 text-xs text-slate-700">
            {actionType === 'quarantine' && (
              <>
                <p>
                  将调用{' '}
                  <code className="rounded bg-slate-100 px-1 font-mono">
                    POST /v1/agent/{actionAgent.agent_id}/quarantine
                  </code>
                  ，施加管理员手动隔离限制（<code className="font-mono">source=admin</code>），下游委托链同步冻结。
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
            )}

            {actionType === 'unquarantine' && (
              <p>
                将调用{' '}
                <code className="rounded bg-slate-100 px-1 font-mono">
                  DELETE /v1/agent/{actionAgent.agent_id}/quarantine
                </code>
                ，仅解除管理员手动隔离（<code className="font-mono">source=admin</code>）。若存在超期任务或委托风险分，须分别独立处置。
              </p>
            )}

            {actionType === 'reset_risk' && (
              <p>
                将调用{' '}
                <code className="rounded bg-slate-100 px-1 font-mono">
                  POST /v1/agent/{actionAgent.agent_id}/risk/reset
                </code>
                ，仅将该主体的委托风险分归零并清除{' '}
                <code className="font-mono">delegation_risk</code> 限制，不会解除管理员手动隔离。
              </p>
            )}

            {actionType === 'close_task' && (
              <>
                <p>
                  将调用{' '}
                  <code className="rounded bg-slate-100 px-1 font-mono">
                    POST /v1/task/{closeTaskIdInput || '{task_id}'}/close
                  </code>
                  ，关闭超期任务并释放对应的 <code className="font-mono">task_ttl</code> 限制。
                </p>
                <div>
                  <label className="mb-1 block font-medium text-slate-800" htmlFor="close-task-id">
                    待关闭任务 ID (task_id)
                  </label>
                  <input
                    id="close-task-id"
                    type="text"
                    required
                    value={closeTaskIdInput}
                    onChange={(e) => setCloseTaskIdInput(e.target.value)}
                    placeholder="例如：task-crawl-74"
                    className="w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs focus:border-amber-500 focus:outline-none"
                  />
                </div>
              </>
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
                    : actionType === 'unquarantine'
                      ? 'bg-emerald-600 hover:bg-emerald-700'
                      : actionType === 'reset_risk'
                        ? 'bg-orange-600 hover:bg-orange-700'
                        : 'bg-amber-600 hover:bg-amber-700'
                }`}
              >
                {submittingAction
                  ? '提交中...'
                  : actionType === 'quarantine'
                    ? '确认手动隔离'
                    : actionType === 'unquarantine'
                      ? '确认解除手动隔离'
                      : actionType === 'reset_risk'
                        ? '确认重置风险分'
                        : '确认关闭超期任务'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Quick Agent Role Assignment Modal */}
      <Modal
        open={Boolean(roleAssignAgent)}
        title={`分配主体角色：${roleAssignAgent?.agent_id ?? ''}`}
        onClose={() => setRoleAssignAgent(null)}
      >
        {roleAssignAgent && (
          <div className="space-y-3.5 text-xs text-slate-700">
            <div className="flex items-center gap-2">
              <span className="text-slate-600">绑定作用域：</span>
              <div className="inline-flex rounded border border-slate-200 bg-slate-50 p-0.5">
                <button
                  type="button"
                  onClick={() => handleRoleAssignScopeChange('global')}
                  className={`rounded px-2.5 py-1 text-[11px] font-medium ${
                    roleAssignScope === 'global'
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  全局 (Global)
                </button>
                <button
                  type="button"
                  onClick={() => handleRoleAssignScopeChange('workspace')}
                  className={`rounded px-2.5 py-1 font-mono text-[11px] font-medium ${
                    roleAssignScope === 'workspace'
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  工作区: {roleAssignAgent.workspace_id || roleAssignAgent.group_id}
                </button>
              </div>
            </div>

            {roleAssignLoading ? (
              <div className="py-4 text-center text-slate-400">正在加载角色列表...</div>
            ) : (
              <div className="space-y-1.5">
                <div className="font-medium text-slate-700">选择要绑定的角色</div>
                {availableRoles.length === 0 ? (
                  <div className="rounded border border-dashed border-slate-200 p-3 text-slate-400">
                    暂无可选角色，请先在“统一注册表”页签创建角色定义。
                  </div>
                ) : (
                  <div className="flex flex-wrap gap-2 rounded border border-slate-200 bg-slate-50 p-2.5">
                    {availableRoles.map((role) => (
                      <label
                        key={role.role_id}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-slate-200 bg-white px-2.5 py-1 font-mono text-[11px] text-slate-800"
                      >
                        <input
                          type="checkbox"
                          checked={roleAssignSelected.includes(role.role_id)}
                          onChange={() =>
                            setRoleAssignSelected((prev) =>
                              prev.includes(role.role_id)
                                ? prev.filter((r) => r !== role.role_id)
                                : [...prev, role.role_id],
                            )
                          }
                        />
                        {role.role_id}
                      </label>
                    ))}
                  </div>
                )}
              </div>
            )}

            {roleAssignError && (
              <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                {roleAssignError}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setRoleAssignAgent(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                disabled={roleAssignSaving || roleAssignLoading}
                onClick={() => void handleSaveRoleAssign()}
                className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {roleAssignSaving ? '保存中...' : '保存角色绑定'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Agent Key & Delegation Permit Management Drawer */}
      <Drawer
        open={keyDrawerOpen}
        title="主体密钥与任务委托单管理"
        subtitle="POST / GET / DELETE /v1/keys (主体密钥) · POST /v1/delegate/root (任务委托单)"
        onClose={() => setKeyDrawerOpen(false)}
      >
        <div className="space-y-4">
          <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setKeyDrawerTab('keys')}
              className={`rounded px-3 py-1 font-medium ${
                keyDrawerTab === 'keys' ? 'bg-slate-900 text-white' : 'text-slate-600'
              }`}
            >
              主体密钥 (Agent Key)
            </button>
            <button
              type="button"
              onClick={() => setKeyDrawerTab('permit')}
              className={`rounded px-3 py-1 font-medium ${
                keyDrawerTab === 'permit' ? 'bg-slate-900 text-white' : 'text-slate-600'
              }`}
            >
              任务委托单 (Delegation Permit)
            </button>
          </div>

          {keyDrawerTab === 'keys' && (
            <div className="space-y-5">
              <form
                onSubmit={(e) => void handleCreateKey(e)}
                className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4"
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                  <Plus className="h-3.5 w-3.5" />
                  签发新主体密钥 (Agent Key)
                </div>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="mb-1 block text-slate-600">主体 ID (agent_id)</label>
                    <input
                      type="text"
                      required
                      value={keyForm.agent_id}
                      onChange={(e) => setKeyForm({ ...keyForm, agent_id: e.target.value })}
                      placeholder="oh-agent-gamma-09"
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">工作区 ID (workspace_id)</label>
                    <input
                      type="text"
                      required
                      value={keyForm.workspace_id}
                      onChange={(e) => setKeyForm({ ...keyForm, workspace_id: e.target.value })}
                      placeholder="team-dev"
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">有效期 TTL (秒，留空为永不过期)</label>
                    <input
                      type="number"
                      min={60}
                      value={keyForm.ttl_secs}
                      onChange={(e) => setKeyForm({ ...keyForm, ttl_secs: e.target.value })}
                      placeholder="留空永不过期"
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">备注 Note</label>
                    <input
                      type="text"
                      value={keyForm.note}
                      onChange={(e) => setKeyForm({ ...keyForm, note: e.target.value })}
                      placeholder="openhands-conv-88"
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </div>
                </div>

                {availableRoles.length > 0 && (
                  <div className="space-y-1.5 rounded border border-slate-200 bg-white p-2.5 text-xs">
                    <div className="font-medium text-slate-800">
                      可选：收窄主体密钥角色范围 (roles)
                    </div>
                    <div className="text-[11px] text-slate-500">
                      留空时沿用注册表中该主体的角色绑定；指定后裁决仅取“主体注册角色 ∩ 密钥限定角色”（最小权限）。
                    </div>
                    <div className="flex flex-wrap gap-2 pt-1">
                      {availableRoles.map((r) => (
                        <label
                          key={r.role_id}
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-800"
                        >
                          <input
                            type="checkbox"
                            checked={keyForm.roles.includes(r.role_id)}
                            onChange={() =>
                              setKeyForm((prev) => ({
                                ...prev,
                                roles: prev.roles.includes(r.role_id)
                                  ? prev.roles.filter((x) => x !== r.role_id)
                                  : [...prev.roles, r.role_id],
                              }))
                            }
                          />
                          {r.role_id}
                        </label>
                      ))}
                    </div>
                  </div>
                )}

                <label className="flex items-start gap-2 rounded border border-slate-200 bg-white p-2.5 text-xs">
                  <input
                    type="checkbox"
                    checked={keyForm.require_delegation}
                    onChange={(e) =>
                      setKeyForm({ ...keyForm, require_delegation: e.target.checked })
                    }
                    className="mt-0.5"
                  />
                  <span>
                    <strong className="text-slate-800">
                      强制要求任务委托单 (require_delegation = true)
                    </strong>
                    <span className="block text-[11px] text-slate-500">
                      适用于高权限服务型主体：业务动作必须携带上游有效的任务委托单 (Delegation Permit)，禁止裸调。
                    </span>
                  </span>
                </label>

                {keyError && (
                  <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                    {keyError}
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="submit"
                    className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                  >
                    签发主体密钥
                  </button>
                </div>
              </form>

              {createdKey && (
                <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-4 text-xs">
                  <div className="flex items-center justify-between">
                    <strong className="text-emerald-900">
                      新主体密钥已签发（仅展示一次，请立即保存）
                    </strong>
                    <CopyButton text={createdKey.key} label="复制主体密钥" />
                  </div>
                  <pre className="mt-2 overflow-x-auto rounded border border-emerald-200 bg-white p-2.5 font-mono text-xs text-emerald-950">
                    {createdKey.key}
                  </pre>
                  <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-emerald-800">
                    <span>ID: {createdKey.key_id}</span>
                    <span>主体: {createdKey.agent_id}</span>
                    <span>工作区: {createdKey.workspace_id}</span>
                    <span>require_delegation={String(createdKey.require_delegation)}</span>
                    {createdKey.roles && createdKey.roles.length > 0 && (
                      <span>roles=[{createdKey.roles.join(', ')}]</span>
                    )}
                    <span>
                      过期:{' '}
                      {createdKey.expires_at_ns
                        ? formatNsTime(createdKey.expires_at_ns)
                        : '永不过期'}
                    </span>
                  </div>
                </div>
              )}

              <div>
                <h4 className="mb-2 text-xs font-semibold text-slate-700">已签发主体密钥列表</h4>
                {keysLoading ? (
                  <div className="py-6 text-center text-xs text-slate-500">加载中...</div>
                ) : (
                  <div className="divide-y divide-slate-200 rounded-lg border border-slate-200">
                    {keys.map((item) => (
                      <div
                        key={item.key_id}
                        className="flex items-center justify-between p-3 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono font-semibold text-slate-900">
                              {item.key_id}
                            </span>
                            <KeyStatusPill status={item.status} />
                            {item.require_delegation && (
                              <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                                需任务委托单
                              </span>
                            )}
                            {item.roles.map((r) => (
                              <span
                                key={r}
                                className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[10px] text-sky-800"
                              >
                                role:{r}
                              </span>
                            ))}
                          </div>
                          <div className="font-mono text-[11px] text-slate-600">
                            {item.agent_id} @ {item.workspace_id}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            过期:{' '}
                            {item.expires_at_ns ? formatNsTime(item.expires_at_ns) : '永不过期'}{' '}
                            {item.note ? `· ${item.note}` : ''}
                          </div>
                        </div>
                        {item.status === 'active' && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeKey(item.key_id)}
                            className="ml-3 inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                          >
                            <Trash2 className="h-3 w-3" />
                            吊销
                          </button>
                        )}
                      </div>
                    ))}
                    {keys.length === 0 && (
                      <div className="p-4 text-center text-xs text-slate-400">暂无主体密钥</div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {keyDrawerTab === 'permit' && (
            <div className="space-y-4">
              <form
                onSubmit={(e) => void handleIssuePermit(e)}
                className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs"
              >
                <div className="font-semibold text-slate-800">
                  签发根任务委托单 (Delegation Permit · POST /v1/delegate/root)
                </div>
                <p className="text-[11px] text-slate-500">
                  通过 JSON <code className="font-mono">envelope.delegation_permit</code> 传递，限定多跳委托任务范围、最大跳数与有效期。
                </p>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-slate-600">发起主体 (origin)</label>
                    <input
                      type="text"
                      value={permitForm.origin}
                      onChange={(e) => setPermitForm({ ...permitForm, origin: e.target.value })}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">任务 ID (task_id)</label>
                    <input
                      type="text"
                      required
                      value={permitForm.task_id}
                      onChange={(e) => setPermitForm({ ...permitForm, task_id: e.target.value })}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">接收主体 (to_agent)</label>
                    <input
                      type="text"
                      required
                      value={permitForm.to_agent}
                      onChange={(e) => setPermitForm({ ...permitForm, to_agent: e.target.value })}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">目标工作区 (to_group)</label>
                    <input
                      type="text"
                      required
                      value={permitForm.to_group}
                      onChange={(e) => setPermitForm({ ...permitForm, to_group: e.target.value })}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div className="col-span-2">
                    <label className="mb-1 block text-slate-600">授权范围 (scopes，逗号分隔)</label>
                    <input
                      type="text"
                      required
                      value={permitForm.scopes}
                      onChange={(e) => setPermitForm({ ...permitForm, scopes: e.target.value })}
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">最大跳数 (max_hops)</label>
                    <input
                      type="number"
                      min={1}
                      max={8}
                      value={permitForm.max_hops}
                      onChange={(e) =>
                        setPermitForm({ ...permitForm, max_hops: Number(e.target.value) })
                      }
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-slate-600">有效期 TTL (秒)</label>
                    <input
                      type="number"
                      min={30}
                      value={permitForm.ttl_secs}
                      onChange={(e) =>
                        setPermitForm({ ...permitForm, ttl_secs: Number(e.target.value) })
                      }
                      className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap gap-4">
                  <label className="inline-flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={permitForm.redelegate}
                      onChange={(e) =>
                        setPermitForm({ ...permitForm, redelegate: e.target.checked })
                      }
                    />
                    允许下游转委托 (redelegate)
                  </label>
                  <label className="inline-flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={permitForm.cross_group_allowed}
                      onChange={(e) =>
                        setPermitForm({ ...permitForm, cross_group_allowed: e.target.checked })
                      }
                    />
                    允许跨工作区委托 (cross_group_allowed)
                  </label>
                </div>

                {permitError && (
                  <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
                    {permitError}
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="submit"
                    className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                  >
                    签发任务委托单
                  </button>
                </div>
              </form>

              {issuedPermit && (
                <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-4 text-xs">
                  <div className="flex items-center justify-between">
                    <strong className="text-emerald-900">任务委托单 (Delegation Permit) 已签发</strong>
                    <CopyButton text={issuedPermit.delegation_permit} label="复制任务委托单" />
                  </div>
                  <pre className="mt-2 overflow-x-auto rounded border border-emerald-200 bg-white p-2.5 font-mono text-xs text-emerald-950">
                    {issuedPermit.delegation_permit}
                  </pre>
                  <div className="mt-2 text-[11px] text-emerald-800">
                    task_id: {issuedPermit.task_id} · nonce: {issuedPermit.nonce} · 过期:{' '}
                    {formatNsTime(issuedPermit.expires_at_ns)}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </Drawer>
    </div>
  );
}
