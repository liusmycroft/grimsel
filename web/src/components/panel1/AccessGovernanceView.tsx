import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Bot,
  Database,
  FileCode2,
  GitFork,
  Globe,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  Tags,
  Trash2,
  Users,
} from 'lucide-react';
import type { GrimselApiClient } from '../../lib/apiClient';
import { formatNsTime, shortHash } from '../../lib/format';
import {
  REGISTRY_TAG_NAMESPACE_META,
  classifyRegistryTag,
  isValidRegistryMatcherShorthand,
  isValidResourceGroupId,
  isValidRoleId,
} from '../../lib/policyAssembly';
import {
  GrimselApiError,
  type AgentRegistryEntry,
  type GetRegistryResponse,
  type PolicyHistorySummary,
  type ResourceRegistryEntry,
  type RoleSummary,
} from '../../types/api';
import { CopyButton } from '../common/CopyButton';
import { Drawer, Modal } from '../common/Drawer';

type RegistrySubtab = 'agents' | 'resources' | 'roles';

function parseCsvList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function parseLinesList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function formatEndpoints(endpoint?: string | string[] | null): string[] {
  if (!endpoint) return [];
  return Array.isArray(endpoint) ? endpoint : [endpoint];
}

function TagNamespaceBadge({ tag }: { tag: string }) {
  const ns = classifyRegistryTag(tag);
  const meta = REGISTRY_TAG_NAMESPACE_META[ns];
  return (
    <span
      title={meta.label}
      data-tag-namespace={ns}
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${meta.badgeClass}`}
    >
      {tag}
    </span>
  );
}

function MatcherShorthandBadge({ matcher }: { matcher: string }) {
  const colonIdx = matcher.indexOf(':');
  const prefix = colonIdx > 0 ? matcher.slice(0, colonIdx) : 'other';
  const rest = colonIdx > 0 ? matcher.slice(colonIdx + 1) : matcher;
  return (
    <div className="flex items-center gap-1.5 rounded border border-slate-100 bg-slate-50 px-2 py-1 font-mono text-[11px]">
      <span className="shrink-0 rounded bg-slate-200 px-1.5 py-0.2 text-[10px] font-semibold uppercase text-slate-700">
        {prefix}
      </span>
      <span className="truncate text-slate-800">{rest}</span>
    </div>
  );
}

export function AccessGovernanceView({
  client,
  onBundleUpdated,
}: {
  client: GrimselApiClient;
  onBundleUpdated?: () => Promise<void>;
}) {
  const [section, setSection] = useState<RegistrySubtab>('agents');
  const [loading, setLoading] = useState(true);
  const [unsupportedNotice, setUnsupportedNotice] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(
    null,
  );

  // Unified Registry state
  const [registryData, setRegistryData] = useState<GetRegistryResponse | null>(null);
  const [roleSummaries, setRoleSummaries] = useState<RoleSummary[]>([]);

  // Raw TOML preview drawer
  const [tomlDrawerOpen, setTomlDrawerOpen] = useState(false);

  // Rollback modal
  const [rollbackOpen, setRollbackOpen] = useState(false);
  const [historyItems, setHistoryItems] = useState<PolicyHistorySummary[]>([]);
  const [rollbackTargetGen, setRollbackTargetGen] = useState<number | null>(null);
  const [rollbackComment, setRollbackComment] = useState('');
  const [rollingBack, setRollingBack] = useState(false);

  // Agent CRUD modal
  const [agentModalOpen, setAgentModalOpen] = useState(false);
  const [editingAgentId, setEditingAgentId] = useState<string | null>(null);
  const [agentIdInput, setAgentIdInput] = useState('');
  const [agentDescInput, setAgentDescInput] = useState('');
  const [agentScopeMode, setAgentScopeMode] = useState<'single' | 'multi'>('single');
  const [agentSingleWs, setAgentSingleWs] = useState('');
  const [agentSingleRoles, setAgentSingleRoles] = useState('');
  const [agentMultiWorkspaces, setAgentMultiWorkspaces] = useState<
    Array<{ workspace: string; roles: string }>
  >([{ workspace: '', roles: '' }]);
  const [agentEndpointInput, setAgentEndpointInput] = useState('');
  const [agentRequireDeleg, setAgentRequireDeleg] = useState(false);
  const [agentFormError, setAgentFormError] = useState<string | null>(null);
  const [savingAgent, setSavingAgent] = useState(false);
  const [deleteAgentTarget, setDeleteAgentTarget] = useState<AgentRegistryEntry | null>(null);
  const [deletingAgent, setDeletingAgent] = useState(false);

  // Resource CRUD modal
  const [resModalOpen, setResModalOpen] = useState(false);
  const [editingResId, setEditingResId] = useState<string | null>(null);
  const [editingResOriginal, setEditingResOriginal] = useState<ResourceRegistryEntry | null>(null);
  const [resIdInput, setResIdInput] = useState('');
  const [resDescInput, setResDescInput] = useState('');
  const [resEnabledInput, setResEnabledInput] = useState(true);
  const [resMatchText, setResMatchText] = useState('');
  const [resTagsInput, setResTagsInput] = useState('');
  const [resSharedInput, setResSharedInput] = useState(false);
  const [resWriteMethodsInput, setResWriteMethodsInput] = useState('PUT, POST, PATCH');
  const [resReadMethodsInput, setResReadMethodsInput] = useState('GET, HEAD');
  const [resEnumValuesInput, setResEnumValuesInput] = useState('');
  const [resMaxEnumSizeInput, setResMaxEnumSizeInput] = useState('');
  const [resMaxBitsInput, setResMaxBitsInput] = useState('');
  const [resFormError, setResFormError] = useState<string | null>(null);
  const [savingRes, setSavingRes] = useState(false);
  const [togglingResId, setTogglingResId] = useState<string | null>(null);
  const [deleteResTarget, setDeleteResTarget] = useState<ResourceRegistryEntry | null>(null);
  const [deletingRes, setDeletingRes] = useState(false);

  // Role CRUD modal
  const [roleModalOpen, setRoleModalOpen] = useState(false);
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [roleIdInput, setRoleIdInput] = useState('');
  const [roleDescInput, setRoleDescInput] = useState('');
  const [roleParentsInput, setRoleParentsInput] = useState<string[]>([]);
  const [roleFormError, setRoleFormError] = useState<string | null>(null);
  const [savingRole, setSavingRole] = useState(false);
  const [deleteRoleTarget, setDeleteRoleTarget] = useState<RoleSummary | null>(null);
  const [deletingRole, setDeletingRole] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setUnsupportedNotice(null);
    try {
      const [regRes, rolesRes] = await Promise.all([
        client.getRegistry(),
        client.listRegistryRoles().catch(() => ({ roles: [] as RoleSummary[], bindings: [] })),
      ]);
      setRegistryData(regRes);
      setRoleSummaries(rolesRes.roles);
    } catch (err) {
      if (
        err instanceof GrimselApiError &&
        (err.status === 404 || err.status === 405 || err.status === 501)
      ) {
        setUnsupportedNotice(
          '当前连接的 dbox-server 尚未启用统一注册表接口（/v1/registry），请升级后端服务后使用。',
        );
      } else {
        setStatusBanner({
          kind: 'err',
          msg: `加载统一注册表失败：${err instanceof Error ? err.message : String(err)}`,
        });
      }
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const agents = registryData?.registry.agents ?? [];
  const resources = registryData?.registry.resources ?? [];
  const effectiveRoles = registryData?.effective_roles ?? {};

  const effectiveRoleRows = useMemo(() => {
    const byId = new Map<string, RoleSummary>();
    for (const r of roleSummaries) byId.set(r.role_id, r);
    const allIds = new Set<string>([
      ...Object.keys(effectiveRoles),
      ...Object.keys(registryData?.registry.roles ?? {}),
      ...roleSummaries.map((r) => r.role_id),
    ]);
    return Array.from(allIds)
      .sort()
      .map((id) => {
        const existing = byId.get(id);
        return {
          role_id: id,
          description: existing?.description || '',
          parent_roles:
            existing?.parent_roles ?? registryData?.registry.roles[id] ?? [],
          assigned_agents: existing?.assigned_agents ?? [],
          effective: effectiveRoles[id] ?? [id],
          created_at_ns: existing?.created_at_ns ?? 0,
          updated_at_ns: existing?.updated_at_ns ?? 0,
        };
      });
  }, [effectiveRoles, registryData?.registry.roles, roleSummaries]);

  const notifyUpdated = async () => {
    await loadAll();
    if (onBundleUpdated) {
      await onBundleUpdated();
    }
  };

  // ---------- Agent handlers ----------

  const openCreateAgentModal = () => {
    setEditingAgentId(null);
    setAgentIdInput('');
    setAgentDescInput('');
    setAgentScopeMode('single');
    setAgentSingleWs('');
    setAgentSingleRoles('');
    setAgentMultiWorkspaces([{ workspace: 'team-dev', roles: 'coder' }]);
    setAgentEndpointInput('');
    setAgentRequireDeleg(false);
    setAgentFormError(null);
    setAgentModalOpen(true);
  };

  const openEditAgentModal = (ag: AgentRegistryEntry) => {
    setEditingAgentId(ag.id);
    setAgentIdInput(ag.id);
    setAgentDescInput(ag.description || '');
    const wsEntries = Object.entries(ag.workspaces ?? {});
    if (wsEntries.length > 0) {
      setAgentScopeMode('multi');
      setAgentMultiWorkspaces(
        wsEntries.map(([workspace, rs]) => ({ workspace, roles: rs.join(', ') })),
      );
      setAgentSingleWs('');
      setAgentSingleRoles((ag.roles ?? []).join(', '));
    } else {
      setAgentScopeMode('single');
      setAgentSingleWs(ag.workspace || '');
      setAgentSingleRoles((ag.roles ?? []).join(', '));
      setAgentMultiWorkspaces([{ workspace: '', roles: '' }]);
    }
    setAgentEndpointInput(formatEndpoints(ag.endpoint).join(', '));
    setAgentRequireDeleg(Boolean(ag.require_delegation));
    setAgentFormError(null);
    setAgentModalOpen(true);
  };

  const handleSaveAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = (editingAgentId ?? agentIdInput).trim();
    if (!id || /\s/.test(id)) {
      setAgentFormError('Agent ID 不能为空且不可包含空白字符。');
      return;
    }
    const endpoints = parseCsvList(agentEndpointInput);
    const endpointVal =
      endpoints.length === 0 ? null : endpoints.length === 1 ? endpoints[0] : endpoints;

    let payload: AgentRegistryEntry;
    if (agentScopeMode === 'multi') {
      const wsMap: Record<string, string[]> = {};
      for (const row of agentMultiWorkspaces) {
        const ws = row.workspace.trim();
        if (!ws) continue;
        wsMap[ws] = parseCsvList(row.roles);
      }
      if (Object.keys(wsMap).length === 0) {
        setAgentFormError('多工作区模式下请至少填写一个工作区及其角色列表。');
        return;
      }
      const globalRoles = parseCsvList(agentSingleRoles);
      payload = {
        id,
        description: agentDescInput.trim() || undefined,
        ...(globalRoles.length > 0 ? { roles: globalRoles } : {}),
        workspaces: wsMap,
        endpoint: endpointVal,
        require_delegation: agentRequireDeleg,
      };
    } else {
      payload = {
        id,
        description: agentDescInput.trim() || undefined,
        workspace: agentSingleWs.trim() || null,
        roles: parseCsvList(agentSingleRoles),
        endpoint: endpointVal,
        require_delegation: agentRequireDeleg,
      };
    }

    setSavingAgent(true);
    setAgentFormError(null);
    try {
      const res = await client.upsertRegistryAgent(id, {
        ...payload,
        expected_generation: registryData?.generation,
      });
      setAgentModalOpen(false);
      setStatusBanner({
        kind: 'ok',
        msg: `注册表主体 "${id}" 已保存，当前模型版本 gen-${res.generation} (${shortHash(res.model_hash)})。`,
      });
      await notifyUpdated();
    } catch (err) {
      setAgentFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingAgent(false);
    }
  };

  const handleConfirmDeleteAgent = async () => {
    if (!deleteAgentTarget) return;
    setDeletingAgent(true);
    try {
      const res = await client.deleteRegistryAgent(deleteAgentTarget.id);
      setDeleteAgentTarget(null);
      setStatusBanner({
        kind: 'ok',
        msg: `已从注册表移除主体 "${res.id}"（gen-${res.generation}）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `删除注册表主体失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setDeletingAgent(false);
    }
  };

  // ---------- Resource handlers ----------

  const openCreateResModal = () => {
    setEditingResId(null);
    setEditingResOriginal(null);
    setResIdInput('');
    setResDescInput('');
    setResEnabledInput(true);
    setResMatchText('fs:/workspace/secrets/**');
    setResTagsInput('secret:env');
    setResSharedInput(false);
    setResWriteMethodsInput('PUT, POST, PATCH');
    setResReadMethodsInput('GET, HEAD');
    setResEnumValuesInput('');
    setResMaxEnumSizeInput('');
    setResMaxBitsInput('');
    setResFormError(null);
    setResModalOpen(true);
  };

  const openEditResModal = (res: ResourceRegistryEntry) => {
    setEditingResId(res.id);
    setEditingResOriginal(res);
    setResIdInput(res.id);
    setResDescInput(res.description || '');
    setResEnabledInput(res.enabled ?? true);
    setResMatchText(res.match.join('\n'));
    setResTagsInput((res.tags ?? []).join(', '));
    setResSharedInput(Boolean(res.shared));
    setResWriteMethodsInput((res.write_methods ?? ['PUT', 'POST', 'PATCH']).join(', '));
    setResReadMethodsInput((res.read_methods ?? ['GET', 'HEAD']).join(', '));
    setResEnumValuesInput((res.enum_values ?? []).join(', '));
    setResMaxEnumSizeInput(
      res.max_enum_size !== undefined && res.max_enum_size !== null
        ? String(res.max_enum_size)
        : '',
    );
    setResMaxBitsInput(
      res.max_bits !== undefined && res.max_bits !== null ? String(res.max_bits) : '',
    );
    setResFormError(null);
    setResModalOpen(true);
  };

  const handleSaveResource = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = (editingResId ?? resIdInput).trim();
    if (!isValidResourceGroupId(id)) {
      setResFormError('资源 ID 仅允许 1-128 位字母、数字、点、下划线或连字符，且不能为 "." 或 ".."。');
      return;
    }
    const matchers = parseLinesList(resMatchText);
    if (matchers.length === 0) {
      setResFormError('请至少填写一条 match 简写规则（支持 fs: / net: / http: / mcp: / channel:）。');
      return;
    }
    const badMatcher = matchers.find((m) => !isValidRegistryMatcherShorthand(m));
    if (badMatcher) {
      setResFormError(
        `无效的匹配简写 "${badMatcher}"：必须以 fs:、net:、http:、mcp: 或 channel: 开头。`,
      );
      return;
    }

    const tags = parseCsvList(resTagsInput);
    const badTag = tags.find((t) => classifyRegistryTag(t) === 'unknown');
    if (badTag) {
      setResFormError(
        `未声明的标签前缀 "${badTag}"：仅允许 secret:*、meta:*、untrusted:*、res:* 命名空间。`,
      );
      return;
    }

    const enumValues = parseCsvList(resEnumValuesInput);
    const maxEnumSizeTrimmed = resMaxEnumSizeInput.trim();
    const maxEnumSizeVal = maxEnumSizeTrimmed ? Number(maxEnumSizeTrimmed) : null;
    if (
      maxEnumSizeVal !== null &&
      (!Number.isInteger(maxEnumSizeVal) || maxEnumSizeVal < 2)
    ) {
      setResFormError('max_enum_size 须为不小于 2 的整数。');
      return;
    }
    const maxBitsTrimmed = resMaxBitsInput.trim();
    const maxBitsVal = maxBitsTrimmed ? Number(maxBitsTrimmed) : null;
    if (maxBitsVal !== null && (!Number.isFinite(maxBitsVal) || maxBitsVal <= 0)) {
      setResFormError('max_bits 须为正数。');
      return;
    }

    setSavingRes(true);
    setResFormError(null);
    try {
      const preservedBase = editingResOriginal ? { ...editingResOriginal } : {};
      const res = await client.upsertRegistryResource(id, {
        ...preservedBase,
        id,
        enabled: resEnabledInput,
        description: resDescInput.trim() || undefined,
        match: matchers,
        tags,
        shared: resSharedInput,
        write_methods: resSharedInput ? parseCsvList(resWriteMethodsInput) : null,
        read_methods: resSharedInput ? parseCsvList(resReadMethodsInput) : null,
        enum_values: enumValues.length > 0 ? enumValues : undefined,
        max_enum_size: maxEnumSizeVal,
        max_bits: maxBitsVal,
        expected_generation: registryData?.generation,
      });
      setResModalOpen(false);
      setStatusBanner({
        kind: 'ok',
        msg: `注册表资源 "${id}" 已保存，当前模型版本 gen-${res.generation} (${shortHash(res.model_hash)})。`,
      });
      await notifyUpdated();
    } catch (err) {
      setResFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingRes(false);
    }
  };

  const handleToggleResource = async (item: ResourceRegistryEntry) => {
    setTogglingResId(item.id);
    try {
      const nextEnabled = !(item.enabled ?? true);
      const res = await client.upsertRegistryResource(item.id, {
        ...item,
        enabled: nextEnabled,
        expected_generation: registryData?.generation,
      });
      setStatusBanner({
        kind: 'ok',
        msg: `已${nextEnabled ? '启用' : '停用'}资源 "${item.id}"（gen-${res.generation}）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `切换资源状态失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setTogglingResId(null);
    }
  };

  const handleConfirmDeleteResource = async () => {
    if (!deleteResTarget) return;
    setDeletingRes(true);
    try {
      const res = await client.deleteRegistryResource(deleteResTarget.id);
      setDeleteResTarget(null);
      setStatusBanner({
        kind: 'ok',
        msg: `已删除注册表资源 "${res.id}"（gen-${res.generation}）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `删除资源失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setDeletingRes(false);
    }
  };

  // ---------- Role handlers ----------

  const openCreateRoleModal = () => {
    setEditingRoleId(null);
    setRoleIdInput('');
    setRoleDescInput('');
    setRoleParentsInput([]);
    setRoleFormError(null);
    setRoleModalOpen(true);
  };

  const openEditRoleModal = (role: {
    role_id: string;
    description: string;
    parent_roles: string[];
  }) => {
    setEditingRoleId(role.role_id);
    setRoleIdInput(role.role_id);
    setRoleDescInput(role.description || '');
    setRoleParentsInput([...role.parent_roles]);
    setRoleFormError(null);
    setRoleModalOpen(true);
  };

  const toggleParentRole = (parentId: string) => {
    setRoleParentsInput((prev) =>
      prev.includes(parentId) ? prev.filter((p) => p !== parentId) : [...prev, parentId],
    );
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = (editingRoleId ?? roleIdInput).trim();
    if (!isValidRoleId(id)) {
      setRoleFormError('角色 ID 仅允许 1-128 位字母、数字、点、下划线、冒号或连字符，且不能为 "." 或 ".."。');
      return;
    }
    setSavingRole(true);
    setRoleFormError(null);
    try {
      const res = await client.upsertRegistryRole(id, {
        description: roleDescInput.trim(),
        parent_roles: roleParentsInput,
        expected_generation: registryData?.generation,
      });
      setRoleModalOpen(false);
      setStatusBanner({
        kind: 'ok',
        msg: editingRoleId
          ? `角色 "${id}" 继承关系已更新（gen-${res.generation}）。`
          : `角色 "${id}" 创建成功（gen-${res.generation}）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setRoleFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingRole(false);
    }
  };

  const handleConfirmDeleteRole = async () => {
    if (!deleteRoleTarget) return;
    setDeletingRole(true);
    try {
      const res = await client.deleteRegistryRole(deleteRoleTarget.role_id);
      setDeleteRoleTarget(null);
      setStatusBanner({
        kind: 'ok',
        msg: `已删除角色 "${res.id}"（gen-${res.generation}）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `删除角色失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setDeletingRole(false);
    }
  };

  // ---------- Rollback handlers ----------

  const openRollbackModal = async () => {
    setRollbackOpen(true);
    setRollbackComment('');
    try {
      const items = await client.getPolicyHistory();
      setHistoryItems(items);
      const previous = items.find((h) => h.generation !== registryData?.generation);
      setRollbackTargetGen(previous ? previous.generation : items[0]?.generation ?? null);
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `加载模型版本历史失败：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  };

  const handleConfirmRollback = async () => {
    if (rollbackTargetGen === null) return;
    setRollingBack(true);
    try {
      const res = await client.rollbackRegistry({
        target_generation: rollbackTargetGen,
        expected_generation: registryData?.generation,
        author: 'console-operator',
        comment: rollbackComment.trim() || `回滚注册表与策略至 gen-${rollbackTargetGen}`,
      });
      setRollbackOpen(false);
      setStatusBanner({
        kind: 'ok',
        msg: `模型回滚完成：已恢复 gen-${res.restored_from} 至最新 gen-${res.generation}（运行期污点、已消费审批 nonce 与通道预算保持不变）。`,
      });
      await notifyUpdated();
    } catch (err) {
      setStatusBanner({
        kind: 'err',
        msg: `模型回滚失败：${err instanceof Error ? err.message : String(err)}`,
      });
    } finally {
      setRollingBack(false);
    }
  };

  const previewParsedTags = parseCsvList(resTagsInput);

  return (
    <div className="space-y-4">
      {/* Top Subtab Switcher & Bundle Metadata Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSection('agents')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-medium transition ${
                section === 'agents'
                  ? 'bg-slate-900 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Bot className="h-3.5 w-3.5" />
              主体 Agents
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  section === 'agents'
                    ? 'bg-slate-700 text-slate-100'
                    : 'bg-slate-200 text-slate-700'
                }`}
              >
                {agents.length}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSection('resources')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-medium transition ${
                section === 'resources'
                  ? 'bg-slate-900 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Tags className="h-3.5 w-3.5" />
              资源 Resources
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  section === 'resources'
                    ? 'bg-slate-700 text-slate-100'
                    : 'bg-slate-200 text-slate-700'
                }`}
              >
                {resources.length}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSection('roles')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-medium transition ${
                section === 'roles'
                  ? 'bg-slate-900 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Users className="h-3.5 w-3.5" />
              角色继承 Roles
              <span
                className={`rounded-full px-1.5 py-0.2 font-mono text-[10px] ${
                  section === 'roles'
                    ? 'bg-slate-700 text-slate-100'
                    : 'bg-slate-200 text-slate-700'
                }`}
              >
                {effectiveRoleRows.length}
              </span>
            </button>
          </div>

          {registryData && (
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-500">
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-slate-700">
                gen-{registryData.generation}
              </span>
              <span
                className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5"
                title={`model_hash: ${registryData.model_hash}`}
              >
                model:{shortHash(registryData.model_hash)}
              </span>
              <span
                className="hidden rounded border border-slate-200 bg-slate-50 px-2 py-0.5 md:inline"
                title={`registry_hash: ${registryData.registry_hash}`}
              >
                reg:{shortHash(registryData.registry_hash)}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {section === 'agents' && (
            <button
              type="button"
              disabled={Boolean(unsupportedNotice)}
              onClick={openCreateAgentModal}
              className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-45"
            >
              <Plus className="h-3.5 w-3.5" />
              新建主体
            </button>
          )}
          {section === 'resources' && (
            <button
              type="button"
              disabled={Boolean(unsupportedNotice)}
              onClick={openCreateResModal}
              className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-45"
            >
              <Plus className="h-3.5 w-3.5" />
              新建资源
            </button>
          )}
          {section === 'roles' && (
            <button
              type="button"
              disabled={Boolean(unsupportedNotice)}
              onClick={openCreateRoleModal}
              className="inline-flex items-center gap-1.5 rounded bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-45"
            >
              <Plus className="h-3.5 w-3.5" />
              新建角色
            </button>
          )}
          <button
            type="button"
            disabled={Boolean(unsupportedNotice) || !registryData}
            onClick={() => setTomlDrawerOpen(true)}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-45"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            registry.toml
          </button>
          <button
            type="button"
            disabled={Boolean(unsupportedNotice)}
            onClick={() => void openRollbackModal()}
            className="inline-flex items-center gap-1.5 rounded border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-45"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            模型回滚
          </button>
          <button
            type="button"
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {/* Registry Design Invariant Banner */}
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-2 text-[11px] text-slate-600">
        统一世界注册表仅声明客观事实（<code className="font-mono">[[agents]]</code> 圈人、
        <code className="font-mono">[[resources]]</code> 圈资源打标签、可选{' '}
        <code className="font-mono">[roles]</code> 角色继承）；所有授权与汇点裁决统一由白盒{' '}
        <code className="font-mono">.dw</code> 策略执行。
      </div>

      {unsupportedNotice && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950">
          {unsupportedNotice}
        </div>
      )}

      {statusBanner && (
        <div
          className={`flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
            statusBanner.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-rose-200 bg-rose-50 text-rose-900'
          }`}
        >
          <span>{statusBanner.msg}</span>
          <button
            type="button"
            onClick={() => setStatusBanner(null)}
            className="text-[11px] underline"
          >
            关闭
          </button>
        </div>
      )}

      {/* Subtab 1: Agents ([[agents]]) */}
      {!unsupportedNotice && section === 'agents' && (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
              <Bot className="h-3.5 w-3.5 text-blue-600" />
              主体注册表 ([[agents]])
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              GET / POST / PUT / DELETE /v1/registry/agents
            </span>
          </div>
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th className="px-4 py-2.5">主体 ID</th>
                <th className="px-3 py-2.5">工作区与直接角色 (workspaces / roles)</th>
                <th className="px-3 py-2.5">对等端点 (endpoint)</th>
                <th className="px-3 py-2.5">委托要求</th>
                <th className="px-4 py-2.5 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {agents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    {loading ? '正在加载主体注册表...' : '暂无主体记录，点击右上角“新建主体”添加'}
                  </td>
                </tr>
              ) : (
                agents.map((ag) => {
                  const wsMapEntries = Object.entries(ag.workspaces ?? {});
                  const endpoints = formatEndpoints(ag.endpoint);
                  return (
                    <tr key={ag.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <div className="font-mono font-semibold text-slate-900">{ag.id}</div>
                        {ag.description && (
                          <div className="mt-0.5 text-[11px] text-slate-500">{ag.description}</div>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex flex-wrap gap-1.5">
                          {wsMapEntries.length > 0 ? (
                            <>
                              {ag.roles && ag.roles.length > 0 && (
                                <span className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-900">
                                  全局: {ag.roles.join(', ')}
                                </span>
                              )}
                              {wsMapEntries.map(([ws, rs]) => (
                                <span
                                  key={ws}
                                  className="inline-flex items-center gap-1 rounded border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[11px] text-sky-900"
                                >
                                  <span className="font-semibold">{ws}</span>
                                  <span className="text-sky-600">:</span>
                                  <span>{rs.length > 0 ? rs.join(', ') : '无角色'}</span>
                                </span>
                              ))}
                            </>
                          ) : ag.workspace ? (
                            <span className="inline-flex items-center gap-1 rounded border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[11px] text-sky-900">
                              <span className="font-semibold">{ag.workspace}</span>
                              <span className="text-sky-600">:</span>
                              <span>
                                {ag.roles && ag.roles.length > 0 ? ag.roles.join(', ') : '无角色'}
                              </span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-900">
                              全局:{' '}
                              {ag.roles && ag.roles.length > 0 ? ag.roles.join(', ') : '无角色'}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        {endpoints.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {endpoints.map((ep) => (
                              <span
                                key={ep}
                                className="inline-flex items-center gap-1 rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                              >
                                <Globe className="h-2.5 w-2.5 text-slate-400" />
                                {ep}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-[11px] text-slate-400">-</span>
                        )}
                      </td>
                      <td className="px-3 py-3">
                        {ag.require_delegation ? (
                          <span className="rounded border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-medium text-indigo-800">
                            需任务委托单
                          </span>
                        ) : (
                          <span className="text-[11px] text-slate-400">常规</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => openEditAgentModal(ag)}
                            className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <Pencil className="h-3 w-3" />
                            编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteAgentTarget(ag)}
                            className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                          >
                            <Trash2 className="h-3 w-3" />
                            删除
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Subtab 2: Resources ([[resources]]) */}
      {!unsupportedNotice && section === 'resources' && (
        <div className="space-y-3">
          {/* Tag Namespace Legend */}
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-[11px]">
            <span className="font-medium text-slate-600">强类型标签命名空间：</span>
            {(['secret', 'meta', 'untrusted', 'res'] as const).map((ns) => {
              const meta = REGISTRY_TAG_NAMESPACE_META[ns];
              return (
                <span
                  key={ns}
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${meta.badgeClass}`}
                >
                  {meta.prefix}* · {meta.label}
                </span>
              );
            })}
          </div>

          {resources.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-white px-4 py-10 text-center text-xs text-slate-500">
              {loading
                ? '正在加载资源注册表...'
                : '暂无资源声明，点击右上角“新建资源”添加 fs:/net:/http:/mcp:/channel: 规则。'}
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
              {resources.map((item) => {
                const enabled = item.enabled ?? true;
                return (
                  <div
                    key={item.id}
                    data-testid={`resource-card-${item.id}`}
                    className={`rounded-lg border bg-white p-4 text-xs transition ${
                      enabled ? 'border-slate-200' : 'border-slate-200 opacity-70'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <Database className="h-4 w-4 shrink-0 text-purple-600" />
                          <span className="truncate font-mono text-sm font-semibold text-slate-900">
                            {item.id}
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                              enabled
                                ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                                : 'border-slate-200 bg-slate-100 text-slate-500'
                            }`}
                          >
                            {enabled ? '启用' : '已停用'}
                          </span>
                          {item.shared && (
                            <span className="rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-blue-800">
                              shared store
                            </span>
                          )}
                          {item.max_bits !== undefined && item.max_bits !== null && (
                            <span className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-indigo-800">
                              channel · {item.max_bits} bits
                            </span>
                          )}
                        </div>
                        {item.description && (
                          <p className="mt-1 text-xs text-slate-600">{item.description}</p>
                        )}
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={enabled}
                          aria-label={`切换启用资源 ${item.id}`}
                          disabled={togglingResId === item.id}
                          onClick={() => void handleToggleResource(item)}
                          className={`relative inline-flex h-4 w-7 items-center rounded-full transition ${
                            enabled ? 'bg-emerald-500' : 'bg-slate-300'
                          } disabled:opacity-50`}
                        >
                          <span
                            className={`inline-block h-3 w-3 transform rounded-full bg-white shadow-xs transition ${
                              enabled ? 'translate-x-3.5' : 'translate-x-0.5'
                            }`}
                          />
                        </button>
                        <button
                          type="button"
                          onClick={() => openEditResModal(item)}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Pencil className="h-3 w-3" />
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteResTarget(item)}
                          className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                        >
                          <Trash2 className="h-3 w-3" />
                          删除
                        </button>
                      </div>
                    </div>

                    {/* Unified Namespaced Tags */}
                    <div className="mt-3 space-y-1.5">
                      <div className="text-[11px] font-medium text-slate-500">统一标签 (tags)</div>
                      <div className="flex flex-wrap gap-1.5">
                        {item.tags && item.tags.length > 0 ? (
                          item.tags.map((tag) => <TagNamespaceBadge key={tag} tag={tag} />)
                        ) : (
                          <span className="text-[11px] text-slate-400">无标签</span>
                        )}
                      </div>
                    </div>

                    {/* Match Shorthands */}
                    <div className="mt-3 space-y-1.5">
                      <div className="text-[11px] font-medium text-slate-500">
                        匹配简写 (match · {item.match.length})
                      </div>
                      <div className="space-y-1">
                        {item.match.map((m, idx) => (
                          <MatcherShorthandBadge key={`${m}-${idx}`} matcher={m} />
                        ))}
                      </div>
                    </div>

                    {/* Shared store / Typed channel extras */}
                    {(item.shared || (item.enum_values && item.enum_values.length > 0)) && (
                      <div className="mt-3 flex flex-wrap gap-2 border-t border-slate-100 pt-2 font-mono text-[10px] text-slate-600">
                        {item.shared && (
                          <>
                            <span>
                              write: [{(item.write_methods ?? ['PUT', 'POST', 'PATCH']).join(', ')}]
                            </span>
                            <span>
                              read: [{(item.read_methods ?? ['GET', 'HEAD']).join(', ')}]
                            </span>
                          </>
                        )}
                        {item.enum_values && item.enum_values.length > 0 && (
                          <span>enum_values: [{item.enum_values.join(', ')}]</span>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Subtab 3: Roles ([roles]) */}
      {!unsupportedNotice && section === 'roles' && (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
              <Shield className="h-3.5 w-3.5 text-indigo-600" />
              角色继承映射 ([roles] · Box::Role DAG)
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              GET / PUT / DELETE /v1/registry/roles
            </span>
          </div>
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
              <tr>
                <th className="px-4 py-2.5">角色 ID</th>
                <th className="px-3 py-2.5">用途说明</th>
                <th className="px-3 py-2.5">直接父角色 (parent_roles)</th>
                <th className="px-3 py-2.5">展开有效角色 (effective_roles)</th>
                <th className="px-3 py-2.5">已绑定主体</th>
                <th className="px-4 py-2.5 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {effectiveRoleRows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    {loading ? '正在加载角色继承表...' : '暂无角色定义，点击右上角“新建角色”添加'}
                  </td>
                </tr>
              ) : (
                effectiveRoleRows.map((role) => (
                  <tr key={role.role_id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 font-mono font-semibold text-indigo-900">
                      {role.role_id}
                    </td>
                    <td className="px-3 py-3 text-slate-700">{role.description || '-'}</td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {role.parent_roles.length > 0 ? (
                          role.parent_roles.map((p) => (
                            <span
                              key={p}
                              className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-[11px] text-indigo-800"
                            >
                              <GitFork className="h-2.5 w-2.5" />
                              {p}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-slate-400">无父角色</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {role.effective.map((er) => (
                          <span
                            key={er}
                            className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                          >
                            {er}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {role.assigned_agents.length > 0 ? (
                          role.assigned_agents.map((ag) => (
                            <span
                              key={ag}
                              className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700"
                            >
                              {ag}
                            </span>
                          ))
                        ) : (
                          <span className="text-[11px] text-slate-400">未分配</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => openEditRoleModal(role)}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Pencil className="h-3 w-3" />
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteRoleTarget(role)}
                          className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                        >
                          <Trash2 className="h-3 w-3" />
                          删除
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Create / Edit Agent Modal */}
      <Modal
        open={agentModalOpen}
        title={
          editingAgentId
            ? `编辑注册表主体：${editingAgentId}`
            : '新建注册表主体 (PUT /v1/registry/agents/{id})'
        }
        onClose={() => setAgentModalOpen(false)}
        maxWidthClass="max-w-xl"
      >
        <form onSubmit={(e) => void handleSaveAgent(e)} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-agent-id">
                主体 ID (id)
              </label>
              <input
                id="reg-agent-id"
                type="text"
                required
                disabled={Boolean(editingAgentId)}
                value={agentIdInput}
                onChange={(e) => setAgentIdInput(e.target.value)}
                placeholder="例如：agent-worker-01"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-agent-desc">
                用途说明 (description)
              </label>
              <input
                id="reg-agent-desc"
                type="text"
                value={agentDescInput}
                onChange={(e) => setAgentDescInput(e.target.value)}
                placeholder="主体职责说明"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-800">工作区与直接角色归属</span>
              <div className="inline-flex rounded border border-slate-200 bg-white p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setAgentScopeMode('single')}
                  className={`rounded px-2 py-0.5 font-medium ${
                    agentScopeMode === 'single' ? 'bg-slate-900 text-white' : 'text-slate-600'
                  }`}
                >
                  单工作区 / 全局
                </button>
                <button
                  type="button"
                  onClick={() => setAgentScopeMode('multi')}
                  className={`rounded px-2 py-0.5 font-medium ${
                    agentScopeMode === 'multi' ? 'bg-slate-900 text-white' : 'text-slate-600'
                  }`}
                >
                  多工作区映射 (workspaces)
                </button>
              </div>
            </div>

            {agentScopeMode === 'single' ? (
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-600" htmlFor="reg-agent-ws">
                    工作区 ID（留空表示全局）
                  </label>
                  <input
                    id="reg-agent-ws"
                    type="text"
                    value={agentSingleWs}
                    onChange={(e) => setAgentSingleWs(e.target.value)}
                    placeholder="team-dev"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <div>
                  <label
                    className="mb-1 block text-[11px] text-slate-600"
                    htmlFor="reg-agent-roles"
                  >
                    直接角色列表 (roles，逗号分隔)
                  </label>
                  <input
                    id="reg-agent-roles"
                    type="text"
                    value={agentSingleRoles}
                    onChange={(e) => setAgentSingleRoles(e.target.value)}
                    placeholder="coder, reviewer"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                {agentMultiWorkspaces.map((row, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-2">
                    <input
                      type="text"
                      aria-label={`多工作区 ${idx + 1} ID`}
                      value={row.workspace}
                      onChange={(e) =>
                        setAgentMultiWorkspaces((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, workspace: e.target.value } : item,
                          ),
                        )
                      }
                      placeholder="workspace_id"
                      className="col-span-5 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                    />
                    <input
                      type="text"
                      aria-label={`多工作区 ${idx + 1} 角色`}
                      value={row.roles}
                      onChange={(e) =>
                        setAgentMultiWorkspaces((prev) =>
                          prev.map((item, i) =>
                            i === idx ? { ...item, roles: e.target.value } : item,
                          ),
                        )
                      }
                      placeholder="roles (逗号分隔)"
                      className="col-span-6 rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                    />
                    <button
                      type="button"
                      disabled={agentMultiWorkspaces.length <= 1}
                      onClick={() =>
                        setAgentMultiWorkspaces((prev) => prev.filter((_, i) => i !== idx))
                      }
                      className="col-span-1 rounded border border-slate-200 bg-white p-1 text-slate-400 hover:text-rose-600 disabled:opacity-40"
                    >
                      <Trash2 className="mx-auto h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() =>
                    setAgentMultiWorkspaces((prev) => [...prev, { workspace: '', roles: '' }])
                  }
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-50"
                >
                  <Plus className="h-3 w-3" />
                  添加工作区绑定
                </button>
                <div className="pt-1">
                  <label
                    className="mb-1 block text-[11px] font-medium text-slate-700"
                    htmlFor="reg-agent-multi-global-roles"
                  >
                    全局附加角色 (可选，所有工作区共享，逗号分隔)
                  </label>
                  <input
                    id="reg-agent-multi-global-roles"
                    type="text"
                    value={agentSingleRoles}
                    onChange={(e) => setAgentSingleRoles(e.target.value)}
                    placeholder="留空或填写全局角色，如 reviewer"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
            )}
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-agent-endpoint">
              对等网络端点 (endpoint，可选，多端点以逗号分隔，支持 IPv6 [::1]:8443)
            </label>
            <input
              id="reg-agent-endpoint"
              type="text"
              value={agentEndpointInput}
              onChange={(e) => setAgentEndpointInput(e.target.value)}
              placeholder="agent-b.internal:8443"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
          </div>

          <label className="flex items-start gap-2 rounded border border-slate-200 bg-slate-50 p-2.5">
            <input
              type="checkbox"
              checked={agentRequireDeleg}
              onChange={(e) => setAgentRequireDeleg(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              <strong className="text-slate-800">强制要求任务委托单 (require_delegation)</strong>
              <span className="block text-[11px] text-slate-500">
                启用后，该主体的常规业务工作负载动作必须携带有效的任务委托单 (Delegation Permit)。
              </span>
            </span>
          </label>

          {agentFormError && (
            <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {agentFormError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setAgentModalOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={savingAgent}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {savingAgent ? '保存中...' : '保存主体'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Agent Confirmation Modal */}
      <Modal
        open={Boolean(deleteAgentTarget)}
        title={`确认删除注册表主体：${deleteAgentTarget?.id ?? ''}`}
        onClose={() => setDeleteAgentTarget(null)}
      >
        {deleteAgentTarget && (
          <div className="space-y-3.5 text-xs text-slate-700">
            <p>
              将调用{' '}
              <code className="rounded bg-slate-100 px-1 font-mono">
                DELETE /v1/registry/agents/{deleteAgentTarget.id}
              </code>
              ，移除主体配置并原子递增 Security Model Bundle 版本。
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDeleteAgentTarget(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                disabled={deletingAgent}
                onClick={() => void handleConfirmDeleteAgent()}
                className="rounded bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingAgent ? '删除中...' : '确认删除主体'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Create / Edit Resource Modal */}
      <Modal
        open={resModalOpen}
        title={
          editingResId
            ? `编辑注册表资源：${editingResId}`
            : '新建注册表资源 (PUT /v1/registry/resources/{id})'
        }
        onClose={() => setResModalOpen(false)}
        maxWidthClass="max-w-2xl"
      >
        <form onSubmit={(e) => void handleSaveResource(e)} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-res-id">
                资源 ID (id)
              </label>
              <input
                id="reg-res-id"
                type="text"
                required
                disabled={Boolean(editingResId)}
                value={resIdInput}
                onChange={(e) => setResIdInput(e.target.value)}
                placeholder="例如：billing-api 或 env-files"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-res-desc">
                用途说明 (description)
              </label>
              <input
                id="reg-res-desc"
                type="text"
                value={resDescInput}
                onChange={(e) => setResDescInput(e.target.value)}
                placeholder="描述该资源的资产范围与分类标签"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-res-match">
              匹配简写列表 (match，每行一条：fs: / net: / http: / mcp: / channel:)
            </label>
            <textarea
              id="reg-res-match"
              rows={3}
              required
              value={resMatchText}
              onChange={(e) => setResMatchText(e.target.value)}
              placeholder={'fs:/workspace/migrations/**\nhttp:POST api.internal/v1/**\nmcp:prod-pay/*'}
              className="w-full rounded border border-slate-300 p-2 font-mono text-xs"
            />
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="reg-res-tags">
              统一标签 (tags，逗号分隔；强制命名空间：secret:* / meta:* / untrusted:* / res:*)
            </label>
            <input
              id="reg-res-tags"
              type="text"
              value={resTagsInput}
              onChange={(e) => setResTagsInput(e.target.value)}
              placeholder="secret:env:prod, meta:private, res:vault"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
            {previewParsedTags.length > 0 && (
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {previewParsedTags.map((tag) => (
                  <TagNamespaceBadge key={tag} tag={tag} />
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <label className="inline-flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={resEnabledInput}
                onChange={(e) => setResEnabledInput(e.target.checked)}
              />
              启用该资源条目
            </label>
            <label className="inline-flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={resSharedInput}
                onChange={(e) => setResSharedInput(e.target.checked)}
              />
              共享外部存储 (shared = true)
            </label>
          </div>

          {resSharedInput && (
            <div className="grid grid-cols-1 gap-2.5 rounded border border-blue-200 bg-blue-50/50 p-2.5 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-slate-700">write_methods</label>
                <input
                  type="text"
                  value={resWriteMethodsInput}
                  onChange={(e) => setResWriteMethodsInput(e.target.value)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-slate-700">read_methods</label>
                <input
                  type="text"
                  value={resReadMethodsInput}
                  onChange={(e) => setResReadMethodsInput(e.target.value)}
                  className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
                />
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-2.5 rounded border border-slate-200 bg-slate-50 p-2.5 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-[11px] text-slate-600" htmlFor="reg-res-enum">
                类型化通道枚举值 (enum_values，仅 channel:* 可选)
              </label>
              <input
                id="reg-res-enum"
                type="text"
                value={resEnumValuesInput}
                onChange={(e) => setResEnumValuesInput(e.target.value)}
                placeholder="pending, success, failed"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-600" htmlFor="reg-res-max-enum">
                通道枚举基数上限 (max_enum_size，可选)
              </label>
              <input
                id="reg-res-max-enum"
                type="number"
                step={1}
                min={2}
                value={resMaxEnumSizeInput}
                onChange={(e) => setResMaxEnumSizeInput(e.target.value)}
                placeholder="4"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-600" htmlFor="reg-res-bits">
                通道比特预算上限 (max_bits，仅 channel:* 可选)
              </label>
              <input
                id="reg-res-bits"
                type="number"
                step="any"
                min={0}
                value={resMaxBitsInput}
                onChange={(e) => setResMaxBitsInput(e.target.value)}
                placeholder="8"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs"
              />
            </div>
          </div>

          {resFormError && (
            <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {resFormError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setResModalOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={savingRes}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {savingRes ? '保存中...' : '保存资源'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Resource Confirmation Modal */}
      <Modal
        open={Boolean(deleteResTarget)}
        title={`确认删除注册表资源：${deleteResTarget?.id ?? ''}`}
        onClose={() => setDeleteResTarget(null)}
      >
        {deleteResTarget && (
          <div className="space-y-3.5 text-xs text-slate-700">
            <p>
              将调用{' '}
              <code className="rounded bg-slate-100 px-1 font-mono">
                DELETE /v1/registry/resources/{deleteResTarget.id}
              </code>
              ，移除该资源匹配规则及其标签（
              <span className="font-mono">{(deleteResTarget.tags ?? []).join(', ') || '-'}</span>）。
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDeleteResTarget(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                disabled={deletingRes}
                onClick={() => void handleConfirmDeleteResource()}
                className="rounded bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingRes ? '删除中...' : '确认删除资源'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Create / Edit Role Modal */}
      <Modal
        open={roleModalOpen}
        title={
          editingRoleId
            ? `编辑角色继承：${editingRoleId}`
            : '新建角色继承 (PUT /v1/registry/roles/{id})'
        }
        onClose={() => setRoleModalOpen(false)}
      >
        <form onSubmit={(e) => void handleSaveRole(e)} className="space-y-3.5 text-xs">
          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="role-modal-id">
              角色 ID (role_id)
            </label>
            <input
              id="role-modal-id"
              type="text"
              required
              disabled={Boolean(editingRoleId)}
              value={roleIdInput}
              onChange={(e) => setRoleIdInput(e.target.value)}
              placeholder="例如：security-auditor 或 deployer"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
            />
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="role-modal-desc">
              角色说明 (description)
            </label>
            <input
              id="role-modal-desc"
              type="text"
              value={roleDescInput}
              onChange={(e) => setRoleDescInput(e.target.value)}
              placeholder="描述该角色职责边界"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div>
            <div className="mb-1.5 font-medium text-slate-700">
              直接父角色继承 (parent_roles，服务端校验无环；direct_roles 不随继承传递)
            </div>
            {effectiveRoleRows.filter((r) => r.role_id !== (editingRoleId ?? roleIdInput.trim()))
              .length === 0 ? (
              <div className="rounded border border-dashed border-slate-200 px-3 py-2 text-[11px] text-slate-400">
                暂无可选父角色
              </div>
            ) : (
              <div className="flex flex-wrap gap-2 rounded border border-slate-200 bg-slate-50 p-2.5">
                {effectiveRoleRows
                  .filter((r) => r.role_id !== (editingRoleId ?? roleIdInput.trim()))
                  .map((r) => (
                    <label
                      key={r.role_id}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px] text-slate-800"
                    >
                      <input
                        type="checkbox"
                        checked={roleParentsInput.includes(r.role_id)}
                        onChange={() => toggleParentRole(r.role_id)}
                      />
                      {r.role_id}
                    </label>
                  ))}
              </div>
            )}
          </div>

          {roleFormError && (
            <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800">
              {roleFormError}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setRoleModalOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={savingRole}
              className="rounded bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {savingRole ? '保存中...' : '保存角色'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Role Confirmation Modal */}
      <Modal
        open={Boolean(deleteRoleTarget)}
        title={`确认删除角色：${deleteRoleTarget?.role_id ?? ''}`}
        onClose={() => setDeleteRoleTarget(null)}
      >
        {deleteRoleTarget && (
          <div className="space-y-3.5 text-xs text-slate-700">
            <p>
              删除角色{' '}
              <code className="rounded bg-slate-100 px-1 font-mono">
                {deleteRoleTarget.role_id}
              </code>{' '}
              将同时从子角色继承与主体注册表中移除（当前关联{' '}
              <strong>{deleteRoleTarget.assigned_agents.length}</strong> 个主体）。
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDeleteRoleTarget(null)}
                className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
              >
                取消
              </button>
              <button
                type="button"
                disabled={deletingRole}
                onClick={() => void handleConfirmDeleteRole()}
                className="rounded bg-rose-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingRole ? '删除中...' : '确认删除角色'}
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Registry Rollback Modal */}
      <Modal
        open={rollbackOpen}
        title="Security Model Bundle 回滚 (POST /v1/registry/rollback)"
        onClose={() => setRollbackOpen(false)}
        maxWidthClass="max-w-lg"
      >
        <div className="space-y-3.5 text-xs text-slate-700">
          <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-amber-950">
            <strong>运行状态保留说明：</strong>
            模型回滚仅恢复历史版本的注册表 (Registry) 与策略文档，绝不擦除已发生的主体/对象污点、已消费的一次性审批单{' '}
            <code className="font-mono">nonce</code>、已吊销密钥或已扣减的通道比特预算。
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="rollback-target-gen">
              选择目标历史版本
            </label>
            <select
              id="rollback-target-gen"
              value={rollbackTargetGen ?? ''}
              onChange={(e) => setRollbackTargetGen(Number(e.target.value))}
              className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              {historyItems.map((h) => (
                <option key={h.generation} value={h.generation}>
                  gen-{h.generation} · {shortHash(h.model_hash || h.policy_hash)} ·{' '}
                  {h.comment || '无说明'} ({formatNsTime(h.created_at_ns)})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="mb-1 block font-medium text-slate-700" htmlFor="rollback-comment">
              回滚说明 (comment)
            </label>
            <input
              id="rollback-comment"
              type="text"
              value={rollbackComment}
              onChange={(e) => setRollbackComment(e.target.value)}
              placeholder="例如：恢复上一稳定注册表配置"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setRollbackOpen(false)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700"
            >
              取消
            </button>
            <button
              type="button"
              disabled={rollingBack || rollbackTargetGen === null}
              onClick={() => void handleConfirmRollback()}
              className="rounded bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
            >
              {rollingBack ? '回滚中...' : '确认回滚模型'}
            </button>
          </div>
        </div>
      </Modal>

      {/* Raw registry.toml Preview Drawer */}
      <Drawer
        open={tomlDrawerOpen}
        title="权威 registry.toml 导出预览"
        subtitle={
          registryData
            ? `gen-${registryData.generation} · model_hash ${shortHash(registryData.model_hash)}`
            : undefined
        }
        onClose={() => setTomlDrawerOpen(false)}
      >
        <div className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-slate-500">
              当前生效世界注册表 TOML 快照（只读）
            </span>
            <CopyButton text={registryData?.toml || '# empty registry'} label="复制 registry.toml" />
          </div>
          <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
            {registryData?.toml || '# empty registry'}
          </pre>
        </div>
      </Drawer>
    </div>
  );
}
