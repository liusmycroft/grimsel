import type { AgentAsset, DboxHealth, ProtectionState } from "./contracts";
import { isManagedGrimselProvider } from "./identity";

export interface ComposerPillOverviewSnapshot {
  readonly reachable: boolean;
  readonly error: string | null;
  readonly protectionState: ProtectionState;
  readonly protectionReason: string | null;
  readonly launchError: string | null;
  readonly health: DboxHealth | null;
  readonly agent: AgentAsset | null;
}

export interface ComposerPillPresentation {
  readonly icon: string;
  readonly label: string;
  readonly title: string;
}

export function isHealthStorageError(health: DboxHealth | null | undefined): boolean {
  if (!health) {
    return false;
  }
  return health.status === "storage_error" || Boolean(health.storage_error);
}

export function isHealthUnhealthy(health: DboxHealth | null | undefined): boolean {
  if (!health) {
    return false;
  }
  return health.poisoned || isHealthStorageError(health) || health.status !== "ok";
}

export function getHealthErrorMessage(health: DboxHealth | null | undefined): string | null {
  if (!health) {
    return null;
  }
  if (health.poisoned) {
    return health.storage_error ?? "dbox-server authorizer is poisoned";
  }
  if (isHealthStorageError(health)) {
    return health.storage_error ?? "dbox-server reported storage_error (durable storage failure)";
  }
  if (health.status !== "ok") {
    return `dbox-server reported unhealthy status (${health.status})`;
  }
  return null;
}

export function buildAgentListKey(agent: {
  readonly agent_id: string;
  readonly workspace_id?: string | null;
  readonly group_id?: string | null;
  readonly instance_id?: string | null;
}): string {
  const ws = agent.workspace_id || agent.group_id || "default";
  const inst = agent.instance_id ?? "";
  return `${agent.agent_id}@${ws}:${inst}`;
}

/**
 * Resolves the focused workspace agent using the composite instance key rather than bare `agent_id`,
 * so simultaneous instances sharing an `agent_id` select and inspect independently.
 */
export function resolveFocusedWorkspaceAgent(params: {
  readonly workspaceAgents: readonly AgentAsset[];
  readonly selectedAgentKey: string | null;
  readonly fallbackAgent?: AgentAsset | null;
}): AgentAsset | null {
  if (params.selectedAgentKey) {
    const exactInstance = params.workspaceAgents.find(
      (agent) => buildAgentListKey(agent) === params.selectedAgentKey,
    );
    if (exactInstance) {
      return exactInstance;
    }
  }
  return params.fallbackAgent ?? params.workspaceAgents[0] ?? null;
}

export function isAgentRowSelected(
  item: AgentAsset,
  focusedAgent: AgentAsset | null,
  selectedAgentKey: string | null,
): boolean {
  const itemKey = buildAgentListKey(item);
  if (selectedAgentKey) {
    return itemKey === selectedAgentKey;
  }
  if (focusedAgent) {
    return itemKey === buildAgentListKey(focusedAgent);
  }
  return false;
}

export interface AgentWideActionScope {
  readonly agentId: string;
  readonly instanceCount: number;
  readonly scopeNotice: string;
}

/**
 * Describes the principal-wide impact of quarantine, unquarantine, and risk-reset actions,
 * highlighting when multiple simultaneous instances share the same Grimsel `agent_id`.
 */
export function describeAgentWideActionScope(
  focusedAgent: AgentAsset | null,
  workspaceAgents: readonly AgentAsset[],
): AgentWideActionScope | null {
  if (!focusedAgent) {
    return null;
  }
  const matchingInstances = workspaceAgents.filter(
    (item) => item.agent_id === focusedAgent.agent_id,
  );
  const instanceCount = Math.max(1, matchingInstances.length);
  const scopeNotice =
    instanceCount > 1
      ? `作用域：按 Agent ID (${focusedAgent.agent_id}) 全局生效，将同时影响共享该标识的 ${instanceCount} 个并发实例。`
      : `作用域：按 Agent ID (${focusedAgent.agent_id}) 全局生效（隔离、解除隔离与风险重置作用于该主体而非单个进程实例）。`;
  return {
    agentId: focusedAgent.agent_id,
    instanceCount,
    scopeNotice,
  };
}

function countTaints(agent: AgentAsset | null | undefined): number {
  if (!agent?.taints) {
    return 0;
  }
  return agent.taints.conf.length + agent.taints.integ.length;
}

/**
 * Pure presentation logic for GrimselComposerPill:
 * - Returns `null` (hides pill completely) for ordinary non-managed providers
 *   unless they explicitly have a verified active Grimsel session (`agent !== null`).
 * - For managed `grimsel-*` providers, reflects truthful Grimsel heartbeat / launch state:
 *   `starting`, `protected`, `degraded`, `quarantined`, `failed`.
 */
export function resolveComposerPillPresentation(params: {
  readonly provider: string | null | undefined;
  readonly agentStatus?: string | null;
  readonly isLoading: boolean;
  readonly isError: boolean;
  readonly overview?: ComposerPillOverviewSnapshot | null;
}): ComposerPillPresentation | null {
  const isManagedProvider = isManagedGrimselProvider(params.provider);

  if (!isManagedProvider) {
    // Ordinary Paseo agents stay clean: hide pill completely unless explicitly
    // backed by a verified Grimsel session record (e.g. opt-in legacy wrap).
    const overview = params.overview;
    if (!overview || !overview.agent || overview.protectionState === "unmanaged") {
      return null;
    }
  }

  if (params.isLoading && !params.overview) {
    return {
      icon: "Shield",
      label: "Grimsel · 启动中",
      title: "正在查询 Grimsel 受控状态...",
    };
  }

  const overview = params.overview;
  if (params.isError || !overview) {
    return {
      icon: "ShieldOff",
      label: "Grimsel · 降级",
      title: "无法查询 Grimsel 控制面状态",
    };
  }

  const grimselAgent = overview.agent;
  const controlPlaneGen = overview.health?.generation;
  const agentGen = grimselAgent?.policy_generation;
  const genTag =
    agentGen != null && controlPlaneGen != null && agentGen !== controlPlaneGen
      ? `gen-${agentGen}/G${controlPlaneGen}`
      : `gen-${agentGen ?? controlPlaneGen ?? 0}`;
  const genDetail =
    controlPlaneGen != null && agentGen != null
      ? `Agent gen-${agentGen} / Grimsel gen-${controlPlaneGen}`
      : `Grimsel gen-${controlPlaneGen ?? 0}`;

  const effectiveState: ProtectionState =
    overview.protectionState === "starting" && params.agentStatus === "error"
      ? "failed"
      : overview.protectionState;

  switch (effectiveState) {
    case "unmanaged":
      return null;

    case "failed": {
      const detail =
        overview.launchError ?? overview.protectionReason ?? "Grimsel Box 启动失败";
      return {
        icon: "ShieldOff",
        label: "Grimsel · 启动失败",
        title: detail,
      };
    }

    case "quarantined": {
      const denyPart =
        grimselAgent && grimselAgent.deny_count > 0 ? ` · Deny ${grimselAgent.deny_count}` : "";
      return {
        icon: "ShieldAlert",
        label: `Grimsel · 已隔离${denyPart}`,
        title: grimselAgent
          ? `Agent ${grimselAgent.agent_id} 已被隔离 | ${genDetail}`
          : "Agent 已被 Grimsel 隔离",
      };
    }

    case "degraded": {
      const healthStorageError = isHealthStorageError(overview.health);
      const healthUnhealthy = isHealthUnhealthy(overview.health);
      const reason =
        overview.protectionReason ??
        overview.error ??
        getHealthErrorMessage(overview.health) ??
        (!overview.reachable ? "Grimsel 离线" : "心跳异常");
      const shortReason = !overview.reachable
        ? "Grimsel 离线"
        : overview.health?.poisoned
          ? "Grimsel 异常"
          : healthStorageError
            ? "存储异常"
            : healthUnhealthy
              ? `状态异常 (${overview.health?.status})`
              : grimselAgent?.status === "offline"
                ? "心跳离线"
                : "心跳异常";
      return {
        icon: "AlertTriangle",
        label: `Grimsel · 降级 (${shortReason})`,
        title: `受控状态降级: ${reason}`,
      };
    }

    case "starting":
      return {
        icon: "Shield",
        label: "Grimsel · 启动中",
        title:
          overview.protectionReason ??
          `等待 Grimsel Box 向 Grimsel 上报首次心跳 | ${genDetail}`,
      };

    case "protected": {
      const taintCount = countTaints(grimselAgent);
      const denyCount = grimselAgent?.deny_count ?? 0;
      const denyPart = denyCount > 0 ? ` · Deny ${denyCount}` : "";
      const taintLabel = taintCount > 0 ? `污点 ${taintCount}` : "Clean";
      const hasAlert = taintCount > 0 || denyCount > 0;
      return {
        icon: hasAlert ? "ShieldAlert" : "ShieldCheck",
        label: `Grimsel · ${genTag} · ${taintLabel}${denyPart}`,
        title: `Grimsel 受控运行中 | ${genDetail} | ${taintLabel} | Deny ${denyCount}`,
      };
    }
  }
}
