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
      const reason =
        overview.protectionReason ??
        overview.error ??
        (!overview.reachable ? "Grimsel 离线" : "心跳异常");
      const shortReason = !overview.reachable
        ? "Grimsel 离线"
        : grimselAgent?.status === "offline"
          ? "心跳离线"
          : overview.health?.poisoned
            ? "Grimsel 异常"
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
