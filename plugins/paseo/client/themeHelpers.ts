import type { PluginTheme } from "@getpaseo/plugin";
import type {
  AgentAsset,
  GroupSummary,
  ProtectionState,
  TaintLabel,
} from "../shared/contracts";
import {
  type ConsoleDeepLinkTarget,
  buildConsoleDeepLink as buildConsoleDeepLinkBase,
  isValidHttpUrl,
} from "../shared/identity";
import { DEFAULT_WEB_CONSOLE_URL } from "../shared/settings";
import { openExternal } from "./web";

export interface ResolvedFontSizes {
  readonly sm: number;
  readonly base: number;
  readonly lg: number;
  readonly xl: number;
  readonly xxl: number;
  readonly content: number;
  readonly code: number;
}

export function resolveFontSizes(theme: PluginTheme): ResolvedFontSizes {
  const f = theme.fontSize;
  const base = f?.base ?? 14;
  return {
    sm: f?.sm ?? 12,
    base,
    lg: f?.lg ?? 16,
    xl: f?.xl ?? 20,
    xxl: f?.["2xl"] ?? 24,
    content: f?.content ?? base,
    code: f?.code ?? 12,
  };
}

export type StatusTone = "success" | "warning" | "danger" | "accent" | "muted";

export interface BadgePalette {
  readonly backgroundColor: string;
  readonly borderColor: string;
  readonly textColor: string;
  readonly dotColor: string;
}

export function getTonePalette(theme: PluginTheme, tone: StatusTone): BadgePalette {
  const c = theme.colors;
  switch (tone) {
    case "success":
      return {
        backgroundColor: c.surface2,
        borderColor: c.statusSuccess,
        textColor: c.statusSuccess,
        dotColor: c.statusSuccess,
      };
    case "warning":
      return {
        backgroundColor: c.surface2,
        borderColor: c.statusWarning,
        textColor: c.statusWarning,
        dotColor: c.statusWarning,
      };
    case "danger":
      return {
        backgroundColor: c.surface2,
        borderColor: c.statusDanger,
        textColor: c.statusDanger,
        dotColor: c.statusDanger,
      };
    case "accent":
      return {
        backgroundColor: c.accent,
        borderColor: c.accent,
        textColor: c.accentForeground,
        dotColor: c.accentForeground,
      };
    case "muted":
    default:
      return {
        backgroundColor: c.surface2,
        borderColor: c.border,
        textColor: c.foregroundMuted,
        dotColor: c.foregroundMuted,
      };
  }
}

export function getTaintCount(taints: TaintLabel | null | undefined): number {
  if (!taints) return 0;
  return taints.conf.length + taints.integ.length;
}

export function getAgentStatusTone(agent: AgentAsset | null | undefined): StatusTone {
  if (!agent) return "muted";
  if (agent.quarantined) return "danger";
  if (agent.status === "offline") return "muted";
  if (getTaintCount(agent.taints) > 0 || agent.deny_count > 0 || agent.risk > 0) {
    return "warning";
  }
  return "success";
}

export function getProtectionStateTone(state: ProtectionState | null | undefined): StatusTone {
  switch (state) {
    case "protected":
      return "success";
    case "starting":
      return "accent";
    case "degraded":
      return "warning";
    case "quarantined":
    case "failed":
      return "danger";
    case "unmanaged":
    default:
      return "muted";
  }
}

export function getProtectionStateLabel(state: ProtectionState | null | undefined): string {
  switch (state) {
    case "protected":
      return "已受控 (Protected)";
    case "starting":
      return "启动中 · 待心跳 (Starting)";
    case "degraded":
      return "已降级 (Degraded)";
    case "quarantined":
      return "已隔离 (Quarantined)";
    case "failed":
      return "启动失败 (Failed)";
    case "unmanaged":
    default:
      return "未纳管";
  }
}

export function getDecisionTone(decision: "allow" | "deny"): StatusTone {
  return decision === "deny" ? "danger" : "success";
}

export function formatShortHash(hash: string | null | undefined, length = 12): string {
  if (!hash || hash.trim().length === 0) return "--";
  const trimmed = hash.trim();
  if (trimmed.length <= length) return trimmed;
  return `${trimmed.slice(0, length)}…`;
}

export function formatTimestampNs(tsNs: number | null | undefined, includeDate = false): string {
  if (tsNs == null || !Number.isFinite(tsNs) || tsNs <= 0) return "--";
  const ms = Math.floor(tsNs / 1_000_000);
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "--";
  const pad = (n: number) => String(n).padStart(2, "0");
  const time = `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  if (!includeDate) return time;
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${time}`;
}

export function formatRelativeNs(tsNs: number | null | undefined): string {
  if (tsNs == null || !Number.isFinite(tsNs) || tsNs <= 0) return "未知";
  const diffSec = Math.max(0, Math.floor((Date.now() - tsNs / 1_000_000) / 1000));
  if (diffSec < 10) return "刚刚";
  if (diffSec < 60) return `${diffSec}s 前`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m 前`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}h 前`;
  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay}d 前`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "--";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

export interface EgressBudgetSummary {
  readonly used: number;
  readonly reserved: number;
  readonly max: number;
  readonly percent: number;
  readonly tone: StatusTone;
}

export function computeEgressBudget(
  group: GroupSummary | null | undefined,
): EgressBudgetSummary | null {
  if (!group) return null;
  const max = group.egress_budget_max_bytes;
  if (max == null || !Number.isFinite(max) || max <= 0) return null;
  const used = Math.max(0, group.egress_budget_used_bytes ?? 0);
  const reserved = Math.max(0, group.egress_budget_reserved_bytes ?? 0);
  const total = used + reserved;
  const percent = Math.min(100, Math.round((total / max) * 100));
  const tone: StatusTone =
    percent >= 90 ? "danger" : percent >= 70 ? "warning" : "success";
  return { used, reserved, max, percent, tone };
}

export type { ConsoleDeepLinkTarget };

export function buildConsoleDeepLink(
  rawBaseUrl: string | null | undefined,
  target?: ConsoleDeepLinkTarget,
): string {
  return buildConsoleDeepLinkBase(rawBaseUrl, target, DEFAULT_WEB_CONSOLE_URL);
}

export function parseStrictPositiveInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) {
    return null;
  }
  return parsed;
}

export interface BrowserNavigationLike {
  readonly openBrowser?: (input: {
    readonly url: string;
    readonly workspaceId: string;
    readonly serverId?: string;
  }) => void;
}

export async function openWebConsoleUrl(
  url: string,
  options?: {
    workspaceId?: string;
    navigation?: BrowserNavigationLike;
  },
): Promise<void> {
  if (!isValidHttpUrl(url)) {
    throw new Error("无效的 Web 控制台地址，仅允许 http:// 或 https://");
  }
  if (options?.navigation?.openBrowser && options.workspaceId) {
    options.navigation.openBrowser({
      url,
      workspaceId: options.workspaceId,
    });
    return;
  }
  await openExternal(url);
}

export function getErrorMessage(error: unknown, fallback = "操作失败"): string {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  if (typeof error === "string" && error.trim().length > 0) {
    return error;
  }
  return fallback;
}

export const grimselQueryKeys = {
  all: ["grimsel"] as const,
  allAgentOverviews: ["grimsel", "agent-overview"] as const,
  agentOverview: (
    dboxUrl: string,
    paseoAgentId?: string | null,
    workspaceId?: string | null,
    provider?: string | null,
    grimselAgentId?: string | null,
  ) =>
    [
      "grimsel",
      "agent-overview",
      dboxUrl,
      paseoAgentId ?? "",
      workspaceId ?? "",
      provider ?? "",
      grimselAgentId ?? "",
    ] as const,
  allAssets: ["grimsel", "assets"] as const,
  assets: (dboxUrl: string, groupId?: string, status?: "online" | "offline") =>
    ["grimsel", "assets", dboxUrl, groupId ?? "", status ?? ""] as const,
  allPolicies: ["grimsel", "policies"] as const,
  policies: (dboxUrl: string) => ["grimsel", "policies", dboxUrl] as const,
  health: (dboxUrl: string) => ["grimsel", "health", dboxUrl] as const,
  configStatus: ["grimsel", "config-status"] as const,
} as const;
