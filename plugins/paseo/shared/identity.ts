export const MAX_GRIMSEL_ID_LENGTH = 128;

export const ALLOWED_URL_PROTOCOLS = ["http:", "https:"] as const;

export const MANAGED_GRIMSEL_PROVIDERS = [
  "grimsel-claude",
  "grimsel-codex",
  "grimsel-opencode",
] as const;

export type ManagedGrimselProviderId = (typeof MANAGED_GRIMSEL_PROVIDERS)[number];

export interface ManagedGrimselProviderSpec {
  readonly id: ManagedGrimselProviderId;
  readonly label: string;
  readonly description: string;
  readonly defaultCommand: readonly [string, ...string[]];
  readonly envCommandVar: string;
  readonly templateKey: "claude" | "codex" | "opencode";
}

export const MANAGED_GRIMSEL_PROVIDER_SPECS: readonly ManagedGrimselProviderSpec[] = [
  {
    id: "grimsel-claude",
    label: "Claude Code · Grimsel",
    description: "Claude Code (ACP) running inside Grimsel Box with Grimsel policy enforcement.",
    defaultCommand: ["claude-agent-acp"],
    envCommandVar: "GRIMSEL_PASEO_CLAUDE_ACP_CMD",
    templateKey: "claude",
  },
  {
    id: "grimsel-codex",
    label: "Codex · Grimsel",
    description: "Codex (ACP) running inside Grimsel Box with Grimsel policy enforcement.",
    defaultCommand: ["codex-acp"],
    envCommandVar: "GRIMSEL_PASEO_CODEX_ACP_CMD",
    templateKey: "codex",
  },
  {
    id: "grimsel-opencode",
    label: "OpenCode · Grimsel",
    description: "OpenCode (ACP) running inside Grimsel Box with Grimsel policy enforcement.",
    defaultCommand: ["opencode", "acp"],
    envCommandVar: "GRIMSEL_PASEO_OPENCODE_ACP_CMD",
    templateKey: "opencode",
  },
] as const;

const MANAGED_PROVIDER_SET = new Set<string>(MANAGED_GRIMSEL_PROVIDERS);

export function isManagedGrimselProvider(
  provider: string | null | undefined,
): provider is ManagedGrimselProviderId {
  if (!provider) {
    return false;
  }
  return MANAGED_PROVIDER_SET.has(provider.trim().toLowerCase());
}

export function sanitizeGrimselSegment(raw: string | null | undefined, fallback: string, maxLength = 96): string {
  const cleaned = (raw ?? "")
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = cleaned.length > 0 ? cleaned : fallback;
  return base.slice(0, maxLength);
}

export function buildGrimselAgentId(provider: string, agentId: string): string {
  const safeProvider = sanitizeGrimselSegment(provider, "agent", 24);
  const safeAgent = sanitizeGrimselSegment(agentId, "unknown", MAX_GRIMSEL_ID_LENGTH);
  const prefix = `paseo-${safeProvider}-`;
  const remaining = Math.max(1, MAX_GRIMSEL_ID_LENGTH - prefix.length);
  return `${prefix}${safeAgent.slice(0, remaining)}`;
}

export function buildGrimselGroupId(
  groupMode: "per-workspace" | "fixed",
  workspaceId: string | null | undefined,
  fixedGroupId: string,
): string {
  if (groupMode === "fixed") {
    return sanitizeGrimselSegment(fixedGroupId, "paseo", MAX_GRIMSEL_ID_LENGTH);
  }
  if (workspaceId && workspaceId.trim().length > 0) {
    const prefix = "paseo-ws-";
    const remaining = Math.max(1, MAX_GRIMSEL_ID_LENGTH - prefix.length);
    return `${prefix}${sanitizeGrimselSegment(workspaceId, "default", remaining)}`;
  }
  return sanitizeGrimselSegment(fixedGroupId, "paseo", MAX_GRIMSEL_ID_LENGTH);
}

export function buildGrimselConversationId(workspaceId: string | null | undefined, agentId: string): string {
  if (workspaceId && workspaceId.trim().length > 0) {
    return sanitizeGrimselSegment(workspaceId, "workspace", MAX_GRIMSEL_ID_LENGTH);
  }
  return sanitizeGrimselSegment(agentId, "agent", MAX_GRIMSEL_ID_LENGTH);
}

export function isValidHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function normalizeBaseUrl(raw: string): string {
  const parsed = new URL(raw.trim());
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

export interface ConsoleDeepLinkTarget {
  readonly panel?: "panel1" | "panel2";
  readonly tab?: string;
}

export function buildConsoleDeepLink(
  rawBaseUrl: string | null | undefined,
  target?: ConsoleDeepLinkTarget,
  fallbackUrl = "http://127.0.0.1:8000",
): string {
  const candidate =
    rawBaseUrl && isValidHttpUrl(rawBaseUrl)
      ? normalizeBaseUrl(rawBaseUrl)
      : fallbackUrl;
  const normalized = normalizeBaseUrl(candidate);
  if (!target?.panel && !target?.tab) {
    return normalized;
  }
  const parsed = new URL(normalized);
  if (target.panel) {
    parsed.searchParams.set("panel", target.panel);
  }
  if (target.tab) {
    parsed.searchParams.set("tab", target.tab);
  }
  return parsed.toString();
}
