import os from "node:os";
import path from "node:path";
import { sanitizeGrimselSegment } from "../shared/identity";

export interface LaunchWrapParams {
  wrapperPath: string;
  provider: string;
  cwd: string;
  agentId: string;
  workspaceId?: string | null;
  kind?: "agent" | "terminal" | "command";
}

export type ManagedProjectRootKind = "workspace" | "home" | "mapped-workspace";

export interface ManagedProjectRootResolution {
  readonly kind: ManagedProjectRootKind;
  readonly hostCwd: string;
  readonly sandboxCwd: string;
  readonly policyCwd: string;
  readonly requiresWorkspaceMount: boolean;
  readonly workspaceMountSpec?: string;
}

const VIRTUAL_WORKSPACE_ROOT = "/workspace";

function stripTrailingSlashes(p: string): string {
  if (p === "/") {
    return "/";
  }
  return p.replace(/\/+$/, "") || "/";
}

function normalizePosixAbsolute(raw: string): string {
  const normalized = path.posix.normalize(raw);
  return stripTrailingSlashes(normalized);
}

/**
 * Classifies and resolves a managed Paseo launch working directory so every supported
 * project root works transparently under the shipped `10-role-coder.dw` policy:
 * - `/workspace` or `/workspace/*` -> native workspace root (no extra mount mapping required).
 * - Home directory paths (`~/...` or `<homeDir>/...`) -> native home-folded root.
 * - Non-home, non-`/workspace` project roots (e.g. `/srv/project`) -> mapped onto `/workspace`
 *   with explicit host-to-virtual mount mapping env vars so sandboxed processes operate inside
 *   `/workspace` while the host wrapper receives the real host directory in `--cwd`.
 */
export function resolveManagedProjectRoot(
  rawCwd: string,
  options?: { homeDir?: string },
): ManagedProjectRootResolution {
  const trimmed = rawCwd.trim();
  if (!trimmed) {
    throw new Error("Grimsel fail-closed: project working directory (cwd) must be non-empty");
  }

  const rawHome = (options?.homeDir ?? os.homedir() ?? "").trim();
  const normalizedHome =
    rawHome.startsWith("/") && rawHome !== "/" ? normalizePosixAbsolute(rawHome) : null;

  let expanded = trimmed;
  if (trimmed === "~" || trimmed.startsWith("~/")) {
    if (!normalizedHome) {
      throw new Error(
        `Grimsel fail-closed: cannot expand home-relative cwd "${trimmed}" without an absolute home directory`,
      );
    }
    expanded = trimmed === "~" ? normalizedHome : `${normalizedHome}/${trimmed.slice(2)}`;
  }

  if (!expanded.startsWith("/")) {
    throw new Error(
      `Grimsel fail-closed: project working directory must be an absolute path (got "${rawCwd}")`,
    );
  }

  const hostCwd = normalizePosixAbsolute(expanded);
  if (hostCwd === "/") {
    throw new Error('Grimsel fail-closed: project working directory must not be "/"');
  }

  if (hostCwd === VIRTUAL_WORKSPACE_ROOT || hostCwd.startsWith(`${VIRTUAL_WORKSPACE_ROOT}/`)) {
    return {
      kind: "workspace",
      hostCwd,
      sandboxCwd: hostCwd,
      policyCwd: hostCwd,
      requiresWorkspaceMount: false,
    };
  }

  if (normalizedHome && (hostCwd === normalizedHome || hostCwd.startsWith(`${normalizedHome}/`))) {
    const suffix = hostCwd === normalizedHome ? "" : hostCwd.slice(normalizedHome.length);
    return {
      kind: "home",
      hostCwd,
      sandboxCwd: hostCwd,
      policyCwd: `~${suffix}`,
      requiresWorkspaceMount: false,
    };
  }

  return {
    kind: "mapped-workspace",
    hostCwd,
    sandboxCwd: VIRTUAL_WORKSPACE_ROOT,
    policyCwd: VIRTUAL_WORKSPACE_ROOT,
    requiresWorkspaceMount: true,
    workspaceMountSpec: `${hostCwd}:${VIRTUAL_WORKSPACE_ROOT}`,
  };
}

/**
 * Returns explicit workspace mount mapping environment variables when a non-home, non-`/workspace`
 * project root is mapped onto `/workspace`. Home and `/workspace` roots require no extra env vars.
 */
export function buildManagedWorkspaceEnv(
  resolution: ManagedProjectRootResolution,
): Record<string, string> {
  if (!resolution.requiresWorkspaceMount) {
    return {};
  }
  return {
    GRIMSEL_WORKSPACE_HOST_ROOT: resolution.hostCwd,
    GRIMSEL_WORKSPACE_VIRTUAL_ROOT: VIRTUAL_WORKSPACE_ROOT,
    GRIMSEL_WORKSPACE_MOUNT: resolution.workspaceMountSpec ?? `${resolution.hostCwd}:${VIRTUAL_WORKSPACE_ROOT}`,
    GRIMSEL_PATH_MAP: `${resolution.hostCwd}=${VIRTUAL_WORKSPACE_ROOT}`,
    PASEO_AGENT_CWD: VIRTUAL_WORKSPACE_ROOT,
  };
}

/**
 * Translates an absolute host file path into its policy-evaluated path under `resolution`.
 * Paths outside a mapped project root are returned untouched (never rewritten into `/workspace`).
 */
export function mapHostPathToPolicyPath(
  rawHostPath: string,
  resolution: ManagedProjectRootResolution,
  options?: { homeDir?: string },
): string {
  const trimmed = rawHostPath.trim();
  if (!trimmed.startsWith("/")) {
    return trimmed;
  }
  const normalized = normalizePosixAbsolute(trimmed);
  if (resolution.kind === "mapped-workspace") {
    if (normalized === resolution.hostCwd) {
      return VIRTUAL_WORKSPACE_ROOT;
    }
    if (normalized.startsWith(`${resolution.hostCwd}/`)) {
      return `${VIRTUAL_WORKSPACE_ROOT}${normalized.slice(resolution.hostCwd.length)}`;
    }
    return normalized;
  }
  if (resolution.kind === "home") {
    const rawHome = (options?.homeDir ?? os.homedir() ?? "").trim();
    const normalizedHome =
      rawHome.startsWith("/") && rawHome !== "/" ? normalizePosixAbsolute(rawHome) : null;
    if (normalizedHome) {
      if (normalized === normalizedHome) {
        return "~";
      }
      if (normalized.startsWith(`${normalizedHome}/`)) {
        return `~${normalized.slice(normalizedHome.length)}`;
      }
    }
  }
  return normalized;
}

export function buildGrimselBoxDir(stateRoot: string, agentId: string): string {
  const root = stateRoot.replace(/\/+$/, "");
  const safeAgent = sanitizeGrimselSegment(agentId, "agent", 96);
  return `${root}/${safeAgent}`;
}

export function buildLaunchWrapArgs(params: LaunchWrapParams): readonly [string, ...string[]] {
  const args: string[] = [
    "--provider",
    params.provider,
    "--cwd",
    params.cwd,
    "--agent-id",
    params.agentId,
  ];
  if (params.workspaceId && params.workspaceId.trim().length > 0) {
    args.push("--workspace-id", params.workspaceId);
  }
  if (params.kind) {
    args.push("--kind", params.kind);
  }
  args.push("--");
  return [params.wrapperPath, ...args];
}
