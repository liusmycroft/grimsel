import { sanitizeGrimselSegment } from "../shared/identity";

export interface LaunchWrapParams {
  wrapperPath: string;
  provider: string;
  cwd: string;
  agentId: string;
  workspaceId?: string | null;
  kind?: "agent" | "terminal" | "command";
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
