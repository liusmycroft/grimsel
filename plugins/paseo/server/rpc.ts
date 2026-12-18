import type { PluginServerContext } from "@getpaseo/plugin/server";
import {
  type AgentAsset,
  type DboxHealth,
  type GrimselAuditStreamEvent,
  type GroupSummary,
  type ProtectionState,
  type TaintStateResponse,
  grimselAuditStreamSub,
  grimselCloseTaskRpc,
  grimselGetAgentOverviewRpc,
  grimselGetConfigStatusRpc,
  grimselGetPoliciesRpc,
  grimselHealthRpc,
  grimselIssueApprovalRpc,
  grimselListAssetsRpc,
  grimselQuarantineAgentRpc,
  grimselQueryAuditRpc,
  grimselResetAgentRiskRpc,
  grimselSetAdminTokenRpc,
  grimselUnquarantineAgentRpc,
} from "../shared/contracts";
import {
  buildGrimselAgentId,
  buildGrimselConversationId,
  buildGrimselGroupId,
  isManagedGrimselProvider,
  normalizeBaseUrl,
} from "../shared/identity";
import {
  getHealthErrorMessage,
  isHealthStorageError,
  isHealthUnhealthy,
} from "../shared/pillState";
import { inspectWrapperPath } from "./hooks";
import type { LaunchStateTracker } from "./launchState";
import { inspectAllManagedProviders } from "./providers";
import { redactSecrets, type SecretStore } from "./secretStore";
import type { SettingsService } from "./settings";
import type { TokenStore } from "./tokenStore";
import {
  createGrimselClient,
  GrimselApiError,
  type GrimselClient,
  type GrimselClientOptions,
} from "./grimselClient";

export interface RpcDependencies {
  settingsService: SettingsService;
  secretStore: SecretStore;
  tokenStore: TokenStore;
  launchStateTracker?: LaunchStateTracker;
  env?: NodeJS.ProcessEnv;
  nowMs?: () => number;
  heartbeatStaleMs?: number;
  createClient?: (options: GrimselClientOptions) => GrimselClient;
  streamInitialBackoffMs?: number;
  streamMaxBackoffMs?: number;
}

const DEFAULT_HEARTBEAT_STALE_MS = 90_000;
const MIN_REAL_EPOCH_NS = 1_000_000_000_000_000_000; // ~2001-09-09 in Unix ns

export interface ProtectionDerivationInput {
  readonly isManagedProvider: boolean;
  readonly hasTrackedToken: boolean;
  readonly reachable: boolean;
  readonly controlPlaneError: string | null;
  readonly health: DboxHealth | null;
  readonly agent: AgentAsset | null;
  readonly launchError: string | null;
  readonly nowMs?: number;
  readonly heartbeatStaleMs?: number;
}

export interface ProtectionDerivationResult {
  readonly state: ProtectionState;
  readonly reason: string | null;
}

export function isHeartbeatStale(
  lastSeenNs: number | null | undefined,
  nowMs: number,
  staleThresholdMs = DEFAULT_HEARTBEAT_STALE_MS,
): boolean {
  if (lastSeenNs == null || !Number.isFinite(lastSeenNs) || lastSeenNs < MIN_REAL_EPOCH_NS) {
    return false;
  }
  const ageMs = nowMs - Math.floor(lastSeenNs / 1_000_000);
  return ageMs > staleThresholdMs;
}

/**
 * Derives truthful protection state strictly from real Grimsel heartbeat / `/v1/agents`
 * registration and launch state (never claiming `protected` from local token presence alone).
 */
export function deriveProtectionState(
  input: ProtectionDerivationInput,
): ProtectionDerivationResult {
  const nowMs = input.nowMs ?? Date.now();
  const staleMs = input.heartbeatStaleMs ?? DEFAULT_HEARTBEAT_STALE_MS;
  const agent = input.agent;
  const managedOrTracked = input.isManagedProvider || input.hasTrackedToken;

  if (agent) {
    if (agent.quarantined) {
      return {
        state: "quarantined",
        reason: "Agent is quarantined by Grimsel",
      };
    }
    if (input.launchError && agent.status !== "online") {
      return {
        state: "failed",
        reason: input.launchError,
      };
    }
    if (!input.reachable) {
      return {
        state: "degraded",
        reason: input.controlPlaneError ?? "Grimsel is unreachable",
      };
    }
    if (input.health?.poisoned) {
      return {
        state: "degraded",
        reason: getHealthErrorMessage(input.health) ?? "Grimsel is in POISONED state",
      };
    }
    if (isHealthStorageError(input.health)) {
      return {
        state: "degraded",
        reason: getHealthErrorMessage(input.health) ?? "Grimsel reported storage_error",
      };
    }
    if (isHealthUnhealthy(input.health)) {
      return {
        state: "degraded",
        reason: getHealthErrorMessage(input.health) ?? "Grimsel health status is not ok",
      };
    }
    if (agent.status !== "online") {
      return {
        state: "degraded",
        reason: "Grimsel Box heartbeat is offline",
      };
    }
    if (isHeartbeatStale(agent.last_seen_ns, nowMs, staleMs)) {
      return {
        state: "degraded",
        reason: "Grimsel Box heartbeat is stale",
      };
    }
    return {
      state: "protected",
      reason: null,
    };
  }

  if (input.launchError) {
    return {
      state: "failed",
      reason: input.launchError,
    };
  }

  if (!managedOrTracked) {
    return {
      state: "unmanaged",
      reason: null,
    };
  }

  if (!input.reachable) {
    return {
      state: "degraded",
      reason: input.controlPlaneError ?? "Grimsel is unreachable",
    };
  }

  if (input.controlPlaneError) {
    return {
      state: "degraded",
      reason: input.controlPlaneError,
    };
  }

  if (input.health?.poisoned) {
    return {
      state: "degraded",
      reason: getHealthErrorMessage(input.health) ?? "Grimsel is in POISONED state",
    };
  }

  if (isHealthStorageError(input.health)) {
    return {
      state: "degraded",
      reason: getHealthErrorMessage(input.health) ?? "Grimsel reported storage_error",
    };
  }

  if (isHealthUnhealthy(input.health)) {
    return {
      state: "degraded",
      reason: getHealthErrorMessage(input.health) ?? "Grimsel health status is not ok",
    };
  }

  return {
    state: "starting",
    reason: "Awaiting Grimsel Box heartbeat registration in Grimsel",
  };
}

function formatSafeError(err: unknown, secrets: readonly (string | null | undefined)[] = []): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactSecrets(raw, secrets);
}

function waitAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) {
    return Promise.resolve(false);
  }
  return new Promise<boolean>((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function registerRpcHandlers(
  server: PluginServerContext,
  deps: RpcDependencies,
): () => void {
  const createClient = deps.createClient ?? createGrimselClient;
  const nowMs = deps.nowMs ?? (() => Date.now());
  const heartbeatStaleMs = deps.heartbeatStaleMs ?? DEFAULT_HEARTBEAT_STALE_MS;
  const streamInitialBackoffMs = deps.streamInitialBackoffMs ?? 1_000;
  const streamMaxBackoffMs = deps.streamMaxBackoffMs ?? 15_000;
  const activeStreamCleanups = new Set<() => void>();

  const buildClientFromSettings = async (
    urlOverride?: string,
  ): Promise<{ client: GrimselClient; dboxUrl: string; adminToken: string | null }> => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const rawUrl = urlOverride?.trim() ? urlOverride.trim() : settings.dboxUrl;
    const dboxUrl = normalizeBaseUrl(rawUrl);
    const { token: adminToken } = deps.secretStore.readAdminToken();
    const client = createClient({
      baseUrl: dboxUrl,
      token: adminToken,
    });
    return { client, dboxUrl, adminToken };
  };

  server.handle(grimselHealthRpc, async (input) => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const rawUrl = input.dboxUrlOverride?.trim() ? input.dboxUrlOverride.trim() : settings.dboxUrl;
    const { token: adminToken } = deps.secretStore.readAdminToken();
    const secrets = adminToken ? [adminToken] : [];

    let dboxUrl: string;
    try {
      dboxUrl = normalizeBaseUrl(rawUrl);
    } catch (err) {
      return {
        reachable: false,
        authenticated: false,
        dboxUrl: rawUrl,
        health: null,
        error: formatSafeError(err, secrets),
      };
    }

    const client = createClient({ baseUrl: dboxUrl, token: adminToken });

    let health: DboxHealth;
    try {
      health = await client.health();
    } catch (err) {
      return {
        reachable: false,
        authenticated: false,
        dboxUrl,
        health: null,
        error: formatSafeError(err, secrets),
      };
    }

    let authenticated = false;
    let authError: string | null = null;
    try {
      await client.getPolicies();
      authenticated = true;
    } catch (err) {
      if (err instanceof GrimselApiError && err.isAuthError) {
        authenticated = false;
        authError = `Authentication failed (${err.code}): ${formatSafeError(err, secrets)}`;
      } else {
        // Fallback probe against /v1/agents if /v1/policies failed for another reason.
        try {
          await client.listAgents();
          authenticated = true;
        } catch (secondErr) {
          if (secondErr instanceof GrimselApiError && secondErr.isAuthError) {
            authenticated = false;
            authError = `Authentication failed (${secondErr.code}): ${formatSafeError(
              secondErr,
              secrets,
            )}`;
          } else {
            authenticated = false;
            authError = formatSafeError(err, secrets);
          }
        }
      }
    }

    let error: string | null = authError;
    if (!error && isHealthUnhealthy(health)) {
      error = getHealthErrorMessage(health);
    }

    return {
      reachable: true,
      authenticated,
      dboxUrl,
      health,
      error,
    };
  });

  server.handle(grimselGetConfigStatusRpc, async () => {
    const resolved = await deps.settingsService.resolveEffectiveConfig({ failClosed: false });
    const { token, source } = deps.secretStore.readAdminToken();
    const wrapper = inspectWrapperPath(resolved.settings.wrapperPath);
    const managedProviders = await inspectAllManagedProviders({
      settingsService: deps.settingsService,
      secretStore: deps.secretStore,
      env: deps.env,
    });
    return {
      adminTokenConfigured: token !== null,
      adminTokenSource: source,
      dboxUrl: resolved.settings.dboxUrl,
      dboxUrlSource: resolved.dboxUrlSource,
      webConsoleUrl: resolved.settings.webConsoleUrl,
      webConsoleUrlSource: resolved.webConsoleUrlSource,
      wrapperPath: wrapper.path,
      wrapperSource: resolved.wrapperSource,
      wrapperExists: wrapper.exists,
      wrapperExecutable: wrapper.executable,
      boxBinPath: resolved.boxBin.path,
      boxBinExecutable: resolved.boxBin.executable,
      pairingFilePath: resolved.pairingFilePath,
      pairingLoaded: resolved.pairingLoaded,
      pairingError: resolved.pairingError,
      runtimeManifestPath: resolved.runtimeManifestPath,
      activeTokenCount: deps.tokenStore.getActiveCount(),
      managedProviders,
    };
  });

  server.handle(grimselSetAdminTokenRpc, async (input) => {
    const result = deps.secretStore.writeAdminToken(input.token);
    return {
      configured: result.token !== null,
      source: result.source,
    };
  });

  server.handle(grimselGetAgentOverviewRpc, async (input) => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const tracked = input.paseoAgentId
      ? deps.tokenStore.findByPaseoAgentId(input.paseoAgentId)
      : input.grimselAgentId
        ? deps.tokenStore.findByGrimselAgentId(input.grimselAgentId)
        : undefined;
    const launchState = input.paseoAgentId
      ? deps.launchStateTracker?.getState(input.paseoAgentId)
      : undefined;
    const launchError = launchState?.lastError ?? null;
    const effectiveProvider = input.provider ?? tracked?.provider ?? launchState?.provider;
    const isManagedProvider = isManagedGrimselProvider(effectiveProvider);

    const resolvedWorkspaceId =
      input.workspaceId !== undefined ? input.workspaceId : (tracked?.workspaceId ?? null);

    const grimselAgentId =
      input.grimselAgentId?.trim() ||
      tracked?.grimselAgentId ||
      launchState?.grimselAgentId ||
      (input.paseoAgentId && effectiveProvider
        ? buildGrimselAgentId(effectiveProvider, input.paseoAgentId)
        : null);

    const groupId =
      tracked?.groupId ||
      (resolvedWorkspaceId !== null || settings.groupMode === "fixed"
        ? buildGrimselGroupId(settings.groupMode, resolvedWorkspaceId, settings.fixedGroupId)
        : null);

    const conversationId =
      tracked?.conversationId ||
      (input.paseoAgentId
        ? buildGrimselConversationId(resolvedWorkspaceId, input.paseoAgentId)
        : resolvedWorkspaceId
          ? buildGrimselConversationId(resolvedWorkspaceId, resolvedWorkspaceId)
          : null);

    const { token: adminToken } = deps.secretStore.readAdminToken();
    const secrets = adminToken ? [adminToken] : [];

    let client: GrimselClient;
    try {
      client = createClient({
        baseUrl: normalizeBaseUrl(settings.dboxUrl),
        token: adminToken,
      });
    } catch (err) {
      const errorMsg = formatSafeError(err, secrets);
      const protection = deriveProtectionState({
        isManagedProvider,
        hasTrackedToken: Boolean(tracked),
        reachable: false,
        controlPlaneError: errorMsg,
        health: null,
        agent: null,
        launchError,
        nowMs: nowMs(),
        heartbeatStaleMs,
      });
      return {
        reachable: false,
        error: errorMsg,
        grimselAgentId,
        groupId,
        conversationId,
        managed: isManagedProvider || Boolean(tracked),
        wrapped: Boolean(tracked),
        protectionState: protection.state,
        protectionReason: protection.reason,
        launchError,
        health: null,
        agent: null,
        workspaceAgents: [],
        group: null,
        taintState: null,
      };
    }

    let health: DboxHealth;
    try {
      health = await client.health();
    } catch (err) {
      const errorMsg = formatSafeError(err, secrets);
      const protection = deriveProtectionState({
        isManagedProvider,
        hasTrackedToken: Boolean(tracked),
        reachable: false,
        controlPlaneError: errorMsg,
        health: null,
        agent: null,
        launchError,
        nowMs: nowMs(),
        heartbeatStaleMs,
      });
      return {
        reachable: false,
        error: errorMsg,
        grimselAgentId,
        groupId,
        conversationId,
        managed: isManagedProvider || Boolean(tracked),
        wrapped: Boolean(tracked),
        protectionState: protection.state,
        protectionReason: protection.reason,
        launchError,
        health: null,
        agent: null,
        workspaceAgents: [],
        group: null,
        taintState: null,
      };
    }

    const [agentsRes, groupsRes, taintRes] = await Promise.allSettled([
      client.listAgents(),
      client.listGroups(),
      client.getTaintState(grimselAgentId ? { agentId: grimselAgentId } : undefined),
    ]);

    const errors: string[] = [];
    let allAgents: AgentAsset[] = [];
    let agentsQueryError: string | null = null;
    if (agentsRes.status === "fulfilled") {
      allAgents = agentsRes.value.agents;
    } else {
      agentsQueryError = formatSafeError(agentsRes.reason, secrets);
      errors.push(agentsQueryError);
    }

    let allGroups: GroupSummary[] = [];
    if (groupsRes.status === "fulfilled") {
      allGroups = groupsRes.value.groups;
    } else {
      errors.push(formatSafeError(groupsRes.reason, secrets));
    }

    let taintState: TaintStateResponse | null = null;
    if (taintRes.status === "fulfilled") {
      taintState = taintRes.value;
    } else {
      errors.push(formatSafeError(taintRes.reason, secrets));
    }

    const agent = grimselAgentId
      ? (allAgents.find((item) => item.agent_id === grimselAgentId) ?? null)
      : null;

    const effectiveGroupId = agent?.group_id ?? groupId;
    const trackedWorkspaceGrimselIds = resolvedWorkspaceId
      ? new Set(deps.tokenStore.findByWorkspaceId(resolvedWorkspaceId).map((r) => r.grimselAgentId))
      : new Set<string>();
    const sanitizedWorkspaceConvId = resolvedWorkspaceId
      ? buildGrimselConversationId(resolvedWorkspaceId, resolvedWorkspaceId)
      : null;

    const workspaceAgents = allAgents.filter((item) => {
      if (resolvedWorkspaceId) {
        if (
          item.conversation_id === resolvedWorkspaceId ||
          (sanitizedWorkspaceConvId !== null && item.conversation_id === sanitizedWorkspaceConvId)
        ) {
          return true;
        }
        if (trackedWorkspaceGrimselIds.has(item.agent_id)) {
          return true;
        }
        return false;
      }
      if (grimselAgentId && item.agent_id === grimselAgentId) {
        return true;
      }
      if (conversationId && item.conversation_id === conversationId) {
        return true;
      }
      return false;
    });

    const group = effectiveGroupId
      ? (allGroups.find((item) => item.group_id === effectiveGroupId) ?? null)
      : null;

    const wrapped = Boolean(tracked) || Boolean(agent && agent.mode === "grimsel-box");
    const managed = isManagedProvider || wrapped;
    const combinedError = errors.length > 0 ? Array.from(new Set(errors)).join("; ") : null;

    const protection = deriveProtectionState({
      isManagedProvider,
      hasTrackedToken: Boolean(tracked),
      reachable: true,
      controlPlaneError: agentsQueryError,
      health,
      agent,
      launchError,
      nowMs: nowMs(),
      heartbeatStaleMs,
    });

    return {
      reachable: true,
      error: combinedError,
      grimselAgentId,
      groupId: effectiveGroupId,
      conversationId,
      managed,
      wrapped,
      protectionState: protection.state,
      protectionReason: protection.reason,
      launchError,
      health,
      agent,
      workspaceAgents,
      group,
      taintState,
    };
  });

  server.handle(grimselListAssetsRpc, async (input) => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const { token: adminToken } = deps.secretStore.readAdminToken();
    const secrets = adminToken ? [adminToken] : [];

    let client: GrimselClient;
    try {
      client = createClient({
        baseUrl: normalizeBaseUrl(settings.dboxUrl),
        token: adminToken,
      });
    } catch (err) {
      return {
        reachable: false,
        error: formatSafeError(err, secrets),
        health: null,
        agents: [],
        groups: [],
        taintState: null,
      };
    }

    let health: DboxHealth;
    try {
      health = await client.health();
    } catch (err) {
      return {
        reachable: false,
        error: formatSafeError(err, secrets),
        health: null,
        agents: [],
        groups: [],
        taintState: null,
      };
    }

    const [agentsRes, groupsRes, taintRes] = await Promise.allSettled([
      client.listAgents({ groupId: input.groupId, status: input.status }),
      client.listGroups(),
      client.getTaintState(),
    ]);

    const errors: string[] = [];
    const agents =
      agentsRes.status === "fulfilled"
        ? agentsRes.value.agents
        : (errors.push(formatSafeError(agentsRes.reason, secrets)), []);
    const groups =
      groupsRes.status === "fulfilled"
        ? groupsRes.value.groups
        : (errors.push(formatSafeError(groupsRes.reason, secrets)), []);
    const taintState =
      taintRes.status === "fulfilled"
        ? taintRes.value
        : (errors.push(formatSafeError(taintRes.reason, secrets)), null);

    return {
      reachable: true,
      error: errors.length > 0 ? Array.from(new Set(errors)).join("; ") : null,
      health,
      agents,
      groups,
      taintState,
    };
  });

  server.handle(grimselGetPoliciesRpc, async () => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const { token: adminToken } = deps.secretStore.readAdminToken();
    const secrets = adminToken ? [adminToken] : [];

    let client: GrimselClient;
    try {
      client = createClient({
        baseUrl: normalizeBaseUrl(settings.dboxUrl),
        token: adminToken,
      });
    } catch (err) {
      return {
        reachable: false,
        error: formatSafeError(err, secrets),
        policies: null,
      };
    }

    try {
      const policies = await client.getPolicies();
      return {
        reachable: true,
        error: null,
        policies,
      };
    } catch (err) {
      const reachable = err instanceof GrimselApiError;
      return {
        reachable,
        error: formatSafeError(err, secrets),
        policies: null,
      };
    }
  });

  server.handle(grimselQueryAuditRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.queryAudit({
        decision: input.decision,
        groupId: input.groupId,
        agentId: input.agentId,
        action: input.action,
        policyId: input.policyId,
        cursor: input.cursor,
        limit: input.limit,
      });
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselQuarantineAgentRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.quarantineAgent(input.agentId, input.reason);
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselUnquarantineAgentRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.unquarantineAgent(input.agentId);
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselResetAgentRiskRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.resetAgentRisk(input.agentId);
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselCloseTaskRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.closeTask(input.taskId);
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselIssueApprovalRpc, async (input) => {
    const { client, adminToken } = await buildClientFromSettings();
    try {
      return await client.issueApproval({
        objectId: input.objectId,
        contentSha256: input.contentSha256,
        toLabel: input.toLabel,
        ttlSecs: input.ttlSecs,
        requester: input.requester,
        action: input.action,
        workspaceId: input.workspaceId,
        objectVersion: input.objectVersion,
      });
    } catch (err) {
      throw new Error(formatSafeError(err, adminToken ? [adminToken] : []));
    }
  });

  server.handle(grimselAuditStreamSub, async (input, context) => {
    const streamController = new AbortController();
    let cycleController: AbortController | null = null;
    let unsubSettings: (() => void) | null = null;
    let unsubSecret: (() => void) | null = null;
    let cleanedUp = false;

    const triggerCycleRestart = (): void => {
      if (cycleController && !cycleController.signal.aborted) {
        cycleController.abort();
      }
    };

    const cleanup = (): void => {
      if (cleanedUp) {
        return;
      }
      cleanedUp = true;
      activeStreamCleanups.delete(cleanup);
      context.signal.removeEventListener("abort", onParentAbort);
      if (unsubSettings) {
        unsubSettings();
        unsubSettings = null;
      }
      if (unsubSecret) {
        unsubSecret();
        unsubSecret = null;
      }
      streamController.abort();
      triggerCycleRestart();
    };

    const onParentAbort = (): void => {
      cleanup();
    };

    if (context.signal.aborted) {
      return cleanup;
    }

    context.signal.addEventListener("abort", onParentAbort, { once: true });
    activeStreamCleanups.add(cleanup);
    unsubSettings = deps.settingsService.subscribe(() => {
      triggerCycleRestart();
    });
    unsubSecret = deps.secretStore.subscribe(() => {
      triggerCycleRestart();
    });

    const safePush = async (event: GrimselAuditStreamEvent): Promise<void> => {
      if (cleanedUp || streamController.signal.aborted || context.signal.aborted) {
        return;
      }
      try {
        await context.push(event);
      } catch {
        // Subscription may have closed concurrently; abort stream cleanly.
        cleanup();
      }
    };

    const runLoop = async (): Promise<void> => {
      let lastEventId = input.lastEventId;
      let lastConnectedUrl: string | null = null;
      let backoffMs = streamInitialBackoffMs;

      while (!cleanedUp && !streamController.signal.aborted) {
        const currentCycle = new AbortController();
        cycleController = currentCycle;
        let adminToken: string | null = null;
        try {
          const built = await buildClientFromSettings();
          adminToken = built.adminToken;

          if (lastConnectedUrl !== null && lastConnectedUrl !== built.dboxUrl) {
            // Different Grimsel endpoint: reset SSE cursor so events from new server aren't skipped.
            lastEventId = undefined;
          }
          lastConnectedUrl = built.dboxUrl;

          await built.client.openAuditStream(
            {
              decision: input.decision,
              groupId: input.groupId,
              agentId: input.agentId,
              lastEventId,
            },
            {
              onOpen: async () => {
                backoffMs = streamInitialBackoffMs;
                await safePush({ kind: "status", connected: true, error: null });
              },
              onDecision: async (record, eventId) => {
                const parsedId = eventId && /^\d+$/.test(eventId) ? Number(eventId) : record.audit_id;
                lastEventId = Math.max(lastEventId ?? 0, record.audit_id, parsedId);
                // dbox-server /v1/audit/stream does not filter by `action`, so filter here.
                if (input.action && record.action !== input.action) {
                  return;
                }
                await safePush({ kind: "decision", record });
              },
              onLagged: async (payload) => {
                lastEventId = Math.max(lastEventId ?? 0, payload.last_audit_id);
                await safePush({ kind: "lagged", payload });
              },
            },
            currentCycle.signal,
          );

          if (!cleanedUp && !streamController.signal.aborted && !currentCycle.signal.aborted) {
            await safePush({
              kind: "status",
              connected: false,
              error: "Audit stream disconnected; reconnecting...",
            });
          }
        } catch (err) {
          if (cleanedUp || streamController.signal.aborted) {
            break;
          }
          if (!currentCycle.signal.aborted) {
            await safePush({
              kind: "status",
              connected: false,
              error: formatSafeError(err, adminToken ? [adminToken] : []),
            });
          }
        } finally {
          if (cycleController === currentCycle) {
            cycleController = null;
          }
        }

        if (cleanedUp || streamController.signal.aborted) {
          break;
        }
        if (currentCycle.signal.aborted) {
          // Settings or adminToken changed: reconnect immediately with fresh backoff.
          backoffMs = streamInitialBackoffMs;
          continue;
        }
        const sleepCycle = new AbortController();
        cycleController = sleepCycle;
        const shouldContinue = await waitAbortable(backoffMs, sleepCycle.signal);
        if (cycleController === sleepCycle) {
          cycleController = null;
        }
        if (cleanedUp || streamController.signal.aborted) {
          break;
        }
        if (!shouldContinue) {
          backoffMs = streamInitialBackoffMs;
          continue;
        }
        backoffMs = Math.min(streamMaxBackoffMs, backoffMs * 2);
      }
    };

    void runLoop();

    // Return cleanup function explicitly so Paseo 0.21.4 keeps the async subscription open until signal aborts.
    return cleanup;
  });

  return () => {
    for (const cleanup of Array.from(activeStreamCleanups)) {
      cleanup();
    }
    activeStreamCleanups.clear();
  };
}
