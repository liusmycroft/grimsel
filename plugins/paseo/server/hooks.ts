import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  PluginCommandRunRequest,
  PluginServerContext,
  PluginTerminalCreateRequest,
} from "@getpaseo/plugin/server";
import {
  buildGrimselAgentId,
  buildGrimselConversationId,
  buildGrimselGroupId,
  isManagedGrimselProvider,
  normalizeBaseUrl,
  sanitizeGrimselSegment,
} from "../shared/identity";
import type { LaunchStateTracker } from "./launchState";
import {
  buildGrimselBoxDir,
  buildLaunchWrapArgs,
  buildManagedWorkspaceEnv,
  resolveManagedProjectRoot,
} from "./launchWrap";
import { inspectWrapperPath, type WrapperPathCheck } from "./pairing";
import { redactSecrets, type SecretStore } from "./secretStore";
import type { SettingsService } from "./settings";
import {
  buildCommandTokenNote,
  buildTerminalTokenNote,
  type TokenStore,
} from "./tokenStore";
import {
  createGrimselClient,
  resolveBoxGrimselBaseUrl,
  type GrimselClient,
  type GrimselClientOptions,
} from "./grimselClient";

export { inspectWrapperPath, type WrapperPathCheck };

export interface HooksDependencies {
  settingsService: SettingsService;
  secretStore: SecretStore;
  tokenStore: TokenStore;
  launchStateTracker?: LaunchStateTracker;
  createClient?: (options: GrimselClientOptions) => GrimselClient;
  /** Optional home directory override for deterministic project-root mapping in tests. */
  homeDir?: string;
  logger?: {
    info?: (message: string) => void;
    warn?: (message: string) => void;
  };
}

function assertValidLaunchPrereqs(params: {
  wrapperPath: string;
  stateRoot: string;
  dboxUrl: string;
  adminToken: string | null;
}): {
  wrapperPath: string;
  stateRoot: string;
  normalizedDboxUrl: string;
  boxGrimselUrl: string;
  adminToken: string;
} {
  const wrapperCheck = inspectWrapperPath(params.wrapperPath);
  if (!wrapperCheck.isAbsolute || !wrapperCheck.exists || !wrapperCheck.executable) {
    throw new Error(`Grimsel fail-closed: ${wrapperCheck.error ?? "invalid wrapperPath"}`);
  }

  const trimmedStateRoot = params.stateRoot.trim();
  if (!trimmedStateRoot || !path.isAbsolute(trimmedStateRoot)) {
    throw new Error(
      `Grimsel fail-closed: stateRoot must be an absolute path (got "${params.stateRoot}")`,
    );
  }

  let normalizedDboxUrl: string;
  let boxGrimselUrl: string;
  try {
    normalizedDboxUrl = normalizeBaseUrl(params.dboxUrl);
    boxGrimselUrl = resolveBoxGrimselBaseUrl(normalizedDboxUrl);
  } catch (err) {
    throw new Error(
      `Grimsel fail-closed: invalid dboxUrl: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!params.adminToken || params.adminToken.trim().length === 0) {
    throw new Error(
      "Grimsel fail-closed: Admin Key is not configured on the Paseo daemon host. Run 'grimsel paseo' to auto-pair or configure it via Grimsel plugin settings / GRIMSEL_ADMIN_KEY.",
    );
  }

  return {
    wrapperPath: wrapperCheck.path,
    stateRoot: trimmedStateRoot,
    normalizedDboxUrl,
    boxGrimselUrl,
    adminToken: params.adminToken,
  };
}

export function buildTerminalLaunchKey(request: PluginTerminalCreateRequest): string {
  const wsPart = sanitizeGrimselSegment(request.workspaceId, "ws", 24);
  const labelPart = sanitizeGrimselSegment(
    request.name ?? request.command ?? request.source ?? "shell",
    "shell",
    20,
  );
  const digest = crypto
    .createHash("sha256")
    .update(
      JSON.stringify([
        request.workspaceId,
        request.cwd,
        request.source,
        request.name,
        request.command,
        request.args,
      ]),
    )
    .digest("hex")
    .slice(0, 8);
  const nonce = crypto.randomBytes(4).toString("hex");
  return `term-${wsPart}-${labelPart}-${digest}-${nonce}`;
}

export function buildCommandLaunchKey(request: PluginCommandRunRequest): string {
  const scopePart = sanitizeGrimselSegment(request.workspaceId ?? path.basename(request.cwd), "ws", 24);
  const purposePart = sanitizeGrimselSegment(request.purpose, "cmd", 16);
  const digest = crypto
    .createHash("sha256")
    .update(JSON.stringify([request.workspaceId, request.cwd, request.purpose, request.command]))
    .digest("hex")
    .slice(0, 8);
  const nonce = crypto.randomBytes(4).toString("hex");
  return `cmd-${scopePart}-${purposePart}-${digest}-${nonce}`;
}

const MAX_COMMAND_TOKEN_TTL_SECS = 3600;
const TOKEN_MAP_FILENAME = ".paseo-token-map.json";

function hasExistingTokenMapFile(stateRoot: string): boolean {
  const trimmed = stateRoot.trim();
  if (!trimmed || !path.isAbsolute(trimmed)) {
    return false;
  }
  try {
    return fs.lstatSync(path.join(trimmed, TOKEN_MAP_FILENAME)).isFile();
  } catch {
    return false;
  }
}

export function registerHooks(
  server: PluginServerContext,
  deps: HooksDependencies,
): () => void {
  const createClient = deps.createClient ?? createGrimselClient;
  const logInfo = deps.logger?.info ?? ((msg: string) => console.log(msg));
  const logWarn = deps.logger?.warn ?? ((msg: string) => console.warn(msg));

  const tryBuildOptionalClient = async (): Promise<{
    client: GrimselClient | null;
    stateRoot: string;
  }> => {
    const settings = await deps.settingsService.getEffectiveSettings({ failClosed: false });
    const { token } = deps.secretStore.readAdminToken();
    try {
      return {
        client: createClient({
          baseUrl: normalizeBaseUrl(settings.dboxUrl),
          token,
        }),
        stateRoot: settings.stateRoot,
      };
    } catch {
      return { client: null, stateRoot: settings.stateRoot };
    }
  };

  const stopAgentOpen = server.addHook("agent.open.before", async ({ request }, context) => {
    // Check managed Grimsel provider FIRST.
    const managed = isManagedGrimselProvider(request.provider);

    // Never wrap history-only reads; only wrap interactive sessions.
    if (request.purpose === "history") {
      return;
    }

    if (!managed) {
      // Ordinary Paseo providers (`claude`, `codex`, `opencode`, `pi`, etc.) MUST remain 100%
      // untouched unless an explicit legacy opt-in migration setting was manually enabled.
      // Never throw on invalid settings, never read secrets/pairing, never touch Grimsel or Box.
      const rawState = await deps.settingsService.readRawState().catch(() => null);
      const legacyOptIn =
        rawState?.status === "ready" &&
        (rawState.values.wrapAllLegacyProviders === true || rawState.values.wrapAgents === true);
      if (!legacyOptIn) {
        return;
      }

      // Legacy opt-in mode: skip providers whose snapshot explicitly reports launchWrap !== true
      // (such as external OpenCode servers or non-local harnesses).
      if (context.paseo.providers && typeof context.paseo.providers.snapshot === "function") {
        try {
          const snapshot = await context.paseo.providers.snapshot({ cwd: request.cwd });
          const entry = snapshot?.entries?.find((item) => item.provider === request.provider);
          if (entry && entry.launchWrap !== true) {
            logInfo(
              `[grimsel] Skipping launchWrap for provider "${request.provider}" (agent ${request.agentId}): provider snapshot reports launchWrap=${String(entry.launchWrap)}.`,
            );
            return;
          }
        } catch (err) {
          logWarn(
            `[grimsel] Failed to inspect provider snapshot for "${request.provider}": ${
              err instanceof Error ? err.message : String(err)
            }`,
          );
        }
      }
    }

    let adminTokenForRedaction: string | null = null;
    try {
      const resolvedConfig = await deps.settingsService.resolveEffectiveConfig({
        failClosed: true,
      });
      const settings = resolvedConfig.settings;
      const { token: adminToken } = deps.secretStore.readAdminToken();
      adminTokenForRedaction = adminToken;

      const prereqs = assertValidLaunchPrereqs({
        wrapperPath: settings.wrapperPath,
        stateRoot: settings.stateRoot,
        dboxUrl: settings.dboxUrl,
        adminToken,
      });

      const grimselAgentId = buildGrimselAgentId(request.provider, request.agentId);
      const groupId = buildGrimselGroupId(
        settings.groupMode,
        request.workspaceId,
        settings.fixedGroupId,
      );
      const conversationId = buildGrimselConversationId(request.workspaceId, request.agentId);
      const boxDir = buildGrimselBoxDir(prereqs.stateRoot, request.agentId);
      const ambient = !settings.nonAmbientProviders.includes(request.provider);

      const client = createClient({
        baseUrl: prereqs.normalizedDboxUrl,
        token: prereqs.adminToken,
      });

      let scopedToken: string;
      try {
        const result = await deps.tokenStore.ensureAgentToken(client, {
          paseoAgentId: request.agentId,
          workspaceId: request.workspaceId,
          provider: request.provider,
          grimselAgentId,
          groupId,
          conversationId,
          boxDir,
          ambient,
          ttlSecs: settings.defaultTokenTtlSecs,
          stateRoot: prereqs.stateRoot,
        });
        scopedToken = result.token;
      } catch (err) {
        const safeMsg = redactSecrets(
          err instanceof Error ? err.message : String(err),
          [prereqs.adminToken],
        );
        throw new Error(
          `Grimsel fail-closed: failed to mint Agent Key for agent ${request.agentId}: ${safeMsg}`,
        );
      }

      const projectRoot = resolveManagedProjectRoot(request.cwd, {
        homeDir: deps.homeDir,
      });
      const workspaceEnv = buildManagedWorkspaceEnv(projectRoot);

      const wrap = buildLaunchWrapArgs({
        wrapperPath: prereqs.wrapperPath,
        provider: request.provider,
        cwd: projectRoot.hostCwd,
        agentId: request.agentId,
        workspaceId: request.workspaceId,
        kind: "agent",
      });

      const injectedEnv: Record<string, string> = {
        GRIMSEL_URL: prereqs.boxGrimselUrl,
        GRIMSEL_AGENT_ID: grimselAgentId,
        GRIMSEL_WORKSPACE_ID: groupId,
        GRIMSEL_GROUP_ID: groupId,
        GRIMSEL_CONVERSATION_ID: conversationId,
        GRIMSEL_AGENT_KEY: scopedToken,
        GRIMSEL_SCOPED_TOKEN: scopedToken,
        GRIMSEL_BOX_DIR: boxDir,
        ...workspaceEnv,
      };
      if (
        resolvedConfig.runtimeManifestPath &&
        !request.env.GRIMSEL_BOX_RUNTIME_MANIFEST
      ) {
        injectedEnv.GRIMSEL_BOX_RUNTIME_MANIFEST = resolvedConfig.runtimeManifestPath;
      }

      deps.launchStateTracker?.recordSuccess({
        paseoAgentId: request.agentId,
        provider: request.provider,
        grimselAgentId,
      });

      // CRITICAL: Never await metadata writes to the opening agent inside `agent.open.before`
      // (doing so deadlocks the Paseo open sequence for 30s). Fire-and-forget only.
      if (
        request.metadata?.["grimsel.agentId"] !== grimselAgentId ||
        request.metadata?.["grimsel.groupId"] !== groupId
      ) {
        try {
          const handle = context.paseo.agents?.ref?.(request.agentId);
          if (handle && typeof handle.setMetadata === "function") {
            void handle
              .setMetadata({
                "grimsel.agentId": grimselAgentId,
                "grimsel.groupId": groupId,
              })
              .catch(() => {});
          }
        } catch {
          // Ignore non-critical metadata tagging errors.
        }
      }

      return {
        ...request,
        env: {
          ...request.env,
          ...injectedEnv,
        },
        wrap,
      };
    } catch (err) {
      const safeMsg = redactSecrets(
        err instanceof Error ? err.message : String(err),
        adminTokenForRedaction ? [adminTokenForRedaction] : [],
      );
      deps.launchStateTracker?.recordFailure({
        paseoAgentId: request.agentId,
        provider: request.provider,
        error: safeMsg,
      });
      throw err instanceof Error ? err : new Error(safeMsg);
    }
  });

  const stopTerminalCreate = server.addHook("terminal.create.before", async ({ request }) => {
    const rawState = await deps.settingsService.readRawState().catch(() => null);
    if (rawState?.status === "ready" && !rawState.values.wrapTerminals) {
      return;
    }

    const resolvedConfig = await deps.settingsService.resolveEffectiveConfig({ failClosed: true });
    const settings = resolvedConfig.settings;
    if (!settings.wrapTerminals) {
      return;
    }

    const { token: adminToken } = deps.secretStore.readAdminToken();
    const prereqs = assertValidLaunchPrereqs({
      wrapperPath: settings.wrapperPath,
      stateRoot: settings.stateRoot,
      dboxUrl: settings.dboxUrl,
      adminToken,
    });

    const terminalKey = buildTerminalLaunchKey(request);
    const grimselAgentId = buildGrimselAgentId("terminal", terminalKey);
    const groupId = buildGrimselGroupId(
      settings.groupMode,
      request.workspaceId,
      settings.fixedGroupId,
    );
    const conversationId = buildGrimselConversationId(request.workspaceId, terminalKey);
    const boxDir = buildGrimselBoxDir(prereqs.stateRoot, terminalKey);
    const ambient = !settings.nonAmbientProviders.includes("terminal");

    const client = createClient({
      baseUrl: prereqs.normalizedDboxUrl,
      token: prereqs.adminToken,
    });

    let scopedToken: string;
    try {
      const result = await deps.tokenStore.mintEntityToken(client, {
        kind: "terminal",
        entityId: terminalKey,
        workspaceId: request.workspaceId,
        grimselAgentId,
        groupId,
        conversationId,
        boxDir,
        ambient,
        ttlSecs: settings.defaultTokenTtlSecs,
        note: buildTerminalTokenNote(terminalKey, request.workspaceId, request.source),
        stateRoot: prereqs.stateRoot,
      });
      scopedToken = result.token;
    } catch (err) {
      const safeMsg = redactSecrets(
        err instanceof Error ? err.message : String(err),
        [prereqs.adminToken],
      );
      throw new Error(
        `Grimsel fail-closed: failed to mint Agent Key for terminal ${terminalKey}: ${safeMsg}`,
      );
    }

    const projectRoot = resolveManagedProjectRoot(request.cwd, {
      homeDir: deps.homeDir,
    });
    const workspaceEnv = buildManagedWorkspaceEnv(projectRoot);

    const wrap = buildLaunchWrapArgs({
      wrapperPath: prereqs.wrapperPath,
      provider: "terminal",
      cwd: projectRoot.hostCwd,
      agentId: terminalKey,
      workspaceId: request.workspaceId,
      kind: "terminal",
    });

    return {
      ...request,
      env: {
        ...request.env,
        GRIMSEL_URL: prereqs.boxGrimselUrl,
        GRIMSEL_AGENT_ID: grimselAgentId,
        GRIMSEL_WORKSPACE_ID: groupId,
        GRIMSEL_GROUP_ID: groupId,
        GRIMSEL_CONVERSATION_ID: conversationId,
        GRIMSEL_AGENT_KEY: scopedToken,
        GRIMSEL_SCOPED_TOKEN: scopedToken,
        GRIMSEL_BOX_DIR: boxDir,
        ...workspaceEnv,
        ...(resolvedConfig.runtimeManifestPath && !request.env.GRIMSEL_BOX_RUNTIME_MANIFEST
          ? { GRIMSEL_BOX_RUNTIME_MANIFEST: resolvedConfig.runtimeManifestPath }
          : {}),
      },
      wrap,
    };
  });

  const stopCommandRun = server.addHook("command.run.before", async ({ request }) => {
    const rawState = await deps.settingsService.readRawState().catch(() => null);
    if (rawState?.status === "ready" && !rawState.values.wrapCommands) {
      return;
    }

    const resolvedConfig = await deps.settingsService.resolveEffectiveConfig({ failClosed: true });
    const settings = resolvedConfig.settings;
    if (!settings.wrapCommands) {
      return;
    }

    const { token: adminToken } = deps.secretStore.readAdminToken();
    const prereqs = assertValidLaunchPrereqs({
      wrapperPath: settings.wrapperPath,
      stateRoot: settings.stateRoot,
      dboxUrl: settings.dboxUrl,
      adminToken,
    });

    const commandKey = buildCommandLaunchKey(request);
    const grimselAgentId = buildGrimselAgentId("command", commandKey);
    const groupId = buildGrimselGroupId(
      settings.groupMode,
      request.workspaceId,
      settings.fixedGroupId,
    );
    const conversationId = buildGrimselConversationId(request.workspaceId, commandKey);
    const boxDir = buildGrimselBoxDir(prereqs.stateRoot, commandKey);
    const ambient = !settings.nonAmbientProviders.includes("command");
    const commandTtlSecs = Math.max(
      60,
      Math.min(settings.defaultTokenTtlSecs, MAX_COMMAND_TOKEN_TTL_SECS),
    );

    const client = createClient({
      baseUrl: prereqs.normalizedDboxUrl,
      token: prereqs.adminToken,
    });

    let scopedToken: string;
    try {
      const result = await deps.tokenStore.mintEntityToken(client, {
        kind: "command",
        entityId: commandKey,
        workspaceId: request.workspaceId,
        grimselAgentId,
        groupId,
        conversationId,
        boxDir,
        ambient,
        ttlSecs: commandTtlSecs,
        note: buildCommandTokenNote(commandKey, request.workspaceId, request.purpose),
        stateRoot: prereqs.stateRoot,
      });
      scopedToken = result.token;
    } catch (err) {
      const safeMsg = redactSecrets(
        err instanceof Error ? err.message : String(err),
        [prereqs.adminToken],
      );
      throw new Error(
        `Grimsel fail-closed: failed to mint Agent Key for command ${commandKey}: ${safeMsg}`,
      );
    }

    const projectRoot = resolveManagedProjectRoot(request.cwd, {
      homeDir: deps.homeDir,
    });
    const workspaceEnv = buildManagedWorkspaceEnv(projectRoot);

    const wrap = buildLaunchWrapArgs({
      wrapperPath: prereqs.wrapperPath,
      provider: "command",
      cwd: projectRoot.hostCwd,
      agentId: commandKey,
      workspaceId: request.workspaceId,
      kind: "command",
    });

    return {
      ...request,
      env: {
        ...request.env,
        GRIMSEL_URL: prereqs.boxGrimselUrl,
        GRIMSEL_AGENT_ID: grimselAgentId,
        GRIMSEL_WORKSPACE_ID: groupId,
        GRIMSEL_GROUP_ID: groupId,
        GRIMSEL_CONVERSATION_ID: conversationId,
        GRIMSEL_AGENT_KEY: scopedToken,
        GRIMSEL_SCOPED_TOKEN: scopedToken,
        GRIMSEL_BOX_DIR: boxDir,
        ...workspaceEnv,
        ...(resolvedConfig.runtimeManifestPath && !request.env.GRIMSEL_BOX_RUNTIME_MANIFEST
          ? { GRIMSEL_BOX_RUNTIME_MANIFEST: resolvedConfig.runtimeManifestPath }
          : {}),
      },
      wrap,
    };
  });

  const stopAgentArchive = server.addHook("agent.archive.after", async ({ agent }) => {
    deps.launchStateTracker?.clear(agent.id);

    const managed = isManagedGrimselProvider(agent.provider);
    if (!managed) {
      // Zero-overhead pass-through for untouched ordinary agents:
      // only contact Grimsel if we actually tracked a token for this agent (e.g. legacy wrap).
      const alreadyTracked = deps.tokenStore.findByPaseoAgentId(agent.id);
      if (!alreadyTracked) {
        const rawState = await deps.settingsService.readRawState().catch(() => null);
        const stateRoot =
          rawState?.status === "ready" ? rawState.values.stateRoot : "/tmp/grimsel-box-paseo-state";
        if (hasExistingTokenMapFile(stateRoot)) {
          deps.tokenStore.loadFromDisk(stateRoot);
        }
        const trackedAfterLoad = deps.tokenStore.findByPaseoAgentId(agent.id);
        const legacyOptIn =
          rawState?.status === "ready" &&
          (rawState.values.wrapAllLegacyProviders === true || rawState.values.wrapAgents === true);
        if (!trackedAfterLoad && !legacyOptIn) {
          return;
        }
      }
    }

    try {
      const { client, stateRoot } = await tryBuildOptionalClient();
      deps.tokenStore.loadFromDisk(stateRoot);
      await deps.tokenStore.revokeForAgent(client, agent.id);
    } catch (err) {
      logWarn(
        `[grimsel] Error during agent.archive.after cleanup for ${agent.id}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  });

  const stopWorkspaceArchive = server.addHook("workspace.archive.after", async ({ workspace }) => {
    try {
      const { client, stateRoot } = await tryBuildOptionalClient();
      if (hasExistingTokenMapFile(stateRoot)) {
        deps.tokenStore.loadFromDisk(stateRoot);
      }
      const hasTracked = deps.tokenStore.findByWorkspaceId(workspace.id).length > 0;
      const { token } = deps.secretStore.readAdminToken();
      if (!hasTracked && !token) {
        return;
      }
      await deps.tokenStore.revokeForWorkspace(client, workspace.id);
    } catch (err) {
      logWarn(
        `[grimsel] Error during workspace.archive.after cleanup for ${workspace.id}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  });

  return () => {
    stopAgentOpen();
    stopTerminalCreate();
    stopCommandRun();
    stopAgentArchive();
    stopWorkspaceArchive();
  };
}
