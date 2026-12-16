import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  PluginHookContext,
  PluginHookPayload,
  PluginHooks,
  PluginNotifications,
  PluginNotificationSendInput,
  PluginServerContext,
  PluginSessionOpenRequest,
} from "@getpaseo/plugin/server";
import type {
  ProviderConnection,
  ProviderInput,
  ProviderRegistration,
} from "@getpaseo/plugin/server/provider";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resolveComposerPillPresentation } from "../../shared/pillState";
import {
  type AgentAsset,
  type DecisionAuditRecord,
  grimselGetAgentOverviewRpc,
  grimselGetConfigStatusRpc,
} from "../../shared/contracts";
import { isManagedGrimselProvider } from "../../shared/identity";
import {
  DEFAULT_DBOX_URL,
  DEFAULT_GRIMSEL_SETTINGS,
  DEFAULT_WEB_CONSOLE_URL,
  GRIMSEL_SETTINGS_SCHEMA_VERSION,
  grimselSettings,
  type GrimselPluginSettings,
  migrateGrimselSettings,
} from "../../shared/settings";
import { createAuditWatcher } from "../auditWatcher";
import { registerHooks } from "../hooks";
import { createLaunchStateTracker } from "../launchState";
import {
  createManagedProviderRegistrations,
  MANAGED_PROVIDER_ICON,
  registerManagedProviders,
  wrapManagedProviderConnection,
} from "../providers";
import { deriveProtectionState, registerRpcHandlers } from "../rpc";
import { createSecretStore } from "../secretStore";
import {
  createSettingsService,
  type GrimselSettingsHandle,
  type GrimselSettingsState,
} from "../settings";
import { createTokenStore } from "../tokenStore";
import { createGrimselClient } from "../grimselClient";

function makeExecutable(filePath: string, body = "#!/bin/sh\nexit 0\n"): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, body, { mode: 0o755 });
  fs.chmodSync(filePath, 0o755);
}

function makeSettingsHandle(initial: Partial<GrimselPluginSettings> = {}): GrimselSettingsHandle {
  const state: GrimselSettingsState = {
    status: "ready",
    revision: "rev-1",
    values: { ...DEFAULT_GRIMSEL_SETTINGS, ...initial },
  };
  return {
    async read() {
      return state;
    },
    subscribe() {
      return () => {};
    },
  };
}

function makeAgentAsset(overrides: Partial<AgentAsset> = {}): AgentAsset {
  return {
    agent_id: "paseo-grimsel-claude-ag_1",
    group_id: "paseo-ws-ws_1",
    mode: "grimsel-box",
    host: "devbox",
    pid: 1234,
    conversation_id: "ws_1",
    workload: "claude-agent-acp",
    status: "online",
    first_seen_ns: 1_750_000_000_000_000_000,
    last_seen_ns: 1_750_000_000_000_000_000,
    policy_generation: 4,
    taints: { conf: [], integ: [] },
    risk: 0,
    quarantined: false,
    deny_count: 0,
    ...overrides,
  };
}

function makeSessionOpenInput(wrap?: readonly [string, ...string[]]): ProviderInput {
  return {
    type: "session.open",
    requestId: "req-open-1",
    sessionId: "sess-1",
    history: "skip",
    config: {
      cwd: "/workspace/repo",
      env: {},
      mcpServers: {},
      settings: {},
      persist: true,
      ...(wrap !== undefined ? { wrap } : {}),
    },
  };
}

describe("Managed Grimsel Providers, Auto-Pairing, Schema v2 Migration & Truthful Status", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "grimsel-paseo-track1-"));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("registers the 3 independent managed providers with exact labels, commands, env overrides, launchWrap=true, and shield.svg icon", () => {
    const pluginRoot = path.resolve(__dirname, "..", "..");
    expect(fs.existsSync(path.join(pluginRoot, MANAGED_PROVIDER_ICON))).toBe(true);
    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(pluginRoot, "package.json"), "utf8"),
    ) as { files: string[] };
    expect(pkgJson.files).toContain(MANAGED_PROVIDER_ICON);

    const registered: ProviderRegistration[] = [];
    const server = {
      registerProvider(provider: ProviderRegistration) {
        registered.push(provider);
      },
    } as unknown as PluginServerContext;

    const settingsService = createSettingsService(makeSettingsHandle(), { env: {} });
    const secretStore = createSecretStore({
      secretFilePath: path.join(tmpDir, "missing.secret"),
      env: {},
    });

    registerManagedProviders(server, {
      settingsService,
      secretStore,
      env: {},
    });

    expect(registered.map((p) => p.id)).toEqual([
      "grimsel-claude",
      "grimsel-codex",
      "grimsel-opencode",
    ]);
    expect(registered.map((p) => p.label)).toEqual([
      "Claude Code · Grimsel",
      "Codex · Grimsel",
      "OpenCode · Grimsel",
    ]);
    expect(registered.map((p) => p.command)).toEqual([
      ["claude-agent-acp"],
      ["codex-acp"],
      ["opencode", "acp"],
    ]);
    for (const provider of registered) {
      expect(provider.icon).toBe("shield.svg");
      expect(provider.launchWrap).toBe(true);
      expect(typeof provider.status).toBe("function");
      expect(typeof provider.connect).toBe("function");
    }

    // Verify env overrides (shell-style and JSON array)
    const overridden = createManagedProviderRegistrations({
      settingsService,
      secretStore,
      env: {
        GRIMSEL_PASEO_CLAUDE_ACP_CMD: "/opt/bin/custom-claude-acp --stdio",
        GRIMSEL_PASEO_CODEX_ACP_CMD: '["/opt/my tools/codex-acp", "--flag"]',
        GRIMSEL_PASEO_OPENCODE_ACP_CMD: '"/opt/oc/opencode" acp --log-level warn',
      },
    });
    expect(overridden.map((p) => p.command)).toEqual([
      ["/opt/bin/custom-claude-acp", "--stdio"],
      ["/opt/my tools/codex-acp", "--flag"],
      ["/opt/oc/opencode", "acp", "--log-level", "warn"],
    ]);

    expect(isManagedGrimselProvider("grimsel-claude")).toBe(true);
    expect(isManagedGrimselProvider("grimsel-codex")).toBe(true);
    expect(isManagedGrimselProvider("grimsel-opencode")).toBe(true);
    expect(isManagedGrimselProvider("claude")).toBe(false);
    expect(isManagedGrimselProvider("codex")).toBe(false);
    expect(isManagedGrimselProvider("opencode")).toBe(false);
    expect(isManagedGrimselProvider("pi")).toBe(false);
  });

  it("enforces fail-closed double defense inside provider connect() rejecting missing/empty/relative wrap", async () => {
    const innerSend = vi.fn(async () => {});
    const innerClose = vi.fn(async () => {});
    const fakeInner: ProviderConnection = {
      version: 1,
      capabilities: ["session.launch_wrap", "prompt.message"],
      send: innerSend,
      onEvent: () => () => {},
      close: innerClose,
    };

    const launchStateTracker = createLaunchStateTracker();
    const wrapped = wrapManagedProviderConnection("grimsel-claude", fakeInner, launchStateTracker);

    // 1. Missing wrap -> rejected, inner.send never called, launch failure recorded
    await expect(wrapped.send(makeSessionOpenInput(undefined))).rejects.toThrow(
      /fail-closed.*without a Grimsel Box launch wrap/i,
    );
    expect(innerSend).not.toHaveBeenCalled();
    expect(launchStateTracker.getState("sess-1")?.lastError).toMatch(/fail-closed/i);

    // 2. Empty wrap array -> rejected
    await expect(
      wrapped.send(makeSessionOpenInput([] as unknown as [string, ...string[]])),
    ).rejects.toThrow(/fail-closed/i);

    // 3. Blank executable -> rejected
    await expect(wrapped.send(makeSessionOpenInput(["   "]))).rejects.toThrow(/fail-closed/i);

    // 4. Relative executable -> rejected
    await expect(
      wrapped.send(makeSessionOpenInput(["relative/run-paseo-in-grimsel-box.sh"])),
    ).rejects.toThrow(/fail-closed/i);
    expect(innerSend).not.toHaveBeenCalled();

    // 5. Valid absolute wrap -> delegates cleanly to inner.send
    const validOpen = makeSessionOpenInput([
      "/opt/grimsel/launchers/run-paseo-in-grimsel-box.sh",
      "--provider",
      "grimsel-claude",
      "--cwd",
      "/workspace/repo",
      "--agent-id",
      "sess-1",
      "--kind",
      "agent",
      "--",
    ]);
    await wrapped.send(validOpen);
    expect(innerSend).toHaveBeenCalledTimes(1);
    expect(innerSend).toHaveBeenCalledWith(validOpen);

    // 6. Non-session.open messages (e.g. catalog) delegate cleanly
    const catalogMsg: ProviderInput = { type: "catalog", requestId: "req-cat-1" };
    await wrapped.send(catalogMsg);
    expect(innerSend).toHaveBeenCalledTimes(2);
    expect(innerSend).toHaveBeenLastCalledWith(catalogMsg);

    // 7. Also verify createManagedProviderRegistrations wraps connect() end-to-end
    const mockRunAcp = vi.fn((opts) => ({
      id: opts.id,
      label: opts.label,
      icon: opts.icon,
      command: opts.command,
      launchWrap: true,
      connect: vi.fn(async () => fakeInner),
    }));
    const regs = createManagedProviderRegistrations({
      settingsService: createSettingsService(makeSettingsHandle(), { env: {} }),
      secretStore: createSecretStore({ secretFilePath: path.join(tmpDir, "s"), env: {} }),
      launchStateTracker,
      env: {},
      createAcpRegistration: mockRunAcp as unknown as typeof import("@getpaseo/plugin/server/acp").runAcpProvider,
    });
    const conn = await regs[0].connect({
      versions: [1],
      capabilities: ["session.launch_wrap"],
    });
    await expect(conn.send(makeSessionOpenInput(undefined))).rejects.toThrow(/fail-closed/i);
  });

  it("reports actionable status() for missing ACP CLI, missing wrapper, missing strands-box, and ready states", async () => {
    const cliDir = path.join(tmpDir, "cli-bin");
    const wrapperPath = path.join(tmpDir, "bundle", "launchers", "run-paseo-in-grimsel-box.sh");
    const boxBinPath = path.join(tmpDir, "bundle", "bin", "strands-box");

    // 1. Missing ACP CLI
    {
      const env: NodeJS.ProcessEnv = { PATH: cliDir };
      const settingsService = createSettingsService(makeSettingsHandle({ wrapperPath }), {
        env,
        systemBoxBinFallbacks: [],
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "missing.secret"),
        env,
      });
      const regs = createManagedProviderRegistrations({ settingsService, secretStore, env });
      const st = await regs[0].status!({});
      expect(st.available).toBe(false);
      expect(st.diagnostic).toMatch(/claude-agent-acp.*not found/i);
    }

    // Install claude-agent-acp on PATH
    makeExecutable(path.join(cliDir, "claude-agent-acp"));

    // 2. CLI present, wrapper missing
    {
      const env: NodeJS.ProcessEnv = { PATH: cliDir };
      const settingsService = createSettingsService(makeSettingsHandle({ wrapperPath: "" }), {
        env,
        systemBoxBinFallbacks: [],
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "missing.secret"),
        env,
      });
      const regs = createManagedProviderRegistrations({ settingsService, secretStore, env });
      const st = await regs[0].status!({});
      expect(st.available).toBe(false);
      expect(st.diagnostic).toMatch(/launcher unavailable.*grimsel paseo/i);
    }

    // Install wrapper, strands-box still missing
    makeExecutable(wrapperPath);
    {
      const env: NodeJS.ProcessEnv = { PATH: cliDir };
      const settingsService = createSettingsService(makeSettingsHandle({ wrapperPath }), {
        env,
        systemBoxBinFallbacks: [],
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "missing.secret"),
        env,
      });
      const regs = createManagedProviderRegistrations({ settingsService, secretStore, env });
      const st = await regs[0].status!({});
      expect(st.available).toBe(false);
      expect(st.diagnostic).toMatch(/strands-box.*unavailable/i);
    }

    // Install strands-box via GRIMSEL_BOX_BIN -> available=true (diagnostic hint until token paired)
    makeExecutable(boxBinPath);
    {
      const env: NodeJS.ProcessEnv = { PATH: cliDir, GRIMSEL_BOX_BIN: boxBinPath };
      const settingsService = createSettingsService(makeSettingsHandle({ wrapperPath }), {
        env,
        systemBoxBinFallbacks: [],
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "missing.secret"),
        env,
      });
      const regs = createManagedProviderRegistrations({ settingsService, secretStore, env });
      const stNoToken = await regs[0].status!({});
      expect(stNoToken.available).toBe(true);
      expect(stNoToken.diagnostic).toMatch(/admin token.*grimsel paseo/i);

      secretStore.writeAdminToken("adm_ready_1");
      const stReady = await regs[0].status!({});
      expect(stReady).toEqual({ available: true });
    }
  });

  it("auto-discovers paseo-pairing.json and runtime-manifest.json with strict precedence (settings > env > pairing > manifest > default)", async () => {
    const fakeHome = path.join(tmpDir, "home");
    const runtimeDir = path.join(fakeHome, ".grimsel", "runtimes", "0.1.0");
    const currentLink = path.join(fakeHome, ".grimsel", "runtimes", "current");
    const manifestWrapper = path.join(runtimeDir, "launchers", "run-paseo-in-grimsel-box.sh");
    const manifestBoxBin = path.join(runtimeDir, "bin", "strands-box");
    makeExecutable(manifestWrapper);
    makeExecutable(manifestBoxBin);
    fs.writeFileSync(
      path.join(runtimeDir, "runtime-manifest.json"),
      JSON.stringify({
        schema_version: 1,
        version: "0.1.0",
        os: "linux",
        arch: "x86_64",
        strands_box_bin: "bin/strands-box",
        paseo_wrapper: "launchers/run-paseo-in-grimsel-box.sh",
        config_dir: "configs",
        provider_template_map: {
          "grimsel-claude": "claude",
          "grimsel-codex": "codex",
          "grimsel-opencode": "opencode",
        },
      }),
    );
    fs.symlinkSync(runtimeDir, currentLink);

    // 1. Without pairing file: auto-discovers ~/.grimsel/runtimes/current/runtime-manifest.json
    {
      const env: NodeJS.ProcessEnv = { HOME: fakeHome };
      const settingsService = createSettingsService(makeSettingsHandle(), {
        env,
        systemBoxBinFallbacks: [],
      });
      const resolved = await settingsService.resolveEffectiveConfig();
      expect(resolved.settings.dboxUrl).toBe(DEFAULT_DBOX_URL);
      expect(resolved.dboxUrlSource).toBe("default");
      expect(resolved.settings.webConsoleUrl).toBe(DEFAULT_WEB_CONSOLE_URL);
      expect(resolved.settings.wrapperPath).toBe(path.join(currentLink, "launchers", "run-paseo-in-grimsel-box.sh"));
      expect(resolved.wrapperSource).toBe("manifest");
      expect(resolved.boxBin.executable).toBe(true);
    }

    // 2. With paseo-pairing.json: zero manual typing needed!
    const pairingWrapper = path.join(tmpDir, "pairing-wrapper.sh");
    makeExecutable(pairingWrapper);
    const pairingPath = path.join(fakeHome, ".grimsel", "paseo-pairing.json");
    fs.writeFileSync(
      pairingPath,
      JSON.stringify({
        schema_version: 1,
        dboxUrl: "http://127.0.0.1:18080",
        webConsoleUrl: "http://127.0.0.1:18000",
        adminToken: "pairing_admin_tok_123",
        runtimeManifestPath: path.join(runtimeDir, "runtime-manifest.json"),
        wrapperPath: pairingWrapper,
      }),
    );

    {
      const env: NodeJS.ProcessEnv = { HOME: fakeHome };
      const settingsService = createSettingsService(makeSettingsHandle(), {
        env,
        systemBoxBinFallbacks: [],
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "no-file-secret"),
        env,
      });

      const resolved = await settingsService.resolveEffectiveConfig();
      expect(resolved.pairingLoaded).toBe(true);
      expect(resolved.settings.dboxUrl).toBe("http://127.0.0.1:18080");
      expect(resolved.dboxUrlSource).toBe("pairing");
      expect(resolved.settings.webConsoleUrl).toBe("http://127.0.0.1:18000");
      expect(resolved.webConsoleUrlSource).toBe("pairing");
      expect(resolved.settings.wrapperPath).toBe(pairingWrapper);
      expect(resolved.wrapperSource).toBe("pairing");
      expect(resolved.runtimeManifestPath).toBe(path.join(runtimeDir, "runtime-manifest.json"));
      expect(secretStore.readAdminToken()).toEqual({
        token: "pairing_admin_tok_123",
        source: "pairing",
      });

      // Verify agent.open.before succeeds seamlessly using auto-paired config and injects GRIMSEL_BOX_RUNTIME_MANIFEST
      const handlers = new Map<
        keyof PluginHooks,
        (payload: unknown, ctx: PluginHookContext) => Promise<unknown>
      >();
      const server = {
        addHook<Name extends keyof PluginHooks>(
          name: Name,
          handler: (payload: PluginHookPayload<Name>, ctx: PluginHookContext) => Promise<unknown>,
        ) {
          handlers.set(name, handler as (p: unknown, c: PluginHookContext) => Promise<unknown>);
          return () => {};
        },
      } as unknown as PluginServerContext;

      const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            token_id: "tok_paired_1",
            token: "scoped_paired_1",
            agent_id: body.agent_id,
            group_id: body.group_id,
            ambient: body.ambient,
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 86_400_000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      });

      registerHooks(server, {
        settingsService,
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: path.join(tmpDir, "paired-state") }),
        createClient: (opts) =>
          createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      });

      const openRes = (await handlers.get("agent.open.before")!(
        {
          request: {
            agentId: "ag_paired",
            workspaceId: "ws_paired",
            provider: "grimsel-opencode",
            cwd: "/workspace/repo",
            reason: "create",
            purpose: "interactive",
            title: "OpenCode Managed",
            background: false,
            labels: {},
            metadata: {},
            capabilities: {
              tools: true,
              disabledTools: [],
              appendSystemPrompt: true,
              mcpServers: true,
            },
            tools: [],
            env: {},
            mcpServers: {},
          },
        },
        { signal: new AbortController().signal, paseo: {} as PluginHookContext["paseo"] },
      )) as PluginSessionOpenRequest;

      expect(openRes.wrap?.[0]).toBe(pairingWrapper);
      expect(openRes.env.GRIMSEL_URL).toBe("http://127.0.0.1:18080");
      expect(openRes.env.GRIMSEL_AGENT_ID).toBe("paseo-grimsel-opencode-ag_paired");
      expect(openRes.env.GRIMSEL_BOX_RUNTIME_MANIFEST).toBe(
        path.join(runtimeDir, "runtime-manifest.json"),
      );
    }

    // 3. Env var overrides pairing file; explicit settings override env var
    {
      const envWrapper = path.join(tmpDir, "env-wrapper.sh");
      const userWrapper = path.join(tmpDir, "user-wrapper.sh");
      makeExecutable(envWrapper);
      makeExecutable(userWrapper);
      const env: NodeJS.ProcessEnv = {
        GRIMSEL_PASEO_PAIRING_FILE: pairingPath,
        GRIMSEL_URL: "http://127.0.0.1:19090",
        GRIMSEL_PASEO_WRAPPER_PATH: envWrapper,
        DBOX_ADMIN_TOKEN: "env_admin_tok",
      };

      const envResolved = await createSettingsService(makeSettingsHandle(), {
        env,
        systemBoxBinFallbacks: [],
      }).resolveEffectiveConfig();
      expect(envResolved.settings.dboxUrl).toBe("http://127.0.0.1:19090");
      expect(envResolved.dboxUrlSource).toBe("env");
      expect(envResolved.settings.wrapperPath).toBe(envWrapper);
      expect(envResolved.wrapperSource).toBe("env");

      const secretStore = createSecretStore({
        secretFilePath: path.join(tmpDir, "override.secret"),
        env,
      });
      expect(secretStore.readAdminToken()).toEqual({ token: "env_admin_tok", source: "env" });
      secretStore.writeAdminToken("file_admin_tok");
      expect(secretStore.readAdminToken()).toEqual({ token: "file_admin_tok", source: "file" });

      const userResolved = await createSettingsService(
        makeSettingsHandle({
          dboxUrl: "http://127.0.0.1:28080",
          wrapperPath: userWrapper,
        }),
        { env, systemBoxBinFallbacks: [] },
      ).resolveEffectiveConfig();
      expect(userResolved.settings.dboxUrl).toBe("http://127.0.0.1:28080");
      expect(userResolved.dboxUrlSource).toBe("settings");
      expect(userResolved.settings.wrapperPath).toBe(userWrapper);
      expect(userResolved.wrapperSource).toBe("settings");
    }
  });

  it("migrates v1 settings safely to schemaVersion 2 without forcing global wrapping", () => {
    expect(grimselSettings.version).toBe(GRIMSEL_SETTINGS_SCHEMA_VERSION);
    expect(GRIMSEL_SETTINGS_SCHEMA_VERSION).toBe(2);
    expect(DEFAULT_GRIMSEL_SETTINGS.wrapAgents).toBe(false);
    expect(DEFAULT_GRIMSEL_SETTINGS.wrapAllLegacyProviders).toBe(false);
    expect(DEFAULT_GRIMSEL_SETTINGS.legacyWrapMigrationPending).toBe(false);
    expect(DEFAULT_GRIMSEL_SETTINGS.wrapTerminals).toBe(false);
    expect(DEFAULT_GRIMSEL_SETTINGS.wrapCommands).toBe(false);
    expect(DEFAULT_GRIMSEL_SETTINGS.wrapperPath).toBe("");

    // Upgrading v1 config with wrapAgents: true -> sets wrapAgents=false, wrapAllLegacyProviders=false, legacyWrapMigrationPending=true
    const migratedFromWrapOn = migrateGrimselSettings(
      {
        dboxUrl: "http://127.0.0.1:8080",
        webConsoleUrl: "http://127.0.0.1:8000",
        wrapperPath: "/opt/legacy/run-paseo-in-grimsel-box.sh",
        stateRoot: "/var/tmp/grimsel-state",
        groupMode: "fixed",
        fixedGroupId: "team-sec",
        defaultTokenTtlSecs: 7200,
        nonAmbientProviders: ["codex"],
        wrapAgents: true,
        wrapTerminals: false,
        wrapCommands: true,
        notifyOnDeny: true,
      },
      1,
    );
    expect(migratedFromWrapOn).toEqual({
      schemaVersion: 2,
      dboxUrl: "",
      webConsoleUrl: "",
      wrapperPath: "/opt/legacy/run-paseo-in-grimsel-box.sh",
      stateRoot: "/var/tmp/grimsel-state",
      groupMode: "fixed",
      fixedGroupId: "team-sec",
      defaultTokenTtlSecs: 7200,
      nonAmbientProviders: ["codex"],
      wrapAgents: false,
      wrapAllLegacyProviders: false,
      legacyWrapMigrationPending: true,
      wrapTerminals: false,
      wrapCommands: true,
      notifyOnDeny: true,
    });

    // Upgrading v1 config with wrapAgents: false and custom URL -> preserves custom URL and keeps migration banner off
    const migratedFromWrapOff = migrateGrimselSettings(
      {
        dboxUrl: "https://grimsel.internal.example:8443",
        webConsoleUrl: "https://console.internal.example",
        wrapAgents: false,
      },
      1,
    );
    expect(migratedFromWrapOff.legacyWrapMigrationPending).toBe(false);
    expect(migratedFromWrapOff.dboxUrl).toBe("https://grimsel.internal.example:8443");
    expect(migratedFromWrapOff.webConsoleUrl).toBe("https://console.internal.example");
    expect(migratedFromWrapOff.wrapAgents).toBe(false);
    expect(migratedFromWrapOff.wrapAllLegacyProviders).toBe(false);
  });

  it("derives truthful heartbeat-based protectionState and ComposerPill visibility across all states", async () => {
    const nowMs = 1_750_000_100_000; // 100s after base epoch
    const freshLastSeenNs = (nowMs - 10_000) * 1_000_000; // 10s ago
    const staleLastSeenNs = (nowMs - 180_000) * 1_000_000; // 180s ago (>90s threshold)
    const healthy = {
      status: "ok",
      generation: 4,
      policy_hash: "abc123",
      retained_events: 10,
      retention_secs: 3600,
      poisoned: false,
      storage_error: null,
    };

    // 1. Ordinary provider without Grimsel record -> unmanaged, ComposerPill completely hidden!
    expect(
      deriveProtectionState({
        isManagedProvider: false,
        hasTrackedToken: false,
        reachable: true,
        controlPlaneError: null,
        health: healthy,
        agent: null,
        launchError: null,
        nowMs,
      }).state,
    ).toBe("unmanaged");
    expect(
      resolveComposerPillPresentation({
        provider: "claude",
        isLoading: false,
        isError: false,
        overview: {
          reachable: true,
          error: null,
          protectionState: "unmanaged",
          protectionReason: null,
          launchError: null,
          health: healthy,
          agent: null,
        },
      }),
    ).toBeNull();
    // Even while loading or when Grimsel errors, ordinary provider pill stays hidden!
    expect(
      resolveComposerPillPresentation({
        provider: "codex",
        isLoading: true,
        isError: false,
        overview: null,
      }),
    ).toBeNull();

    // 2. Ordinary provider WITH verified active Grimsel session -> visible protected pill
    const ordinaryVerified = resolveComposerPillPresentation({
      provider: "claude",
      isLoading: false,
      isError: false,
      overview: {
        reachable: true,
        error: null,
        protectionState: "protected",
        protectionReason: null,
        launchError: null,
        health: healthy,
        agent: makeAgentAsset({ agent_id: "paseo-claude-ag_1", last_seen_ns: freshLastSeenNs }),
      },
    });
    expect(ordinaryVerified).not.toBeNull();
    expect(ordinaryVerified?.icon).toBe("ShieldCheck");

    // 3. Managed provider with local token minted ONLY (no Grimsel heartbeat yet) -> starting (NEVER protected!)
    const startingState = deriveProtectionState({
      isManagedProvider: true,
      hasTrackedToken: true,
      reachable: true,
      controlPlaneError: null,
      health: healthy,
      agent: null,
      launchError: null,
      nowMs,
    });
    expect(startingState.state).toBe("starting");
    const startingPill = resolveComposerPillPresentation({
      provider: "grimsel-claude",
      isLoading: false,
      isError: false,
      overview: {
        reachable: true,
        error: null,
        protectionState: "starting",
        protectionReason: startingState.reason,
        launchError: null,
        health: healthy,
        agent: null,
      },
    });
    expect(startingPill?.label).toContain("启动中");

    // 4. Managed provider with fresh online heartbeat -> protected
    expect(
      deriveProtectionState({
        isManagedProvider: true,
        hasTrackedToken: true,
        reachable: true,
        controlPlaneError: null,
        health: healthy,
        agent: makeAgentAsset({ status: "online", last_seen_ns: freshLastSeenNs }),
        launchError: null,
        nowMs,
      }).state,
    ).toBe("protected");

    // 5. Managed provider with offline heartbeat OR stale heartbeat OR Grimsel unreachable -> degraded
    expect(
      deriveProtectionState({
        isManagedProvider: true,
        hasTrackedToken: true,
        reachable: true,
        controlPlaneError: null,
        health: healthy,
        agent: makeAgentAsset({ status: "offline", last_seen_ns: freshLastSeenNs }),
        launchError: null,
        nowMs,
      }).state,
    ).toBe("degraded");
    expect(
      deriveProtectionState({
        isManagedProvider: true,
        hasTrackedToken: true,
        reachable: true,
        controlPlaneError: null,
        health: healthy,
        agent: makeAgentAsset({ status: "online", last_seen_ns: staleLastSeenNs }),
        launchError: null,
        nowMs,
      }).state,
    ).toBe("degraded");
    expect(
      deriveProtectionState({
        isManagedProvider: true,
        hasTrackedToken: true,
        reachable: false,
        controlPlaneError: "ECONNREFUSED",
        health: null,
        agent: null,
        launchError: null,
        nowMs,
      }).state,
    ).toBe("degraded");

    // 6. Managed provider quarantined -> quarantined
    expect(
      deriveProtectionState({
        isManagedProvider: true,
        hasTrackedToken: true,
        reachable: true,
        controlPlaneError: null,
        health: healthy,
        agent: makeAgentAsset({ quarantined: true, last_seen_ns: freshLastSeenNs }),
        launchError: null,
        nowMs,
      }).state,
    ).toBe("quarantined");

    // 7. Managed provider with recorded launch failure -> failed via grimsel.get_agent_overview RPC
    const launchStateTracker = createLaunchStateTracker();
    launchStateTracker.recordFailure({
      paseoAgentId: "ag_fail",
      provider: "grimsel-codex",
      error: "Grimsel fail-closed: wrapperPath does not exist",
    });

    const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
    const server = {
      handle(contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) {
        rpcHandlers.set(contract.name, handler);
      },
    } as unknown as PluginServerContext;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/v1/health")) {
        return new Response(JSON.stringify(healthy), { status: 200 });
      }
      if (url.includes("/v1/agents")) {
        return new Response(JSON.stringify({ agents: [], total: 0, online_count: 0 }), {
          status: 200,
        });
      }
      if (url.endsWith("/v1/groups")) {
        return new Response(JSON.stringify({ groups: [] }), { status: 200 });
      }
      if (url.includes("/v1/taint/state")) {
        return new Response(
          JSON.stringify({
            principal_count: 0,
            tainted_principal_count: 0,
            object_count: 0,
            taint_spread: 0,
            alerts: [],
            principals: [],
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const disposeRpc = registerRpcHandlers(server, {
      settingsService: createSettingsService(makeSettingsHandle(), {
        env: {},
        systemBoxBinFallbacks: [],
      }),
      secretStore: createSecretStore({ secretFilePath: path.join(tmpDir, "s"), env: {} }),
      tokenStore: createTokenStore({ initialStateRoot: path.join(tmpDir, "st") }),
      launchStateTracker,
      env: {},
      nowMs: () => nowMs,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    const failedOverview = (await rpcHandlers.get(grimselGetAgentOverviewRpc.name)!(
      { paseoAgentId: "ag_fail", provider: "grimsel-codex" },
      {},
    )) as { protectionState: string; launchError: string | null };
    expect(failedOverview.protectionState).toBe("failed");
    expect(failedOverview.launchError).toContain("wrapperPath does not exist");

    const failedPill = resolveComposerPillPresentation({
      provider: "grimsel-codex",
      isLoading: false,
      isError: false,
      overview: {
        reachable: true,
        error: null,
        protectionState: "failed",
        protectionReason: failedOverview.launchError,
        launchError: failedOverview.launchError,
        health: healthy,
        agent: null,
      },
    });
    expect(failedPill?.label).toBe("Grimsel · 启动失败");
    expect(failedPill?.title).toContain("wrapperPath does not exist");

    // Verify grimsel.get_config_status returns all 3 managed providers
    const cfgStatus = (await rpcHandlers.get(grimselGetConfigStatusRpc.name)!({}, {})) as {
      managedProviders: Array<{ id: string; available: boolean }>;
      dboxUrl: string;
      dboxUrlSource: string;
    };
    expect(cfgStatus.dboxUrl).toBe(DEFAULT_DBOX_URL);
    expect(cfgStatus.dboxUrlSource).toBe("default");
    expect(cfgStatus.managedProviders.map((p) => p.id)).toEqual([
      "grimsel-claude",
      "grimsel-codex",
      "grimsel-opencode",
    ]);

    disposeRpc();
  });

  it("extracts fallback Paseo agentId cleanly for managed grimsel-* Grimsel IDs in auditWatcher", async () => {
    const sentInputs: PluginNotificationSendInput[] = [];
    const notifications: PluginNotifications = {
      send: vi.fn(async (input: PluginNotificationSendInput) => {
        sentInputs.push(input);
        return { status: "sent" as const, notificationId: "n-gr" };
      }),
    };

    const denyRecord: DecisionAuditRecord = {
      audit_id: 501,
      ts_ns: 1_750_000_000_000_000,
      request_id: "req-gr-1",
      group_id: "paseo-ws-ws_1",
      agent_id: "paseo-grimsel-claude-ag_42",
      action: "http:request",
      input: { host: "evil.example" },
      decision: "deny",
      determining_policies: ["deny_egress"],
      errors: ["blocked"],
      generation: 1,
      policy_hash: "h1",
      delegation: null,
      taints: null,
    };

    const encoder = new TextEncoder();
    const fetchMock = vi.fn(async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            encoder.encode(`event: decision\nid: 501\ndata: ${JSON.stringify(denyRecord)}\n\n`),
          );
        },
      });
      return new Response(stream as unknown as ConstructorParameters<typeof Response>[0], {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    });

    const watcher = createAuditWatcher({
      notifications,
      settingsService: createSettingsService(makeSettingsHandle({ notifyOnDeny: true }), {
        env: {},
      }),
      secretStore: createSecretStore({
        secretFilePath: path.join(tmpDir, "missing.secret"),
        env: { DBOX_ADMIN_TOKEN: "adm_1" },
      }),
      tokenStore: createTokenStore({ initialStateRoot: path.join(tmpDir, "st-audit") }),
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      initialBackoffMs: 15,
    });

    watcher.start();
    const deadline = Date.now() + 2_000;
    while (Date.now() < deadline && sentInputs.length < 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    await watcher.stop();

    expect(sentInputs).toHaveLength(1);
    expect(sentInputs[0].open).toEqual({ type: "agent", agentId: "ag_42" });
    expect(sentInputs[0].data?.paseoAgentId).toBe("ag_42");
  });
});
