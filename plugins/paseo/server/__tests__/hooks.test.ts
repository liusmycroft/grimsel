import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  PluginCommandRunRequest,
  PluginHookContext,
  PluginHookPayload,
  PluginHooks,
  PluginServerContext,
  PluginSessionOpenRequest,
  PluginTerminalCreateRequest,
} from "@getpaseo/plugin/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_GRIMSEL_SETTINGS,
  grimselSettingsSchema,
  type GrimselPluginSettings,
} from "../../shared/settings";
import { registerHooks } from "../hooks";
import { mapHostPathToPolicyPath, resolveManagedProjectRoot } from "../launchWrap";
import { createSecretStore } from "../secretStore";
import { createSettingsService, type GrimselSettingsHandle, type GrimselSettingsState } from "../settings";
import {
  createTokenMaintenance,
  createTokenStore,
  findRegistryAgentCoverage,
  matchesEntityConfigFilename,
  shellSanitizeUtf8,
} from "../tokenStore";
import { createGrimselClient, type GrimselClientOptions } from "../grimselClient";
import { syntheticKey } from "./testHelpers";

interface HarnessSetup {
  tmpDir: string;
  wrapperPath: string;
  stateRoot: string;
  runtimeConfigDir: string;
  secretFile: string;
}

function createTempHarness(): HarnessSetup {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "grimsel-paseo-hooks-"));
  const wrapperPath = path.join(tmpDir, "run-paseo-in-grimsel-box.sh");
  fs.writeFileSync(wrapperPath, "#!/usr/bin/env bash\nexit 0\n", { mode: 0o755 });
  fs.chmodSync(wrapperPath, 0o755);

  const stateRoot = path.join(tmpDir, "state");
  const runtimeConfigDir = path.join(tmpDir, "runtime-configs");
  fs.mkdirSync(runtimeConfigDir, { recursive: true });
  const secretFile = path.join(tmpDir, "secrets", "admin-token.secret");
  return { tmpDir, wrapperPath, stateRoot, runtimeConfigDir, secretFile };
}

function createMockSettingsHandle(
  initial: Partial<GrimselPluginSettings> | { invalid: string },
): {
  handle: GrimselSettingsHandle;
  setState: (next: GrimselSettingsState) => void;
} {
  let state: GrimselSettingsState =
    "invalid" in initial
      ? { status: "invalid", revision: "rev-1", error: initial.invalid }
      : {
          status: "ready",
          revision: "rev-1",
          values: { ...DEFAULT_GRIMSEL_SETTINGS, ...initial },
        };
  const listeners = new Set<(s: GrimselSettingsState) => void | Promise<void>>();

  return {
    handle: {
      async read() {
        return state;
      },
      subscribe(listener) {
        listeners.add(listener);
        return () => {
          listeners.delete(listener);
        };
      },
    },
    setState(next) {
      state = next;
      for (const l of listeners) {
        void l(next);
      }
    },
  };
}

function createMockHookRegistry() {
  const handlers = new Map<
    keyof PluginHooks,
    (payload: unknown, context: PluginHookContext) => Promise<unknown>
  >();

  const server = {
    addHook<Name extends keyof PluginHooks>(
      name: Name,
      handler: (payload: PluginHookPayload<Name>, context: PluginHookContext) => Promise<unknown>,
    ) {
      handlers.set(
        name,
        handler as (payload: unknown, context: PluginHookContext) => Promise<unknown>,
      );
      return () => {
        handlers.delete(name);
      };
    },
  } as unknown as PluginServerContext;

  async function invoke<Name extends keyof PluginHooks>(
    name: Name,
    payload: PluginHookPayload<Name>,
    context: PluginHookContext,
  ): Promise<unknown> {
    const fn = handlers.get(name);
    if (!fn) {
      throw new Error(`Hook not registered: ${String(name)}`);
    }
    return fn(payload, context);
  }

  return { server, handlers, invoke };
}

function makeOpenRequest(
  overrides: Partial<PluginSessionOpenRequest> = {},
): PluginSessionOpenRequest {
  return {
    agentId: "ag_123",
    workspaceId: "ws_456",
    provider: "grimsel-claude",
    cwd: "/workspace/repo",
    reason: "create",
    purpose: "interactive",
    title: "Test Agent",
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
    env: { EXISTING_VAR: "keep-me" },
    mcpServers: {},
    ...overrides,
  };
}

function makeHookContext(options?: {
  providerEntries?: Array<{ provider: string; launchWrap?: boolean }>;
  setMetadata?: (patch: Record<string, unknown>) => Promise<void>;
}): PluginHookContext {
  const entries = options?.providerEntries ?? [
    { provider: "grimsel-claude", launchWrap: true },
    { provider: "grimsel-codex", launchWrap: true },
    { provider: "grimsel-opencode", launchWrap: true },
    { provider: "claude", launchWrap: true },
    { provider: "codex", launchWrap: true },
    { provider: "custom-provider", launchWrap: false },
  ];
  const setMetadata = options?.setMetadata ?? (async () => {});

  return {
    signal: new AbortController().signal,
    paseo: {
      providers: {
        snapshot: vi.fn(async () => ({
          entries,
          generatedAt: new Date().toISOString(),
          requestId: "req-1",
        })),
      },
      agents: {
        ref: vi.fn(() => ({
          setMetadata,
        })),
      },
    } as unknown as PluginHookContext["paseo"],
  };
}

describe("secretStore & tokenStore", () => {
  let harness: HarnessSetup;

  beforeEach(() => {
    harness = createTempHarness();
  });

  afterEach(() => {
    fs.rmSync(harness.tmpDir, { recursive: true, force: true });
  });

  it("writes adminKey atomically with 0600 mode, prefers file > GRIMSEL_ADMIN_KEY > DBOX_ADMIN_TOKEN, and clears cleanly", () => {
    const legacyEnv: NodeJS.ProcessEnv = { DBOX_ADMIN_TOKEN: "env-token-123" };
    const legacyStore = createSecretStore({ secretFilePath: harness.secretFile, env: legacyEnv });
    expect(legacyStore.readAdminToken()).toEqual({ token: "env-token-123", source: "env" });

    const primaryAdminKey = syntheticKey("adm", "primary");
    const env: NodeJS.ProcessEnv = {
      GRIMSEL_ADMIN_KEY: primaryAdminKey,
      DBOX_ADMIN_TOKEN: "env-token-123",
    };
    const store = createSecretStore({ secretFilePath: harness.secretFile, env });

    expect(store.readAdminToken()).toEqual({ token: primaryAdminKey, source: "env" });

    const written = store.writeAdminToken("file-token-abc");
    expect(written).toEqual({ token: "file-token-abc", source: "file" });
    expect(store.readAdminToken()).toEqual({ token: "file-token-abc", source: "file" });

    const fileMode = fs.statSync(harness.secretFile).mode & 0o777;
    const dirMode = fs.statSync(path.dirname(harness.secretFile)).mode & 0o777;
    expect(fileMode).toBe(0o600);
    expect(dirMode).toBe(0o700);

    // Rejects tokens containing spaces or control chars
    expect(() => store.writeAdminToken("bad token\nwith newline")).toThrow(
      /Invalid admin token format/,
    );

    // Clearing falls back to env (GRIMSEL_ADMIN_KEY)
    const cleared = store.writeAdminToken("");
    expect(cleared).toEqual({ token: primaryAdminKey, source: "env" });
    expect(fs.existsSync(harness.secretFile)).toBe(false);
  });

  it("persists non-secret token metadata with 0600 mode, auto-renews near expiry, and cleans orphan configs safely", async () => {
    let now = 1_700_000_000_000;
    let mintedSeq = 0;
    const revokedIds: string[] = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (method === "POST" && url.endsWith("/v1/keys")) {
        mintedSeq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            key_id: `tok_${mintedSeq}`,
            key: `secret_scoped_${mintedSeq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: now * 1_000_000,
            expires_at_ns: (now + Number(body.ttl_secs) * 1000) * 1_000_000,
            note: body.note,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const keyId = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedIds.push(keyId);
        return new Response(JSON.stringify({ key_id: keyId, revoked: true }), { status: 200 });
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(
          JSON.stringify({
            keys: [
              {
                key_id: "tok_reconciled",
                agent_id: "paseo-claude-ag_reloaded",
                workspace_id: "paseo-ws-ws_r",
                group_id: "paseo-ws-ws_r",
                roles: [],
                require_delegation: false,
                created_at_ns: now * 1_000_000,
                expires_at_ns: (now + 3600_000) * 1_000_000,
                revoked: false,
                status: "active",
                note: "paseo:agent=ag_reloaded workspace=ws_r provider=claude",
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      renewalLeadMs: 10 * 60 * 1000,
      nowMs: () => now,
    });

    // First mint (TTL 3600s)
    const first = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "agent-1",
      workspaceId: "ws-1",
      provider: "claude",
      grimselAgentId: "paseo-claude-agent-1",
      groupId: "paseo-ws-ws-1",
      conversationId: "ws-1",
      boxDir: path.join(harness.stateRoot, "agent-1"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(first.token).toBe("secret_scoped_1");
    expect(first.reused).toBe(false);

    // Persisted map MUST be 0600 and MUST NOT contain plaintext secret!
    const mapPath = path.join(harness.stateRoot, ".paseo-token-map.json");
    expect(fs.statSync(mapPath).mode & 0o777).toBe(0o600);
    const mapContents = fs.readFileSync(mapPath, "utf8");
    expect(mapContents).toContain("tok_1");
    expect(mapContents).not.toContain("secret_scoped_1");

    // Reopen 5 minutes later (55m left > 10m lead) -> reuses cached token
    now += 5 * 60 * 1000;
    const second = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "agent-1",
      workspaceId: "ws-1",
      provider: "claude",
      grimselAgentId: "paseo-claude-agent-1",
      groupId: "paseo-ws-ws-1",
      conversationId: "ws-1",
      boxDir: path.join(harness.stateRoot, "agent-1"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(second.reused).toBe(true);
    expect(second.token).toBe("secret_scoped_1");

    // Advance to 8 minutes before expiry (< 10m renewal window) -> renews WITHOUT revoking still-valid tok_1
    now += 47 * 60 * 1000;
    const renewed = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "agent-1",
      workspaceId: "ws-1",
      provider: "claude",
      grimselAgentId: "paseo-claude-agent-1",
      groupId: "paseo-ws-ws-1",
      conversationId: "ws-1",
      boxDir: path.join(harness.stateRoot, "agent-1"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(renewed.reused).toBe(false);
    expect(renewed.token).toBe("secret_scoped_2");
    expect(renewed.supersededTokenIds).toEqual(["tok_1"]);
    expect(revokedIds).toEqual([]);

    // Reconcile active tokens after plugin reload via GET /v1/tokens
    await tokenStore.reconcileFromGrimsel(client, harness.stateRoot);
    const reloaded = tokenStore.findByPaseoAgentId("ag_reloaded");
    expect(reloaded?.tokenId).toBe("tok_reconciled");
    expect(reloaded?.workspaceId).toBe("ws_r");

    // Test cleanupRuntimeArtifacts boundary matching & symlink safety
    const targetCfg = path.join(harness.runtimeConfigDir, "claude-agent-1-9999.toml");
    const siblingCfg = path.join(harness.runtimeConfigDir, "claude-agent-10-9999.toml");
    const outsideFile = path.join(harness.tmpDir, "outside.toml");
    const symlinkCfg = path.join(harness.runtimeConfigDir, "codex-agent-1-symlink.toml");
    fs.writeFileSync(targetCfg, "test=1\n");
    fs.writeFileSync(siblingCfg, "test=2\n");
    fs.writeFileSync(outsideFile, "keep=1\n");
    fs.symlinkSync(outsideFile, symlinkCfg);

    const removed = tokenStore.cleanupRuntimeArtifacts("agent-1");
    expect(removed).toBe(1);
    expect(fs.existsSync(targetCfg)).toBe(false);
    expect(fs.existsSync(siblingCfg)).toBe(true);
    expect(fs.existsSync(outsideFile)).toBe(true);
    expect(fs.lstatSync(symlinkCfg).isSymbolicLink()).toBe(true);
  });

  it("matches wrapper UTF-8 byte sanitization, strict anchored filenames, and GRIMSEL_BOX_CONFIG_DIR priority", () => {
    expect(shellSanitizeUtf8("dev中id")).toBe("dev___id");
    expect(shellSanitizeUtf8("..hidden..name")).toBe("_hidden_name");
    expect(shellSanitizeUtf8(".leading")).toBe("leading");
    expect(shellSanitizeUtf8("___")).toBe("");
    expect(shellSanitizeUtf8("a".repeat(120))).toHaveLength(96);

    expect(matchesEntityConfigFilename("claude-cleanup-agent-1234.toml", "cleanup-agent")).toBe(true);
    expect(matchesEntityConfigFilename("cleanup-agent-sub-1234.toml", "cleanup-agent")).toBe(false);
    expect(
      matchesEntityConfigFilename("claude-cleanup-agent-sub-1234.toml", "cleanup-agent"),
    ).toBe(false);
    expect(matchesEntityConfigFilename("cleanup-agent-1234.toml", "cleanup-agent")).toBe(false);
    expect(matchesEntityConfigFilename("codex-dev___id-1234.toml", "dev中id")).toBe(true);
    expect(matchesEntityConfigFilename("codex-dev_id-1234.toml", "dev中id")).toBe(false);

    // Verify GRIMSEL_BOX_CONFIG_DIR takes precedence over GRIMSEL_BOX_RUNTIME_CONFIG_DIR
    const primaryDir = path.join(harness.tmpDir, "primary-cfg");
    const fallbackDir = path.join(harness.tmpDir, "fallback-cfg");
    fs.mkdirSync(primaryDir, { recursive: true });
    fs.mkdirSync(fallbackDir, { recursive: true });

    const primaryTarget = path.join(primaryDir, "codex-dev___id-1234.toml");
    const primarySibling = path.join(primaryDir, "claude-cleanup-agent-sub-1234.toml");
    const fallbackTarget = path.join(fallbackDir, "codex-dev___id-5678.toml");
    fs.writeFileSync(primaryTarget, "ok=1\n");
    fs.writeFileSync(primarySibling, "keep=1\n");
    fs.writeFileSync(fallbackTarget, "keep-fallback=1\n");

    const storePrimary = createTokenStore({
      env: {
        GRIMSEL_BOX_CONFIG_DIR: primaryDir,
        GRIMSEL_BOX_RUNTIME_CONFIG_DIR: fallbackDir,
      },
    });
    expect(storePrimary.cleanupRuntimeArtifacts("dev中id")).toBe(1);
    expect(fs.existsSync(primaryTarget)).toBe(false);
    expect(fs.existsSync(primarySibling)).toBe(true);
    expect(fs.existsSync(fallbackTarget)).toBe(true);

    // Fallback env var is used only when GRIMSEL_BOX_CONFIG_DIR is unset
    const storeFallback = createTokenStore({
      env: {
        GRIMSEL_BOX_RUNTIME_CONFIG_DIR: fallbackDir,
      },
    });
    expect(storeFallback.cleanupRuntimeArtifacts("dev中id")).toBe(1);
    expect(fs.existsSync(fallbackTarget)).toBe(false);
  });

  it("recovers persisted records and pendingRevoke across a fresh TokenStore reload and runs maintenance", async () => {
    let now = 1_700_000_000_000;
    let seq = 0;
    let grimselAvailable = false;
    const revokedIds: string[] = [];
    const serverTokens = new Map<
      string,
      {
        token_id: string;
        agent_id: string;
        group_id: string;
        ambient: boolean;
        created_at_ns: number;
        expires_at_ns: number;
        revoked: boolean;
        status: string;
        note: string;
      }
    >();

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (!grimselAvailable) {
        return new Response(
          JSON.stringify({ error: { code: "UNAVAILABLE", message: "grimsel restarting" } }),
          { status: 503 },
        );
      }
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const tokenId = `tok_reload_${seq}`;
        const expiresAtNs = (now + Number(body.ttl_secs) * 1000) * 1_000_000;
        const info = {
          key_id: tokenId,
          token_id: tokenId,
          agent_id: String(body.agent_id),
          workspace_id: String(body.workspace_id),
          group_id: String(body.workspace_id),
          roles: [],
          require_delegation: Boolean(body.require_delegation),
          ambient: !Boolean(body.require_delegation),
          created_at_ns: now * 1_000_000,
          expires_at_ns: expiresAtNs,
          revoked: false,
          status: "active",
          note: String(body.note ?? ""),
        };
        serverTokens.set(tokenId, info);
        return new Response(
          JSON.stringify({ ...info, key: `secret_reload_${seq}`, token: `secret_reload_${seq}` }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(
          JSON.stringify({ keys: Array.from(serverTokens.values()) }),
          { status: 200 },
        );
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const tokenId = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedIds.push(tokenId);
        const existing = serverTokens.get(tokenId);
        if (existing) {
          existing.revoked = true;
          existing.status = "revoked";
        }
        return new Response(JSON.stringify({ key_id: tokenId, revoked: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    // Instance 1 mints two tokens while Grimsel is up
    grimselAvailable = true;
    const storeBeforeReload = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      renewalLeadMs: 10 * 60 * 1000,
      nowMs: () => now,
    });

    const agPending = await storeBeforeReload.ensureAgentToken(client, {
      paseoAgentId: "ag_pending",
      workspaceId: "ws_1",
      provider: "claude",
      grimselAgentId: "paseo-claude-ag_pending",
      groupId: "paseo-ws-ws_1",
      conversationId: "ws_1",
      boxDir: path.join(harness.stateRoot, "ag_pending"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    const agExpiring = await storeBeforeReload.ensureAgentToken(client, {
      paseoAgentId: "ag_expiring",
      workspaceId: "ws_1",
      provider: "claude",
      grimselAgentId: "paseo-claude-ag_expiring",
      groupId: "paseo-ws-ws_1",
      conversationId: "ws_1",
      boxDir: path.join(harness.stateRoot, "ag_expiring"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });

    // Grimsel goes down while archiving ag_pending -> persisted with pendingRevoke: true!
    grimselAvailable = false;
    const failedArchive = await storeBeforeReload.revokeForAgent(client, "ag_pending");
    expect(failedArchive.revokedTokenIds).toEqual([]);
    expect(storeBeforeReload.getPendingRevokeCount()).toBe(1);
    expect(storeBeforeReload.getActiveCount()).toBe(1);

    // Seed a server-only token not in local disk map
    serverTokens.set("tok_server_only", {
      token_id: "tok_server_only",
      agent_id: "paseo-codex-ag_remote",
      group_id: "paseo-ws-ws_2",
      ambient: true,
      created_at_ns: now * 1_000_000,
      expires_at_ns: (now + 7200_000) * 1_000_000,
      revoked: false,
      status: "active",
      note: "paseo:agent=ag_remote workspace=ws_2 provider=codex",
    });

    // Simulate plugin reload: brand-new TokenStore instance reading from same stateRoot
    const infoLogs: string[] = [];
    const storeAfterReload = createTokenStore({
      runtimeConfigDir: harness.runtimeConfigDir,
      renewalLeadMs: 10 * 60 * 1000,
      nowMs: () => now,
      info: (m) => infoLogs.push(m),
      warn: () => {},
    });

    const { handle } = createMockSettingsHandle({
      dboxUrl: "http://127.0.0.1:8080",
      stateRoot: harness.stateRoot,
      defaultTokenTtlSecs: 3600,
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm-tok");

    // Advance time into the 10m renewal lead window for ag_expiring (55m elapsed of 60m)
    now += 55 * 60 * 1000;

    // Start maintenance while Grimsel is STILL unavailable -> retries with backoff
    const maintenance = createTokenMaintenance({
      settingsService: createSettingsService(handle),
      secretStore,
      tokenStore: storeAfterReload,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      intervalMs: 40,
      initialRetryBackoffMs: 15,
      maxRetryBackoffMs: 40,
      logger: { warn: () => {} },
    });

    maintenance.start();
    await new Promise((r) => setTimeout(r, 35));
    expect(maintenance.isReconciled()).toBe(false);
    expect(storeAfterReload.getPendingRevokeCount()).toBe(1);

    // Bring Grimsel back online -> maintenance reconciles, clears pendingRevoke, and renews ag_expiring!
    grimselAvailable = true;
    const deadline = Date.now() + 2_000;
    while (
      Date.now() < deadline &&
      (!maintenance.isReconciled() ||
        storeAfterReload.getPendingRevokeCount() > 0 ||
        storeAfterReload.findByPaseoAgentId("ag_expiring")?.tokenId === agExpiring.record.tokenId)
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }

    await maintenance.stop();

    expect(maintenance.isReconciled()).toBe(true);
    expect(storeAfterReload.getPendingRevokeCount()).toBe(0);
    expect(revokedIds).toContain(agPending.record.tokenId);
    // Preemptive background renewal MUST NOT revoke still-valid old keys early
    expect(revokedIds).not.toContain(agExpiring.record.tokenId);
    expect(storeAfterReload.findByPaseoAgentId("ag_remote")?.tokenId).toBe("tok_server_only");
    expect(storeAfterReload.findByPaseoAgentId("ag_expiring")?.tokenId).not.toBe(
      agExpiring.record.tokenId,
    );
    expect(infoLogs.some((m) => m.includes("Preemptively renewed Agent Key"))).toBe(true);
  });

  it("preserves operator-managed exact entries and wildcard fallbacks, passes expected_generation only on missing enrollment, and never writes registry during background renewal", async () => {
    const putRegistryCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const createdKeyBodies: Array<Record<string, unknown>> = [];
    let registryGeneration = 7;
    let registryAgents: Array<Record<string, unknown>> = [];
    let legacy404 = false;
    let now = 1_700_000_000_000;
    let seq = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.endsWith("/v1/registry/agents")) {
        if (legacy404) {
          return new Response(JSON.stringify({ error: { code: "NOT_FOUND", message: "legacy" } }), {
            status: 404,
          });
        }
        return new Response(JSON.stringify(registryAgents), { status: 200 });
      }
      if (method === "GET" && url.endsWith("/v1/registry")) {
        if (legacy404) {
          return new Response(JSON.stringify({ error: { code: "NOT_FOUND", message: "legacy" } }), {
            status: 404,
          });
        }
        return new Response(
          JSON.stringify({
            generation: registryGeneration,
            registry: { agents: registryAgents },
          }),
          { status: 200 },
        );
      }
      if (method === "PUT" && url.includes("/v1/registry/agents/")) {
        if (legacy404) {
          return new Response(JSON.stringify({ error: { code: "NOT_FOUND", message: "legacy" } }), {
            status: 404,
          });
        }
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        putRegistryCalls.push({ url, body });
        registryGeneration += 1;
        registryAgents = [...registryAgents.filter((a) => a.id !== body.id), body];
        return new Response(JSON.stringify({ generation: registryGeneration, registry_hash: "rh" }), {
          status: 200,
        });
      }
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        createdKeyBodies.push(body);
        return new Response(
          JSON.stringify({
            key_id: `key_dyn_${seq}`,
            key: `secret_dyn_${seq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: body.roles ?? [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: now * 1_000_000,
            expires_at_ns: (now + Number(body.ttl_secs ?? 3600) * 1000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      nowMs: () => now,
      renewalLeadMs: 10 * 60 * 1000,
    });

    // 1. Neither exact nor wildcard exists -> creates entry WITH expected_generation
    const provisioned = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-dyn-1",
      workspaceId: "ws-dyn-1",
      provider: "grimsel-claude",
      grimselAgentId: "paseo-grimsel-claude-ag-dyn-1",
      groupId: "paseo-ws-ws-dyn-1",
      conversationId: "ws-dyn-1",
      boxDir: path.join(harness.stateRoot, "ag-dyn-1"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(provisioned.record.roles).toEqual(["coder"]);
    expect(putRegistryCalls).toHaveLength(1);
    expect(putRegistryCalls[0].url).toBe(
      "http://127.0.0.1:8080/v1/registry/agents/paseo-grimsel-claude-ag-dyn-1",
    );
    expect(putRegistryCalls[0].body).toMatchObject({
      id: "paseo-grimsel-claude-ag-dyn-1",
      workspace: "paseo-ws-ws-dyn-1",
      roles: ["coder"],
      expected_generation: 7,
    });
    expect(createdKeyBodies[0].roles).toEqual(["coder"]);

    // 2. Operator-customized exact entry (custom roles, multi-workspace, endpoint, description)
    //    MUST remain 100% untouched (zero PUTs, unchanged registry generation) on repeated launches AND background renewal!
    const customEntry = {
      id: "paseo-grimsel-claude-ag-custom",
      roles: ["coder", "reviewer"],
      workspaces: { "prod-service": ["reviewer"], "team-dev": ["coder"] },
      endpoint: "https://custom-agent.internal:9443",
      description: "Operator-curated production reviewer",
    };
    registryAgents = [
      { id: "paseo-grimsel-*", roles: ["coder"] },
      customEntry,
    ];
    const generationBeforeCustom = registryGeneration;
    putRegistryCalls.length = 0;

    expect(findRegistryAgentCoverage(registryAgents as never, customEntry.id).kind).toBe("exact");
    expect(
      findRegistryAgentCoverage(registryAgents as never, "paseo-grimsel-codex-ag-wild").kind,
    ).toBe("wildcard");

    // First launch + repeated launch after secret cache loss for operator-managed exact entry
    await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-custom",
      workspaceId: "ws-custom",
      provider: "grimsel-claude",
      grimselAgentId: customEntry.id,
      groupId: "paseo-ws-ws-custom",
      conversationId: "ws-custom",
      boxDir: path.join(harness.stateRoot, "ag-custom"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    tokenStore.clearEphemeralSecrets();
    await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-custom",
      workspaceId: "ws-custom",
      provider: "grimsel-claude",
      grimselAgentId: customEntry.id,
      groupId: "paseo-ws-ws-custom",
      conversationId: "ws-custom",
      boxDir: path.join(harness.stateRoot, "ag-custom"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    // Background renewal inside lead window MUST NEVER write registry!
    now += 55 * 60 * 1000;
    const renewed = await tokenStore.renewExpiringAgentTokens(client, {
      stateRoot: harness.stateRoot,
      ttlSecs: 3600,
    });
    expect(renewed.renewedAgentIds).toContain("ag-custom");
    expect(putRegistryCalls).toHaveLength(0);
    expect(registryGeneration).toBe(generationBeforeCustom);
    expect(registryAgents.find((a) => a.id === customEntry.id)).toEqual(customEntry);

    // 3. Shipped wildcard fallback `paseo-grimsel-*` covers dynamic agent without creating shadow exact entry
    await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-wild",
      workspaceId: "ws-wild",
      provider: "grimsel-codex",
      grimselAgentId: "paseo-grimsel-codex-ag-wild",
      groupId: "paseo-ws-ws-wild",
      conversationId: "ws-wild",
      boxDir: path.join(harness.stateRoot, "ag-wild"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(putRegistryCalls).toHaveLength(0);
    expect(registryGeneration).toBe(generationBeforeCustom);

    // 4. Legacy server without /v1/registry/agents (404) still succeeds cleanly
    legacy404 = true;
    const legacyProvisioned = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-dyn-2",
      workspaceId: "ws-dyn-2",
      provider: "grimsel-codex",
      grimselAgentId: "paseo-grimsel-codex-ag-dyn-2",
      groupId: "paseo-ws-ws-dyn-2",
      conversationId: "ws-dyn-2",
      boxDir: path.join(harness.stateRoot, "ag-dyn-2"),
      ambient: true,
      roles: ["coder", "reviewer"],
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(legacyProvisioned.record.roles).toEqual(["coder", "reviewer"]);
    expect(putRegistryCalls).toHaveLength(0);
  });

  it("applies non-destructive overlap renewal to foreground reopen, daemon restart cache loss, and natural TTL expiry while explicit admin revoke revokes all keys", async () => {
    let now = 1_700_000_000_000;
    let seq = 0;
    const revokedIds: string[] = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.endsWith("/v1/registry/agents")) {
        return new Response(JSON.stringify([{ id: "paseo-grimsel-*", roles: ["coder"] }]), {
          status: 200,
        });
      }
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            key_id: `key_overlap_${seq}`,
            key: `secret_overlap_${seq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: body.roles ?? [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: now * 1_000_000,
            expires_at_ns: (now + Number(body.ttl_secs) * 1000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const keyId = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedIds.push(keyId);
        return new Response(JSON.stringify({ key_id: keyId, revoked: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      nowMs: () => now,
      renewalLeadMs: 10 * 60 * 1000,
    });

    const baseParams = {
      paseoAgentId: "ag-overlap",
      workspaceId: "ws-overlap",
      provider: "grimsel-claude",
      grimselAgentId: "paseo-grimsel-claude-ag-overlap",
      groupId: "paseo-ws-ws-overlap",
      conversationId: "ws-overlap",
      boxDir: path.join(harness.stateRoot, "ag-overlap"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    };

    // Initial launch -> key_overlap_1
    const first = await tokenStore.ensureAgentToken(client, baseParams);
    expect(first.record.tokenId).toBe("key_overlap_1");

    // Simulate daemon restart / in-memory secret cache loss while key_overlap_1 is still valid
    tokenStore.clearEphemeralSecrets();
    const afterRestart = await tokenStore.ensureAgentToken(client, baseParams);
    expect(afterRestart.reused).toBe(false);
    expect(afterRestart.record.tokenId).toBe("key_overlap_2");
    expect(afterRestart.supersededTokenIds).toEqual(["key_overlap_1"]);
    expect(revokedIds).toEqual([]);

    // Concurrent foreground reopen inside renewal lead window (55m later, 5m left on key_overlap_1 & key_overlap_2)
    now += 55 * 60 * 1000;
    const reopened = await tokenStore.ensureAgentToken(client, baseParams);
    expect(reopened.reused).toBe(false);
    expect(reopened.record.tokenId).toBe("key_overlap_3");
    expect(revokedIds).toEqual([]);

    // Advance 6m -> key_overlap_1 & key_overlap_2 expire naturally by TTL; sweep prunes them WITHOUT DELETE
    now += 6 * 60 * 1000;
    const swept = tokenStore.sweepExpiredTokens();
    expect(swept.prunedTokenIds.sort()).toEqual(["key_overlap_1", "key_overlap_2"]);
    expect(revokedIds).toEqual([]);
    expect(tokenStore.findByPaseoAgentId("ag-overlap")?.tokenId).toBe("key_overlap_3");

    // Now simulate another overlap + explicit administrative revoke -> MUST revoke BOTH active overlapping keys
    tokenStore.clearEphemeralSecrets();
    const fourth = await tokenStore.ensureAgentToken(client, baseParams);
    expect(fourth.record.tokenId).toBe("key_overlap_4");
    expect(revokedIds).toEqual([]);

    const adminRevoke = await tokenStore.revokeForAgent(client, "ag-overlap");
    expect(adminRevoke.revokedTokenIds.sort()).toEqual(["key_overlap_3", "key_overlap_4"]);
    expect(revokedIds.sort()).toEqual(["key_overlap_3", "key_overlap_4"]);
  });

  it("preemptive renewal mints a fresh key WITHOUT revoking the still-valid old key, while explicit revoke revokes both", async () => {
    let now = 1_700_000_000_000;
    let seq = 0;
    const revokedIds: string[] = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "PUT" && url.includes("/v1/registry/agents/")) {
        return new Response(JSON.stringify({ generation: 1 }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            key_id: `key_rot_${seq}`,
            key: `secret_rot_${seq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: body.roles ?? [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: now * 1_000_000,
            expires_at_ns: (now + Number(body.ttl_secs) * 1000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const keyId = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedIds.push(keyId);
        return new Response(JSON.stringify({ key_id: keyId, revoked: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      renewalLeadMs: 10 * 60 * 1000,
      nowMs: () => now,
    });

    const initial = await tokenStore.ensureAgentToken(client, {
      paseoAgentId: "ag-live",
      workspaceId: "ws-live",
      provider: "grimsel-claude",
      grimselAgentId: "paseo-grimsel-claude-ag-live",
      groupId: "paseo-ws-ws-live",
      conversationId: "ws-live",
      boxDir: path.join(harness.stateRoot, "ag-live"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot: harness.stateRoot,
    });
    expect(initial.record.tokenId).toBe("key_rot_1");

    // Advance to 5 minutes before expiry (inside 10m renewal lead, still unexpired)
    now += 55 * 60 * 1000;
    const renewed = await tokenStore.renewExpiringAgentTokens(client, {
      stateRoot: harness.stateRoot,
      ttlSecs: 3600,
    });

    expect(renewed.renewedAgentIds).toEqual(["ag-live"]);
    expect(renewed.failedAgentIds).toEqual([]);
    // Old key MUST NOT be revoked while still valid!
    expect(revokedIds).toEqual([]);
    // New launches receive the freshly minted key
    expect(tokenStore.findByPaseoAgentId("ag-live")?.tokenId).toBe("key_rot_2");

    // Explicit revoke (e.g. archive/quarantine) still revokes BOTH keys cleanly
    const explicitRevoke = await tokenStore.revokeForAgent(client, "ag-live");
    expect(explicitRevoke.revokedTokenIds.sort()).toEqual(["key_rot_1", "key_rot_2"]);
    expect(revokedIds.sort()).toEqual(["key_rot_1", "key_rot_2"]);
  });
});

describe("registerHooks", () => {
  let harness: HarnessSetup;

  beforeEach(() => {
    harness = createTempHarness();
  });

  afterEach(() => {
    fs.rmSync(harness.tmpDir, { recursive: true, force: true });
  });

  it("wraps interactive agent.open.before, mints Agent Key via /v1/keys, injects env, and does not await setMetadata", async () => {
    const agentSecret = syntheticKey("agt", "secret_xyz");
    const createdTokenBodies: Array<Record<string, unknown>> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST" && String(input).endsWith("/v1/keys")) {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        createdTokenBodies.push(body);
        return new Response(
          JSON.stringify({
            key_id: "key_agent_1",
            key: agentSecret,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 86_400_000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const { handle } = createMockSettingsHandle({
      dboxUrl: "http://127.0.0.1:8080/",
      wrapperPath: harness.wrapperPath,
      stateRoot: harness.stateRoot,
      nonAmbientProviders: ["grimsel-codex"],
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm_secret_1");
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
    });
    const { server, invoke } = createMockHookRegistry();

    registerHooks(server, {
      settingsService: createSettingsService(handle, { env: {} }),
      secretStore,
      tokenStore,
      createClient: (opts: GrimselClientOptions) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    // Simulate a setMetadata promise that NEVER resolves (would deadlock if awaited!)
    let metadataPatch: Record<string, unknown> | null = null;
    const neverResolvingSetMetadata = vi.fn((patch: Record<string, unknown>) => {
      metadataPatch = patch;
      return new Promise<void>(() => {});
    });

    const result = (await invoke(
      "agent.open.before",
      { request: makeOpenRequest() },
      makeHookContext({ setMetadata: neverResolvingSetMetadata }),
    )) as PluginSessionOpenRequest;

    expect(result).toBeDefined();
    expect(result.wrap).toEqual([
      harness.wrapperPath,
      "--provider",
      "grimsel-claude",
      "--cwd",
      "/workspace/repo",
      "--agent-id",
      "ag_123",
      "--workspace-id",
      "ws_456",
      "--kind",
      "agent",
      "--",
    ]);
    expect(result.wrap?.[result.wrap.length - 1]).toBe("--");
    expect(result.env).toEqual({
      EXISTING_VAR: "keep-me",
      GRIMSEL_URL: "http://127.0.0.1:8080",
      GRIMSEL_AGENT_ID: "paseo-grimsel-claude-ag_123",
      GRIMSEL_WORKSPACE_ID: "paseo-ws-ws_456",
      GRIMSEL_GROUP_ID: "paseo-ws-ws_456",
      GRIMSEL_CONVERSATION_ID: "ws_456",
      GRIMSEL_AGENT_KEY: agentSecret,
      GRIMSEL_SCOPED_TOKEN: agentSecret,
      GRIMSEL_BOX_DIR: `${harness.stateRoot}/ag_123`,
    });
    expect(createdTokenBodies).toEqual([
      {
        agent_id: "paseo-grimsel-claude-ag_123",
        workspace_id: "paseo-ws-ws_456",
        require_delegation: false,
        roles: ["coder"],
        ttl_secs: 86400,
        note: "paseo:agent=ag_123 workspace=ws_456 provider=grimsel-claude",
      },
    ]);
    expect(neverResolvingSetMetadata).toHaveBeenCalledTimes(1);
    expect(metadataPatch).toEqual({
      "grimsel.agentId": "paseo-grimsel-claude-ag_123",
      "grimsel.groupId": "paseo-ws-ws_456",
    });

    // Also verify nonAmbientProviders sets require_delegation: true for grimsel-codex
    await invoke(
      "agent.open.before",
      { request: makeOpenRequest({ agentId: "ag_codex", provider: "grimsel-codex" }) },
      makeHookContext(),
    );
    expect(createdTokenBodies[1].require_delegation).toBe(true);
  });

  it("leaves ordinary Paseo providers 100% untouched (zero Grimsel HTTP calls, zero env/state, even when Grimsel/Box/settings are broken)", async () => {
    const fetchMock = vi.fn(async () => {
      throw new Error("Grimsel offline - must never be called for ordinary providers");
    });

    for (const provider of ["claude", "codex", "opencode", "pi", "custom-provider"]) {
      // Broken config: invalid settings + missing wrapper + missing admin token + offline Grimsel
      const { handle } = createMockSettingsHandle({ invalid: "broken settings" });
      const secretStore = createSecretStore({
        secretFilePath: path.join(harness.tmpDir, "missing.secret"),
        env: {},
      });
      const stateRoot = path.join(harness.tmpDir, `untouched-state-${provider}`);
      const tokenStore = createTokenStore({ initialStateRoot: stateRoot });
      const { server, invoke } = createMockHookRegistry();

      registerHooks(server, {
        settingsService: createSettingsService(handle, { env: {} }),
        secretStore,
        tokenStore,
        createClient: (opts) =>
          createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      });

      const res = await invoke(
        "agent.open.before",
        { request: makeOpenRequest({ provider, agentId: `ord_${provider}` }) },
        makeHookContext(),
      );
      expect(res).toBeUndefined();
      expect(fs.existsSync(stateRoot)).toBe(false);
      expect(tokenStore.getActiveCount()).toBe(0);

      // Archiving an untouched ordinary agent must also make zero Grimsel HTTP calls
      await invoke(
        "agent.archive.after",
        {
          agent: {
            id: `ord_${provider}`,
            workspaceId: "ws_456",
            parentAgentId: null,
            provider,
            cwd: "/workspace/repo",
            title: null,
            background: false,
            metadata: {},
          },
          archivedAt: new Date().toISOString(),
        },
        makeHookContext(),
      );
      expect(fs.existsSync(stateRoot)).toBe(false);
    }

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("skips history opens and non-launchWrap legacy providers without minting tokens", async () => {
    const fetchMock = vi.fn();
    const infoLogs: string[] = [];

    const { handle } = createMockSettingsHandle({
      wrapperPath: harness.wrapperPath,
      stateRoot: harness.stateRoot,
      wrapAllLegacyProviders: true,
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm_secret_1");
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
    });
    const { server, invoke } = createMockHookRegistry();

    registerHooks(server, {
      settingsService: createSettingsService(handle, { env: {} }),
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      logger: { info: (m) => infoLogs.push(m) },
    });

    const historyRes = await invoke(
      "agent.open.before",
      { request: makeOpenRequest({ purpose: "history" }) },
      makeHookContext(),
    );
    expect(historyRes).toBeUndefined();

    const nonWrapRes = await invoke(
      "agent.open.before",
      { request: makeOpenRequest({ provider: "custom-provider" }) },
      makeHookContext(),
    );
    expect(nonWrapRes).toBeUndefined();
    expect(infoLogs.some((m) => m.includes("Skipping launchWrap"))).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("fails closed when wrapperPath is missing/non-executable, adminToken missing, settings invalid, or Grimsel returns 500", async () => {
    // 1. Missing wrapperPath
    {
      const { handle } = createMockSettingsHandle({ wrapperPath: "", stateRoot: harness.stateRoot });
      const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
      secretStore.writeAdminToken("adm_1");
      const { server, invoke } = createMockHookRegistry();
      registerHooks(server, {
        settingsService: createSettingsService(handle, { env: {} }),
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: harness.stateRoot }),
      });
      await expect(
        invoke("agent.open.before", { request: makeOpenRequest() }, makeHookContext()),
      ).rejects.toThrow(/fail-closed.*wrapperPath/i);
    }

    // 2. Non-executable wrapperPath
    {
      const nonExecPath = path.join(harness.tmpDir, "non-exec.sh");
      fs.writeFileSync(nonExecPath, "#!/usr/bin/env bash\n", { mode: 0o644 });
      fs.chmodSync(nonExecPath, 0o644);
      const { handle } = createMockSettingsHandle({
        wrapperPath: nonExecPath,
        stateRoot: harness.stateRoot,
      });
      const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
      secretStore.writeAdminToken("adm_1");
      const { server, invoke } = createMockHookRegistry();
      registerHooks(server, {
        settingsService: createSettingsService(handle),
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: harness.stateRoot }),
      });
      await expect(
        invoke("agent.open.before", { request: makeOpenRequest() }, makeHookContext()),
      ).rejects.toThrow(/not executable/i);
    }

    // 3. Missing adminToken
    {
      const { handle } = createMockSettingsHandle({
        wrapperPath: harness.wrapperPath,
        stateRoot: harness.stateRoot,
      });
      const secretStore = createSecretStore({
        secretFilePath: path.join(harness.tmpDir, "missing.secret"),
        env: {},
      });
      const { server, invoke } = createMockHookRegistry();
      registerHooks(server, {
        settingsService: createSettingsService(handle),
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: harness.stateRoot }),
      });
      await expect(
        invoke("agent.open.before", { request: makeOpenRequest() }, makeHookContext()),
      ).rejects.toThrow(/admin key is not configured/i);
    }

    // 4. Invalid settings
    {
      const { handle } = createMockSettingsHandle({ invalid: "dboxUrl must be http(s)" });
      const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
      secretStore.writeAdminToken("adm_1");
      const { server, invoke } = createMockHookRegistry();
      registerHooks(server, {
        settingsService: createSettingsService(handle),
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: harness.stateRoot }),
      });
      await expect(
        invoke("agent.open.before", { request: makeOpenRequest() }, makeHookContext()),
      ).rejects.toThrow(/settings are invalid/i);
    }

    // 5. Grimsel 500 on POST /v1/tokens (and ensure admin token is redacted)
    {
      const adminSecret = "adm_secret_do_not_leak";
      const fetchMock = vi.fn(async () => {
        return new Response(
          JSON.stringify({
            error: { code: "INTERNAL_ERROR", message: `storage crashed with ${adminSecret}` },
          }),
          { status: 500 },
        );
      });
      const { handle } = createMockSettingsHandle({
        wrapperPath: harness.wrapperPath,
        stateRoot: harness.stateRoot,
      });
      const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
      secretStore.writeAdminToken(adminSecret);
      const { server, invoke } = createMockHookRegistry();
      registerHooks(server, {
        settingsService: createSettingsService(handle),
        secretStore,
        tokenStore: createTokenStore({ initialStateRoot: harness.stateRoot }),
        createClient: (opts) =>
          createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      });
      await expect(
        invoke("agent.open.before", { request: makeOpenRequest() }, makeHookContext()),
      ).rejects.toSatisfy((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        expect(msg).toMatch(/fail-closed/i);
        expect(msg).not.toContain(adminSecret);
        return true;
      });
    }
  });

  it("wraps terminal.create.before & command.run.before and revokes tokens + cleans configs on archive", async () => {
    let seq = 0;
    const revokedTokenIds: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            key_id: `tok_${seq}`,
            key: `scoped_${seq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 86_400_000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const id = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedTokenIds.push(id);
        return new Response(JSON.stringify({ key_id: id, revoked: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const { handle } = createMockSettingsHandle({
      wrapperPath: harness.wrapperPath,
      stateRoot: harness.stateRoot,
      wrapAgents: true,
      wrapTerminals: true,
      wrapCommands: true,
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm_tok");
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
    });
    const { server, invoke } = createMockHookRegistry();

    registerHooks(server, {
      settingsService: createSettingsService(handle),
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    // Open an agent
    await invoke(
      "agent.open.before",
      { request: makeOpenRequest({ agentId: "ag_arch", workspaceId: "ws_arch" }) },
      makeHookContext(),
    );
    const agentRuntimeCfg = path.join(harness.runtimeConfigDir, "claude-ag_arch-1234.toml");
    fs.writeFileSync(agentRuntimeCfg, "workspace = '/repo'\n");

    // Create a terminal
    const termReq: PluginTerminalCreateRequest = {
      workspaceId: "ws_arch",
      cwd: "/workspace/repo",
      source: "client",
      name: "Shell 1",
      command: null,
      args: [],
      input: null,
      env: { TERM: "xterm-256color" },
    };
    const termRes = (await invoke(
      "terminal.create.before",
      { request: termReq },
      makeHookContext(),
    )) as PluginTerminalCreateRequest;
    expect(termRes.wrap?.[0]).toBe(harness.wrapperPath);
    expect(termRes.wrap).toContain("--kind");
    expect(termRes.wrap).toContain("terminal");
    expect(termRes.wrap?.[termRes.wrap.length - 1]).toBe("--");
    expect(termRes.env.GRIMSEL_AGENT_KEY).toBe("scoped_2");
    expect(termRes.env.GRIMSEL_SCOPED_TOKEN).toBe("scoped_2");
    expect(termRes.env.TERM).toBe("xterm-256color");

    // Run a worktree command
    const cmdReq: PluginCommandRunRequest = {
      workspaceId: "ws_arch",
      cwd: "/workspace/repo",
      purpose: "setup",
      command: "npm ci",
      env: {},
    };
    const cmdRes = (await invoke(
      "command.run.before",
      { request: cmdReq },
      makeHookContext(),
    )) as PluginCommandRunRequest;
    expect(cmdRes.wrap).toContain("command");
    expect(cmdRes.wrap?.[cmdRes.wrap.length - 1]).toBe("--");
    expect(cmdRes.env.GRIMSEL_AGENT_KEY).toBe("scoped_3");
    expect(cmdRes.env.GRIMSEL_SCOPED_TOKEN).toBe("scoped_3");

    // Archive agent -> revokes tok_1 and removes agentRuntimeCfg
    await invoke(
      "agent.archive.after",
      {
        agent: {
          id: "ag_arch",
          workspaceId: "ws_arch",
          parentAgentId: null,
          provider: "claude",
          cwd: "/workspace/repo",
          title: null,
          background: false,
          metadata: {},
        },
        archivedAt: new Date().toISOString(),
      },
      makeHookContext(),
    );
    expect(revokedTokenIds).toEqual(["tok_1"]);
    expect(fs.existsSync(agentRuntimeCfg)).toBe(false);

    // Archive workspace -> revokes terminal (tok_2) & command (tok_3) tokens
    await invoke(
      "workspace.archive.after",
      {
        workspace: {
          id: "ws_arch",
          projectId: "proj_1",
          cwd: "/workspace/repo",
          name: "repo",
          archivedAt: new Date().toISOString(),
          untrusted: false,
          metadata: {},
        },
      },
      makeHookContext(),
    );
    expect(revokedTokenIds.sort()).toEqual(["tok_1", "tok_2", "tok_3"]);
    expect(tokenStore.getActiveCount()).toBe(0);
  });

  it("injects normalized GRIMSEL_URL across direct, /v1, and gateway /api/dbox settings", async () => {
    const cases = [
      {
        dboxUrl: "http://127.0.0.1:8080",
        expectedGrimselUrl: "http://127.0.0.1:8080",
        expectedTokenPostUrl: "http://127.0.0.1:8080/v1/keys",
      },
      {
        dboxUrl: "http://127.0.0.1:8080/v1",
        expectedGrimselUrl: "http://127.0.0.1:8080",
        expectedTokenPostUrl: "http://127.0.0.1:8080/v1/keys",
      },
      {
        dboxUrl: "http://127.0.0.1:8000/api/dbox",
        expectedGrimselUrl: "http://127.0.0.1:8000/api/dbox",
        expectedTokenPostUrl: "http://127.0.0.1:8000/api/dbox/keys",
      },
    ];

    for (const tc of cases) {
      let postUrl = "";
      const caseStateRoot = path.join(harness.stateRoot, encodeURIComponent(tc.dboxUrl));
      const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        if ((init?.method ?? "GET") === "POST") {
          postUrl = String(input);
        }
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            token_id: `tok_${tc.dboxUrl}`,
            token: "scoped_tok",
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

      const { handle } = createMockSettingsHandle({
        dboxUrl: tc.dboxUrl,
        wrapperPath: harness.wrapperPath,
        stateRoot: caseStateRoot,
      });
      const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
      secretStore.writeAdminToken("adm_tok");
      const tokenStore = createTokenStore({
        initialStateRoot: caseStateRoot,
        runtimeConfigDir: harness.runtimeConfigDir,
      });
      const { server, invoke } = createMockHookRegistry();

      registerHooks(server, {
        settingsService: createSettingsService(handle, { env: {} }),
        secretStore,
        tokenStore,
        createClient: (opts) =>
          createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      });

      const res = (await invoke(
        "agent.open.before",
        { request: makeOpenRequest() },
        makeHookContext(),
      )) as PluginSessionOpenRequest;

      expect(postUrl).toBe(tc.expectedTokenPostUrl);
      expect(res.env.GRIMSEL_URL).toBe(tc.expectedGrimselUrl);
    }

    // Verify settings schema rejects non-absolute stateRoot
    expect(
      grimselSettingsSchema.safeParse({
        ...DEFAULT_GRIMSEL_SETTINGS,
        stateRoot: "relative/state",
      }).success,
    ).toBe(false);
    expect(
      grimselSettingsSchema.safeParse({
        ...DEFAULT_GRIMSEL_SETTINGS,
        stateRoot: "/tmp/grimsel-box-paseo-state",
      }).success,
    ).toBe(true);
  });

  it("assigns unique entityId and GRIMSEL_BOX_DIR for concurrent identical terminals/commands, caps command TTL, and revokes all on workspace archive", async () => {
    let now = 1_700_000_000_000;
    let seq = 0;
    const mintedBodies: Array<Record<string, unknown>> = [];
    const revokedIds: string[] = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (method === "POST" && url.endsWith("/v1/keys")) {
        seq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        mintedBodies.push(body);
        return new Response(
          JSON.stringify({
            key_id: `tok_c_${seq}`,
            key: `scoped_c_${seq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: [],
            require_delegation: Boolean(body.require_delegation),
            created_at_ns: now * 1_000_000,
            expires_at_ns: (now + Number(body.ttl_secs) * 1000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(JSON.stringify({ keys: [] }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/v1/keys/")) {
        const id = decodeURIComponent(url.split("/v1/keys/")[1]);
        revokedIds.push(id);
        return new Response(JSON.stringify({ key_id: id, revoked: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const { handle } = createMockSettingsHandle({
      wrapperPath: harness.wrapperPath,
      stateRoot: harness.stateRoot,
      defaultTokenTtlSecs: 86400,
      wrapTerminals: true,
      wrapCommands: true,
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm_tok");
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
      nowMs: () => now,
    });
    const { server, invoke } = createMockHookRegistry();

    registerHooks(server, {
      settingsService: createSettingsService(handle),
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    const termReq: PluginTerminalCreateRequest = {
      workspaceId: "ws_conc",
      cwd: "/workspace/repo",
      source: "client",
      name: "Shell",
      command: null,
      args: [],
      input: null,
      env: {},
    };
    const t1 = (await invoke("terminal.create.before", { request: termReq }, makeHookContext())) as PluginTerminalCreateRequest;
    const t2 = (await invoke("terminal.create.before", { request: termReq }, makeHookContext())) as PluginTerminalCreateRequest;

    expect(t1.env.GRIMSEL_AGENT_ID).not.toBe(t2.env.GRIMSEL_AGENT_ID);
    expect(t1.env.GRIMSEL_BOX_DIR).not.toBe(t2.env.GRIMSEL_BOX_DIR);

    const cmdReq: PluginCommandRunRequest = {
      workspaceId: "ws_conc",
      cwd: "/workspace/repo",
      purpose: "setup",
      command: "npm test",
      env: {},
    };
    const c1 = (await invoke("command.run.before", { request: cmdReq }, makeHookContext())) as PluginCommandRunRequest;
    const c2 = (await invoke("command.run.before", { request: cmdReq }, makeHookContext())) as PluginCommandRunRequest;

    expect(c1.env.GRIMSEL_AGENT_ID).not.toBe(c2.env.GRIMSEL_AGENT_ID);
    expect(c1.env.GRIMSEL_BOX_DIR).not.toBe(c2.env.GRIMSEL_BOX_DIR);
    // Command TTL capped at 3600s even though defaultTokenTtlSecs=86400
    expect(mintedBodies[2].ttl_secs).toBe(3600);
    expect(mintedBodies[3].ttl_secs).toBe(3600);

    // One-shot command with workspaceId: null
    const noWsCmd = (await invoke(
      "command.run.before",
      { request: { ...cmdReq, workspaceId: null } },
      makeHookContext(),
    )) as PluginCommandRunRequest;
    const noWsEntityIdx = noWsCmd.wrap!.indexOf("--agent-id") + 1;
    const noWsEntityId = noWsCmd.wrap![noWsEntityIdx];
    const noWsCfg = path.join(harness.runtimeConfigDir, `command-${noWsEntityId}-4321.toml`);
    fs.writeFileSync(noWsCfg, "test=1\n");

    // Archive ws_conc -> revokes all 4 workspace-bound tokens (t1, t2, c1, c2) but leaves no-workspace command
    await invoke(
      "workspace.archive.after",
      {
        workspace: {
          id: "ws_conc",
          projectId: "proj_1",
          cwd: "/workspace/repo",
          name: "repo",
          archivedAt: new Date().toISOString(),
          untrusted: false,
          metadata: {},
        },
      },
      makeHookContext(),
    );
    expect(revokedIds.sort()).toEqual(["tok_c_1", "tok_c_2", "tok_c_3", "tok_c_4"]);
    expect(tokenStore.getActiveCount()).toBe(1);

    // Advance clock past 3600s command TTL -> sweepExpiredTokens prunes workspaceId:null command & removes config
    now += 3601 * 1000;
    const swept = tokenStore.sweepExpiredTokens();
    expect(swept.prunedTokenIds).toEqual(["tok_c_5"]);
    expect(swept.removedArtifacts).toBe(1);
    expect(fs.existsSync(noWsCfg)).toBe(false);
    expect(tokenStore.getActiveCount()).toBe(0);
  });

  it("handles home (~/...), /workspace, and non-home (/srv/project) project roots cleanly through managed launch", async () => {
    const fakeHome = "/var/fake-operator-home";
    let keySeq = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.endsWith("/v1/registry/agents")) {
        return new Response(JSON.stringify([{ id: "paseo-grimsel-*", roles: ["coder"] }]), {
          status: 200,
        });
      }
      if (method === "POST" && url.endsWith("/v1/keys")) {
        keySeq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            key_id: `key_root_${keySeq}`,
            key: `secret_root_${keySeq}`,
            agent_id: body.agent_id,
            workspace_id: body.workspace_id,
            group_id: body.workspace_id,
            roles: body.roles ?? ["coder"],
            require_delegation: false,
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 3600_000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const { handle } = createMockSettingsHandle({
      dboxUrl: "http://127.0.0.1:8080",
      wrapperPath: harness.wrapperPath,
      stateRoot: harness.stateRoot,
    });
    const secretStore = createSecretStore({ secretFilePath: harness.secretFile, env: {} });
    secretStore.writeAdminToken("adm_roots_1");
    const tokenStore = createTokenStore({
      initialStateRoot: harness.stateRoot,
      runtimeConfigDir: harness.runtimeConfigDir,
    });
    const { server, invoke } = createMockHookRegistry();

    registerHooks(server, {
      settingsService: createSettingsService(handle, { env: {} }),
      secretStore,
      tokenStore,
      homeDir: fakeHome,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    // 1. Home root (~/projects/demo) -> expands to absolute host path for wrapper, folds to ~/... for policy, no /workspace mount mapping
    const homeRes = (await invoke(
      "agent.open.before",
      {
        request: makeOpenRequest({
          agentId: "ag_home",
          cwd: "~/projects/demo",
        }),
      },
      makeHookContext(),
    )) as PluginSessionOpenRequest;
    expect(homeRes.wrap).toContain(`${fakeHome}/projects/demo`);
    expect(homeRes.env.GRIMSEL_WORKSPACE_MOUNT).toBeUndefined();
    const homeResolved = resolveManagedProjectRoot("~/projects/demo", { homeDir: fakeHome });
    expect(homeResolved.kind).toBe("home");
    expect(homeResolved.policyCwd).toBe("~/projects/demo");
    expect(
      mapHostPathToPolicyPath(`${fakeHome}/projects/demo/src/app.ts`, homeResolved, {
        homeDir: fakeHome,
      }),
    ).toBe("~/projects/demo/src/app.ts");

    // 2. Native /workspace root -> stays native /workspace, no mount override needed
    const wsRes = (await invoke(
      "agent.open.before",
      {
        request: makeOpenRequest({
          agentId: "ag_ws",
          cwd: "/workspace/service-a",
        }),
      },
      makeHookContext(),
    )) as PluginSessionOpenRequest;
    expect(wsRes.wrap).toContain("/workspace/service-a");
    expect(wsRes.env.GRIMSEL_WORKSPACE_MOUNT).toBeUndefined();
    const wsResolved = resolveManagedProjectRoot("/workspace/service-a", { homeDir: fakeHome });
    expect(wsResolved.kind).toBe("workspace");
    expect(mapHostPathToPolicyPath("/workspace/service-a/README.md", wsResolved)).toBe(
      "/workspace/service-a/README.md",
    );

    // 3. Non-home project root (/srv/project) -> mapped cleanly onto /workspace with explicit mount mapping
    const srvRes = (await invoke(
      "agent.open.before",
      {
        request: makeOpenRequest({
          agentId: "ag_srv",
          cwd: "/srv/project",
        }),
      },
      makeHookContext(),
    )) as PluginSessionOpenRequest;
    expect(srvRes.wrap).toContain("/srv/project");
    expect(srvRes.env.GRIMSEL_WORKSPACE_HOST_ROOT).toBe("/srv/project");
    expect(srvRes.env.GRIMSEL_WORKSPACE_VIRTUAL_ROOT).toBe("/workspace");
    expect(srvRes.env.GRIMSEL_WORKSPACE_MOUNT).toBe("/srv/project:/workspace");
    expect(srvRes.env.GRIMSEL_PATH_MAP).toBe("/srv/project=/workspace");
    expect(srvRes.env.PASEO_AGENT_CWD).toBe("/workspace");

    const srvResolved = resolveManagedProjectRoot("/srv/project", { homeDir: fakeHome });
    expect(srvResolved.kind).toBe("mapped-workspace");
    expect(srvResolved.sandboxCwd).toBe("/workspace");
    expect(mapHostPathToPolicyPath("/srv/project/Cargo.toml", srvResolved)).toBe(
      "/workspace/Cargo.toml",
    );
    // Out-of-root paths MUST NOT be rewritten into /workspace
    expect(mapHostPathToPolicyPath("/etc/passwd", srvResolved)).toBe("/etc/passwd");
    expect(mapHostPathToPolicyPath("/srv/project-other/secret", srvResolved)).toBe(
      "/srv/project-other/secret",
    );
  });
});
