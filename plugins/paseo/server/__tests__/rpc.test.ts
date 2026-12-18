import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  PluginServerContext,
  PluginSubscriptionContext,
} from "@getpaseo/plugin/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type DecisionAuditRecord,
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
} from "../../shared/contracts";
import { DEFAULT_GRIMSEL_SETTINGS, type GrimselPluginSettings } from "../../shared/settings";
import { registerRpcHandlers } from "../rpc";
import { createSecretStore } from "../secretStore";
import {
  createSettingsService,
  type GrimselSettingsHandle,
  type GrimselSettingsState,
} from "../settings";
import { createTokenStore } from "../tokenStore";
import { createGrimselClient } from "../grimselClient";

function makeRecord(overrides: Partial<DecisionAuditRecord> = {}): DecisionAuditRecord {
  return {
    audit_id: 201,
    ts_ns: 1_700_000_000_000_000,
    request_id: "req-1",
    group_id: "paseo-ws-ws_1",
    agent_id: "paseo-claude-ag_1",
    action: "http:request",
    input: { host: "exfil.example" },
    decision: "deny",
    determining_policies: ["deny_tainted_egress"],
    errors: ["blocked"],
    generation: 3,
    policy_hash: "h3",
    delegation: null,
    taints: null,
    ...overrides,
  };
}

function makeSseStream(events: string[], keepOpen = false): {
  response: Response;
  wasCancelled: () => boolean;
} {
  const encoder = new TextEncoder();
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(":connected\n\n"));
      for (const frame of events) {
        controller.enqueue(encoder.encode(frame));
      }
      if (!keepOpen) {
        controller.close();
      }
    },
    cancel() {
      cancelled = true;
    },
  });
  return {
    response: new Response(stream as unknown as ConstructorParameters<typeof Response>[0], {
      status: 200,
      headers: { "Content-Type": "text/event-stream" },
    }),
    wasCancelled: () => cancelled,
  };
}

function createStaticSettings(initial: Partial<GrimselPluginSettings> = {}) {
  const state: GrimselSettingsState = {
    status: "ready",
    revision: "1",
    values: { ...DEFAULT_GRIMSEL_SETTINGS, ...initial },
  };
  const handle: GrimselSettingsHandle = {
    async read() {
      return state;
    },
    subscribe() {
      return () => {};
    },
  };
  return createSettingsService(handle);
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("Timed out waiting for condition");
}

describe("registerRpcHandlers", () => {
  let tmpDir: string;
  let secretFile: string;
  let stateRoot: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "grimsel-paseo-rpc-"));
    secretFile = path.join(tmpDir, "admin-token.secret");
    stateRoot = path.join(tmpDir, "state");
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("handles all Grimsel RPCs and grimsel.audit_stream subscription with action filtering and cleanup", async () => {
    const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
    const server = {
      handle(contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) {
        rpcHandlers.set(contract.name, handler);
      },
    } as unknown as PluginServerContext;

    const streamHandles: Array<ReturnType<typeof makeSseStream>> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const auth = new Headers(init?.headers).get("Authorization");
      if (url.endsWith("/v1/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            generation: 3,
            policy_hash: "h3",
            retained_events: 5,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 200 },
        );
      }
      if (auth !== "Bearer good_admin_token") {
        return new Response(
          JSON.stringify({ error: { code: "FORBIDDEN", message: "invalid admin token" } }),
          { status: 403 },
        );
      }
      if (url.endsWith("/v1/policies")) {
        return new Response(
          JSON.stringify({
            source: "permit(principal, action, resource);",
            generation: 3,
            policy_hash: "h3",
            rule_count: 1,
            stable_ids: true,
            rules: [{ id: "r1", revision: "1" }],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/v1/agents")) {
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: "paseo-claude-ag_1",
                group_id: "paseo-ws-ws_1",
                status: "online",
                mode: "grimsel-box",
                first_seen_ns: 1,
                last_seen_ns: 2,
                policy_generation: 3,
                conf: ["pii"],
                integ: [],
                risk: 1,
                quarantined: false,
                deny_count: 0,
              },
            ],
            total: 1,
            online_count: 1,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/v1/groups")) {
        return new Response(
          JSON.stringify({
            groups: [
              {
                group_id: "paseo-ws-ws_1",
                active_agents: 1,
                online_agents: 1,
                retained_events: 5,
                max_retained_events: 1000,
                retained_bytes: 512,
                max_retained_bytes: 1048576,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/v1/taint/state")) {
        return new Response(
          JSON.stringify({
            principal_count: 1,
            tainted_principal_count: 1,
            object_count: 2,
            taint_spread: 1.0,
            alerts: [],
            principals: [],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/v1/audit/decisions")) {
        return new Response(
          JSON.stringify({
            items: [makeRecord({ audit_id: 99 })],
            next_cursor: null,
            total_matched: 1,
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/quarantine")) {
        return new Response(
          JSON.stringify({
            agent_id: "paseo-claude-ag_1",
            quarantined: true,
            risk: 100,
            reason: "operator action",
          }),
          { status: 200 },
        );
      }
      if (method === "DELETE" && url.endsWith("/quarantine")) {
        return new Response(
          JSON.stringify({
            agent_id: "paseo-claude-ag_1",
            quarantined: false,
            risk: 0,
            reason: null,
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/risk/reset")) {
        return new Response(
          JSON.stringify({
            agent_id: "paseo-claude-ag_1",
            previous_risk: 5,
            risk: 0,
            quarantined: true,
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/v1/task/task-ttl-1/close")) {
        return new Response(
          JSON.stringify({
            task_id: "task-ttl-1",
            closed: true,
          }),
          { status: 200 },
        );
      }
      if (method === "POST" && url.endsWith("/v1/approvals")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        expect(body.object_id).toBe("obj-1");
        expect(body.content_sha256).toBe("deadbeef");
        expect(body.ttl_secs).toBe(300);
        return new Response(
          JSON.stringify({
            release_approval: "apr_signed_tok",
            approval_token: "apr_signed_tok",
            nonce: "abc",
            expires_at_ns: 999999,
          }),
          { status: 200 },
        );
      }
      if (url.includes("/v1/audit/stream")) {
        const allowRead = makeRecord({
          audit_id: 201,
          action: "fs:read",
          decision: "allow",
        });
        const denyHttp = makeRecord({
          audit_id: 202,
          action: "http:request",
          decision: "deny",
        });
        const handle = makeSseStream(
          [
            `event: decision\nid: 201\ndata: ${JSON.stringify(allowRead)}\n\n`,
            `event: decision\nid: 202\ndata: ${JSON.stringify(denyHttp)}\n\n`,
          ],
          true,
        );
        streamHandles.push(handle);
        return handle.response;
      }
      return new Response("not found", { status: 404 });
    });

    const settingsService = createStaticSettings({
      dboxUrl: "http://127.0.0.1:8080",
      wrapperPath: "/nonexistent/wrapper.sh",
    });
    const secretStore = createSecretStore({ secretFilePath: secretFile, env: {} });
    const tokenStore = createTokenStore({ initialStateRoot: stateRoot });

    const disposeRpc = registerRpcHandlers(server, {
      settingsService,
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    // 1. Without admin token -> health reachable=true, authenticated=false
    const healthBefore = (await rpcHandlers.get(grimselHealthRpc.name)!({}, {})) as {
      reachable: boolean;
      authenticated: boolean;
    };
    expect(healthBefore.reachable).toBe(true);
    expect(healthBefore.authenticated).toBe(false);

    // 2. Set admin token -> configStatus & health authenticated=true
    const setRes = (await rpcHandlers.get(grimselSetAdminTokenRpc.name)!(
      { token: "good_admin_token" },
      {},
    )) as { configured: boolean; source: string };
    expect(setRes).toEqual({ configured: true, source: "file" });

    const statusRes = (await rpcHandlers.get(grimselGetConfigStatusRpc.name)!({}, {})) as {
      adminTokenConfigured: boolean;
      adminTokenSource: string;
      wrapperExists: boolean;
    };
    expect(statusRes.adminTokenConfigured).toBe(true);
    expect(statusRes.adminTokenSource).toBe("file");
    expect(statusRes.wrapperExists).toBe(false);

    const healthAfter = (await rpcHandlers.get(grimselHealthRpc.name)!({}, {})) as {
      reachable: boolean;
      authenticated: boolean;
      error: string | null;
    };
    expect(healthAfter.reachable).toBe(true);
    expect(healthAfter.authenticated).toBe(true);
    expect(healthAfter.error).toBeNull();

    // 3. Agent overview, listAssets, getPolicies, queryAudit, quarantine, resetRisk, issueApproval
    const overview = (await rpcHandlers.get(grimselGetAgentOverviewRpc.name)!(
      { paseoAgentId: "ag_1", workspaceId: "ws_1", provider: "claude" },
      {},
    )) as {
      reachable: boolean;
      grimselAgentId: string | null;
      groupId: string | null;
      wrapped: boolean;
      agent: { agent_id: string; taints: { conf: string[] } } | null;
      group: { group_id: string } | null;
    };
    expect(overview.reachable).toBe(true);
    expect(overview.grimselAgentId).toBe("paseo-claude-ag_1");
    expect(overview.groupId).toBe("paseo-ws-ws_1");
    expect(overview.wrapped).toBe(true);
    expect(overview.agent?.taints.conf).toEqual(["pii"]);

    const assets = (await rpcHandlers.get(grimselListAssetsRpc.name)!({}, {})) as {
      reachable: boolean;
      agents: unknown[];
      groups: unknown[];
    };
    expect(assets.reachable).toBe(true);
    expect(assets.agents).toHaveLength(1);
    expect(assets.groups).toHaveLength(1);

    const policies = (await rpcHandlers.get(grimselGetPoliciesRpc.name)!({}, {})) as {
      reachable: boolean;
      policies: { generation: number } | null;
    };
    expect(policies.reachable).toBe(true);
    expect(policies.policies?.generation).toBe(3);

    const audit = (await rpcHandlers.get(grimselQueryAuditRpc.name)!(
      { decision: "deny" },
      {},
    )) as { items: DecisionAuditRecord[] };
    expect(audit.items).toHaveLength(1);

    const qRes = await rpcHandlers.get(grimselQuarantineAgentRpc.name)!(
      { agentId: "paseo-claude-ag_1", reason: "operator action" },
      {},
    );
    expect(grimselQuarantineAgentRpc.output.parse(qRes)).toMatchObject({ quarantined: true });

    const rRes = await rpcHandlers.get(grimselResetAgentRiskRpc.name)!(
      { agentId: "paseo-claude-ag_1" },
      {},
    );
    expect(grimselResetAgentRiskRpc.output.parse(rRes)).toEqual({
      agent_id: "paseo-claude-ag_1",
      previous_risk: 5,
      risk: 0,
      quarantined: true,
    });

    const unqRes = await rpcHandlers.get(grimselUnquarantineAgentRpc.name)!(
      { agentId: "paseo-claude-ag_1" },
      {},
    );
    expect(grimselUnquarantineAgentRpc.output.parse(unqRes)).toMatchObject({
      agent_id: "paseo-claude-ag_1",
      quarantined: false,
    });

    const closeRes = await rpcHandlers.get(grimselCloseTaskRpc.name)!(
      { taskId: "task-ttl-1" },
      {},
    );
    expect(grimselCloseTaskRpc.output.parse(closeRes)).toEqual({
      task_id: "task-ttl-1",
      closed: true,
    });

    const aRes = await rpcHandlers.get(grimselIssueApprovalRpc.name)!(
      {
        objectId: "obj-1",
        contentSha256: "deadbeef",
        toLabel: { conf: [], integ: [] },
        ttlSecs: 300,
      },
      {},
    );
    expect(aRes).toMatchObject({
      release_approval: "apr_signed_tok",
      approval_token: "apr_signed_tok",
    });

    // 4. Subscription filters by `action` and returns explicit cleanup function aborting upstream SSE
    const subAbort = new AbortController();
    const pushedEvents: unknown[] = [];
    const subCtx = {
      paseo: {},
      signal: subAbort.signal,
      push: vi.fn(async (ev: unknown) => {
        pushedEvents.push(ev);
      }),
    } as unknown as PluginSubscriptionContext;

    const cleanup = (await rpcHandlers.get(grimselAuditStreamSub.name)!(
      { action: "http:request" },
      subCtx,
    )) as () => void;
    expect(typeof cleanup).toBe("function");

    await waitForCondition(() => pushedEvents.length >= 2);
    expect(pushedEvents[0]).toEqual({ kind: "status", connected: true, error: null });
    expect(pushedEvents[1]).toMatchObject({
      kind: "decision",
      record: { audit_id: 202, action: "http:request" },
    });
    expect(pushedEvents).toHaveLength(2);

    subAbort.abort();
    cleanup();
    await waitForCondition(() => Boolean(streamHandles[0]?.wasCancelled()));
    expect(streamHandles[0]?.wasCancelled()).toBe(true);

    disposeRpc();
  });

  it("does not cross-leak Workspace A and Workspace B agents under groupMode: fixed", async () => {
    const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
    const server = {
      handle(contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) {
        rpcHandlers.set(contract.name, handler);
      },
    } as unknown as PluginServerContext;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/v1/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            generation: 5,
            policy_hash: "h5",
            retained_events: 0,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 200 },
        );
      }
      if (url.includes("/v1/agents")) {
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: "paseo-claude-ag_a1",
                group_id: "shared-team",
                conversation_id: "ws_a",
                status: "online",
                mode: "grimsel-box",
                last_seen_ns: 100,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: 0,
                quarantined: false,
                deny_count: 0,
              },
              {
                agent_id: "paseo-codex-ag_a2",
                group_id: "shared-team",
                conversation_id: null,
                status: "online",
                mode: "grimsel-box",
                last_seen_ns: 100,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: 0,
                quarantined: false,
                deny_count: 0,
              },
              {
                agent_id: "paseo-claude-ag_b1",
                group_id: "shared-team",
                conversation_id: "ws_b",
                status: "online",
                mode: "grimsel-box",
                last_seen_ns: 100,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: 0,
                quarantined: false,
                deny_count: 0,
              },
              {
                agent_id: "paseo-codex-ag_b2",
                group_id: "shared-team",
                conversation_id: null,
                status: "online",
                mode: "grimsel-box",
                last_seen_ns: 100,
                policy_generation: 5,
                conf: [],
                integ: [],
                risk: 0,
                quarantined: false,
                deny_count: 0,
              },
            ],
            total: 4,
            online_count: 4,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/v1/groups")) {
        return new Response(
          JSON.stringify({
            groups: [
              {
                group_id: "shared-team",
                active_agents: 4,
                online_agents: 4,
                retained_events: 0,
                max_retained_events: 1000,
                retained_bytes: 0,
                max_retained_bytes: 1048576,
              },
            ],
          }),
          { status: 200 },
        );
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

    const settingsService = createStaticSettings({
      dboxUrl: "http://127.0.0.1:8080",
      groupMode: "fixed",
      fixedGroupId: "shared-team",
    });
    const secretStore = createSecretStore({ secretFilePath: secretFile, env: {} });
    secretStore.writeAdminToken("adm_fixed");
    const tokenStore = createTokenStore({ initialStateRoot: stateRoot });

    // Seed tracked token records for ag_a2 (ws_a) and ag_b2 (ws_b) whose conversation_id is null on server
    let tokSeq = 0;
    const seedClient = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm_fixed",
      fetchImpl: (async (_u: RequestInfo | URL, init?: RequestInit) => {
        tokSeq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            token_id: `tok_fixed_${tokSeq}`,
            token: `sec_fixed_${tokSeq}`,
            agent_id: body.agent_id,
            group_id: body.group_id,
            ambient: true,
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 86_400_000) * 1_000_000,
            note: body.note,
          }),
          { status: 200 },
        );
      }) as unknown as typeof fetch,
    });
    await tokenStore.ensureAgentToken(seedClient, {
      paseoAgentId: "ag_a2",
      workspaceId: "ws_a",
      provider: "codex",
      grimselAgentId: "paseo-codex-ag_a2",
      groupId: "shared-team",
      conversationId: "ws_a",
      boxDir: path.join(stateRoot, "ag_a2"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot,
    });
    await tokenStore.ensureAgentToken(seedClient, {
      paseoAgentId: "ag_b2",
      workspaceId: "ws_b",
      provider: "codex",
      grimselAgentId: "paseo-codex-ag_b2",
      groupId: "shared-team",
      conversationId: "ws_b",
      boxDir: path.join(stateRoot, "ag_b2"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot,
    });

    const disposeRpc = registerRpcHandlers(server, {
      settingsService,
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    const wsA = (await rpcHandlers.get(grimselGetAgentOverviewRpc.name)!(
      { workspaceId: "ws_a" },
      {},
    )) as { workspaceAgents: Array<{ agent_id: string }> };
    expect(wsA.workspaceAgents.map((a) => a.agent_id).sort()).toEqual([
      "paseo-claude-ag_a1",
      "paseo-codex-ag_a2",
    ]);

    const wsB = (await rpcHandlers.get(grimselGetAgentOverviewRpc.name)!(
      { workspaceId: "ws_b" },
      {},
    )) as { workspaceAgents: Array<{ agent_id: string }> };
    expect(wsB.workspaceAgents.map((a) => a.agent_id).sort()).toEqual([
      "paseo-claude-ag_b1",
      "paseo-codex-ag_b2",
    ]);

    disposeRpc();
  });

  it("surfaces error details when reachable=true but authenticated endpoints fail (403) and keeps all RPC names lowercase", async () => {
    const rpcHandlers = new Map<string, (input: unknown, ctx: unknown) => Promise<unknown>>();
    const server = {
      handle(contract: { name: string }, handler: (input: unknown, ctx: unknown) => Promise<unknown>) {
        expect(contract.name).toMatch(/^[a-z][a-z0-9._-]*$/);
        rpcHandlers.set(contract.name, handler);
      },
    } as unknown as PluginServerContext;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/v1/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            generation: 9,
            policy_hash: "h9",
            retained_events: 1,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ error: { code: "FORBIDDEN", message: "missing admin token" } }),
        { status: 403 },
      );
    });

    const disposeRpc = registerRpcHandlers(server, {
      settingsService: createStaticSettings({ dboxUrl: "http://127.0.0.1:8080" }),
      secretStore: createSecretStore({ secretFilePath: secretFile, env: {} }),
      tokenStore: createTokenStore({ initialStateRoot: stateRoot }),
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
    });

    const assets = (await rpcHandlers.get(grimselListAssetsRpc.name)!({}, {})) as {
      reachable: boolean;
      error: string | null;
      agents: unknown[];
    };
    expect(assets.reachable).toBe(true);
    expect(assets.error).toContain("missing admin token");
    expect(assets.agents).toEqual([]);

    const overview = (await rpcHandlers.get(grimselGetAgentOverviewRpc.name)!(
      { workspaceId: "ws_1" },
      {},
    )) as { reachable: boolean; error: string | null };
    expect(overview.reachable).toBe(true);
    expect(overview.error).toContain("missing admin token");

    const policies = (await rpcHandlers.get(grimselGetPoliciesRpc.name)!({}, {})) as {
      reachable: boolean;
      error: string | null;
      policies: unknown;
    };
    expect(policies.reachable).toBe(true);
    expect(policies.policies).toBeNull();
    expect(policies.error).toContain("missing admin token");

    disposeRpc();
  });
});
