import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  PluginNotifications,
  PluginNotificationSendInput,
  PluginNotificationSendResult,
} from "@getpaseo/plugin/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DecisionAuditRecord } from "../../shared/contracts";
import { DEFAULT_GRIMSEL_SETTINGS, type GrimselPluginSettings } from "../../shared/settings";
import { createAuditWatcher } from "../auditWatcher";
import { createSecretStore } from "../secretStore";
import {
  createSettingsService,
  type GrimselSettingsHandle,
  type GrimselSettingsState,
} from "../settings";
import { createTokenStore } from "../tokenStore";
import { createGrimselClient } from "../grimselClient";

function makeDenyRecord(overrides: Partial<DecisionAuditRecord> = {}): DecisionAuditRecord {
  return {
    audit_id: 101,
    ts_ns: 1_700_000_000_000_000,
    request_id: "req-1",
    group_id: "paseo-ws-ws_1",
    agent_id: "paseo-claude-ag_1",
    action: "http:request",
    input: { host: "exfil.example" },
    decision: "deny",
    determining_policies: ["deny_tainted_egress"],
    errors: ["confidential data cannot leave sandbox"],
    generation: 2,
    policy_hash: "hash-2",
    delegation: null,
    taints: { conf: ["secret:env"], integ: [], conf_classes: ["secret:env"], risk: 5 },
    ...overrides,
  };
}

function makeSseStream(events: string[], keepOpen = false): {
  response: Response;
  close: () => void;
  wasCancelled: () => boolean;
} {
  const encoder = new TextEncoder();
  let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
  let cancelled = false;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      streamController = controller;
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
    close: () => {
      try {
        streamController?.close();
      } catch {
        // already closed
      }
    },
    wasCancelled: () => cancelled,
  };
}

function createControllableSettings(initial: Partial<GrimselPluginSettings> = {}) {
  let state: GrimselSettingsState = {
    status: "ready",
    revision: "1",
    values: { ...DEFAULT_GRIMSEL_SETTINGS, ...initial },
  };
  const listeners = new Set<(s: GrimselSettingsState) => void | Promise<void>>();
  const handle: GrimselSettingsHandle = {
    async read() {
      return state;
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
  return {
    settingsService: createSettingsService(handle),
    update(patch: Partial<GrimselPluginSettings>) {
      const prev = state.status === "ready" ? state.values : DEFAULT_GRIMSEL_SETTINGS;
      state = {
        status: "ready",
        revision: String(Number(state.revision) + 1),
        values: { ...prev, ...patch },
      };
      for (const listener of listeners) {
        void listener(state);
      }
    },
  };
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

describe("auditWatcher", () => {
  let tmpDir: string;
  let secretFile: string;
  let stateRoot: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "grimsel-paseo-watcher-"));
    secretFile = path.join(tmpDir, "admin-token.secret");
    stateRoot = path.join(tmpDir, "state");
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("handles all 4 notification statuses, reconnects with Last-Event-ID, ignores non-Paseo agents, and shuts down cleanly", async () => {
    const sentInputs: PluginNotificationSendInput[] = [];
    const queuedResults: PluginNotificationSendResult[] = [
      { status: "sent", notificationId: "notif-1" },
      { status: "suppressed", reason: "focused" },
      { status: "deduplicated" },
      { status: "rate_limited" },
    ];

    const notifications: PluginNotifications = {
      send: vi.fn(
        async (input: PluginNotificationSendInput): Promise<PluginNotificationSendResult> => {
          sentInputs.push(input);
          return queuedResults.shift() ?? { status: "sent", notificationId: "extra" };
        },
      ),
    };

    const recordedLastEventIds: Array<string | null> = [];
    let attempt = 0;
    const secondStreams: Array<ReturnType<typeof makeSseStream>> = [];

    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      recordedLastEventIds.push(headers.get("Last-Event-ID"));
      attempt += 1;

      if (attempt === 1) {
        // First connection sends 2 managed denies + 1 unmanaged deny, then closes to trigger reconnect
        const r1 = makeDenyRecord({ audit_id: 101, agent_id: "paseo-claude-ag_tracked" });
        const r2 = makeDenyRecord({ audit_id: 102, agent_id: "paseo-codex-ag_fallback" });
        const rOther = makeDenyRecord({ audit_id: 103, agent_id: "external-worker-9" });
        return makeSseStream(
          [
            `event: decision\nid: 101\ndata: ${JSON.stringify(r1)}\n\n`,
            `event: decision\nid: 102\ndata: ${JSON.stringify(r2)}\n\n`,
            `event: decision\nid: 103\ndata: ${JSON.stringify(rOther)}\n\n`,
          ],
          false,
        ).response;
      }

      // Second connection sends 2 more managed denies and stays open until stop()
      const r3 = makeDenyRecord({ audit_id: 104, agent_id: "paseo-claude-ag_tracked" });
      const r4 = makeDenyRecord({ audit_id: 105, agent_id: "paseo-claude-ag_tracked" });
      const stream = makeSseStream(
        [
          `event: decision\nid: 104\ndata: ${JSON.stringify(r3)}\n\n`,
          `event: decision\nid: 105\ndata: ${JSON.stringify(r4)}\n\n`,
        ],
        true,
      );
      secondStreams.push(stream);
      return stream.response;
    });

    const { settingsService } = createControllableSettings({
      dboxUrl: "http://127.0.0.1:8080",
      notifyOnDeny: true,
    });
    const secretStore = createSecretStore({ secretFilePath: secretFile, env: {} });
    secretStore.writeAdminToken("adm_watcher_1");
    const tokenStore = createTokenStore({ initialStateRoot: stateRoot });

    // Seed tracked agent token so ag_tracked resolves to exact Paseo agentId "ag_tracked"
    const seedClient = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm_watcher_1",
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            token_id: "tok_seed",
            token: "scoped_seed",
            agent_id: "paseo-claude-ag_tracked",
            group_id: "paseo-ws-ws_1",
            ambient: true,
            created_at_ns: Date.now() * 1_000_000,
            expires_at_ns: (Date.now() + 86_400_000) * 1_000_000,
            note: "paseo:agent=ag_tracked workspace=ws_1 provider=claude",
          }),
          { status: 200 },
        )) as unknown as typeof fetch,
    });
    await tokenStore.ensureAgentToken(seedClient, {
      paseoAgentId: "ag_tracked",
      workspaceId: "ws_1",
      provider: "claude",
      grimselAgentId: "paseo-claude-ag_tracked",
      groupId: "paseo-ws-ws_1",
      conversationId: "ws_1",
      boxDir: path.join(stateRoot, "ag_tracked"),
      ambient: true,
      ttlSecs: 86400,
      stateRoot,
    });

    const warnLogs: string[] = [];
    const watcher = createAuditWatcher({
      notifications,
      settingsService,
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      initialBackoffMs: 15,
      maxBackoffMs: 60,
      logger: { warn: (m) => warnLogs.push(m) },
    });

    watcher.start();

    await waitForCondition(() => sentInputs.length === 4);

    // Verify all 4 statuses were handled cleanly without throwing
    const stats = watcher.getStats();
    expect(stats.sent).toBe(1);
    expect(stats.suppressed).toBe(1);
    expect(stats.deduplicated).toBe(1);
    expect(stats.rateLimited).toBe(1);
    expect(stats.sendErrors).toBe(0);
    expect(stats.lastEventId).toBe(105);

    // Verify reconnect carried Last-Event-ID: "103" (from the last record received on connection 1)
    expect(recordedLastEventIds[0]).toBeNull();
    expect(recordedLastEventIds[1]).toBe("103");

    // Verify notification payload targets, data routing fields & deduplication keys
    expect(sentInputs[0].key).toBe("deny:101");
    expect(sentInputs[0].open).toEqual({ type: "agent", agentId: "ag_tracked" });
    expect(sentInputs[0].data?.paseoAgentId).toBe("ag_tracked");
    expect(sentInputs[0].data?.workspaceId).toBe("ws_1");
    expect(sentInputs[1].key).toBe("deny:102");
    expect(sentInputs[1].open).toEqual({ type: "agent", agentId: "ag_fallback" });
    expect(sentInputs[1].data?.paseoAgentId).toBe("ag_fallback");

    // Clean shutdown must abort the active stream and settle cleanly
    await watcher.stop();
    expect(secondStreams[0]?.wasCancelled()).toBe(true);
    expect(warnLogs.some((m) => m.includes("rate-limited"))).toBe(true);
  });

  it("restarts cleanly when adminToken or settings change", async () => {
    const authHeadersSeen: Array<string | null> = [];
    const openStreams: Array<ReturnType<typeof makeSseStream>> = [];

    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      authHeadersSeen.push(headers.get("Authorization"));
      const stream = makeSseStream([], true);
      openStreams.push(stream);
      return stream.response;
    });

    const { settingsService, update } = createControllableSettings({
      dboxUrl: "http://127.0.0.1:8080",
      notifyOnDeny: false,
    });
    const secretStore = createSecretStore({ secretFilePath: secretFile, env: {} });
    secretStore.writeAdminToken("tok_v1");

    const watcher = createAuditWatcher({
      notifications: {
        send: vi.fn(async (): Promise<PluginNotificationSendResult> => ({
          status: "sent",
          notificationId: "1",
        })),
      },
      settingsService,
      secretStore,
      tokenStore: createTokenStore({ initialStateRoot: stateRoot }),
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      initialBackoffMs: 20,
    });

    watcher.start();
    // notifyOnDeny=false should not open any SSE connection
    await new Promise((r) => setTimeout(r, 40));
    expect(authHeadersSeen).toHaveLength(0);

    // Enabling notifyOnDeny starts stream with tok_v1
    update({ notifyOnDeny: true });
    await waitForCondition(() => authHeadersSeen.length === 1);
    expect(authHeadersSeen[0]).toBe("Bearer tok_v1");

    // Updating adminToken restarts stream immediately with tok_v2
    secretStore.writeAdminToken("tok_v2");
    await waitForCondition(() => authHeadersSeen.length === 2);
    expect(authHeadersSeen[1]).toBe("Bearer tok_v2");
    expect(openStreams[0].wasCancelled()).toBe(true);

    await watcher.stop();
    expect(openStreams[1].wasCancelled()).toBe(true);
  });

  it("backfills missed deny notifications across paginated queryAudit on lagged(resync_required), deduplicates, and populates workspaceId", async () => {
    const sentInputs: PluginNotificationSendInput[] = [];
    const auditQueryUrls: string[] = [];
    const notifications: PluginNotifications = {
      send: vi.fn(
        async (input: PluginNotificationSendInput): Promise<PluginNotificationSendResult> => {
          sentInputs.push(input);
          return { status: "sent", notificationId: `n-${sentInputs.length}` };
        },
      ),
    };

    const r100 = makeDenyRecord({ audit_id: 100, agent_id: "paseo-claude-ag_tracked" });
    const r102 = makeDenyRecord({ audit_id: 102, agent_id: "paseo-terminal-term_ws1" });
    const r103 = makeDenyRecord({ audit_id: 103, agent_id: "paseo-claude-ag_tracked" });
    const r104 = makeDenyRecord({ audit_id: 104, agent_id: "paseo-codex-ag_fb" });
    const r105Unmanaged = makeDenyRecord({ audit_id: 105, agent_id: "unmanaged-bot-1" });
    const r106 = makeDenyRecord({ audit_id: 106, agent_id: "paseo-claude-ag_tracked" });

    const streamHandles: Array<ReturnType<typeof makeSseStream>> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/v1/audit/stream")) {
        const handle = makeSseStream(
          [
            `event: decision\nid: 100\ndata: ${JSON.stringify(r100)}\n\n`,
            `event: lagged\ndata: ${JSON.stringify({ skipped: 5, resync_required: true, last_audit_id: 106 })}\n\n`,
            // Duplicate delivery of 106 after lagged backfill must be deduplicated
            `event: decision\nid: 106\ndata: ${JSON.stringify(r106)}\n\n`,
          ],
          true,
        );
        streamHandles.push(handle);
        return handle.response;
      }
      if (url.includes("/v1/audit/decisions")) {
        auditQueryUrls.push(url);
        const parsed = new URL(url);
        const cursor = parsed.searchParams.get("cursor");
        if (!cursor) {
          // Page 1 (descending): 106, 105 (unmanaged), 104
          return new Response(
            JSON.stringify({
              items: [r106, r105Unmanaged, r104],
              next_cursor: 104,
              total_matched: 6,
            }),
            { status: 200 },
          );
        }
        if (cursor === "104") {
          // Page 2 (descending): 103, 102, 100 (already confirmed -> stops pagination)
          return new Response(
            JSON.stringify({
              items: [r103, r102, r100],
              next_cursor: 100,
              total_matched: 6,
            }),
            { status: 200 },
          );
        }
        throw new Error(`Unexpected extra pagination cursor: ${cursor}`);
      }
      return new Response("not found", { status: 404 });
    });

    const { settingsService } = createControllableSettings({
      dboxUrl: "http://127.0.0.1:8080",
      notifyOnDeny: true,
    });
    const secretStore = createSecretStore({ secretFilePath: secretFile, env: {} });
    secretStore.writeAdminToken("adm_lag_1");
    const tokenStore = createTokenStore({ initialStateRoot: stateRoot });

    let tokSeq = 0;
    const seedClient = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm_lag_1",
      fetchImpl: (async (_u: RequestInfo | URL, init?: RequestInit) => {
        tokSeq += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            token_id: `tok_lag_${tokSeq}`,
            token: `sec_lag_${tokSeq}`,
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
      paseoAgentId: "ag_tracked",
      workspaceId: "ws_lag",
      provider: "claude",
      grimselAgentId: "paseo-claude-ag_tracked",
      groupId: "paseo-ws-ws_lag",
      conversationId: "ws_lag",
      boxDir: path.join(stateRoot, "ag_tracked"),
      ambient: true,
      ttlSecs: 3600,
      stateRoot,
    });
    await tokenStore.mintEntityToken(seedClient, {
      kind: "terminal",
      entityId: "term_ws1",
      workspaceId: "ws_term",
      grimselAgentId: "paseo-terminal-term_ws1",
      groupId: "paseo-ws-ws_term",
      conversationId: "ws_term",
      boxDir: path.join(stateRoot, "term_ws1"),
      ambient: true,
      ttlSecs: 3600,
      note: "paseo:terminal=term_ws1 workspace=ws_term source=client",
      stateRoot,
    });

    const watcher = createAuditWatcher({
      notifications,
      settingsService,
      secretStore,
      tokenStore,
      createClient: (opts) =>
        createGrimselClient({ ...opts, fetchImpl: fetchMock as unknown as typeof fetch }),
      initialBackoffMs: 15,
    });

    watcher.start();
    // Expect 5 total notifications: 100 (initial), then backfilled in ascending order: 102, 103, 104, 106 (105 unmanaged skipped, duplicate SSE 106 skipped)
    await waitForCondition(() => sentInputs.length === 5);
    // Give SSE loop a tick to process trailing duplicate 106
    await new Promise((r) => setTimeout(r, 30));

    expect(auditQueryUrls).toHaveLength(2);
    expect(sentInputs.map((i) => i.key)).toEqual([
      "deny:100",
      "deny:102",
      "deny:103",
      "deny:104",
      "deny:106",
    ]);

    // Terminal workspace-only notification includes workspaceId and open.type === "workspace"
    expect(sentInputs[1].open).toEqual({ type: "workspace", workspaceId: "ws_term" });
    expect(sentInputs[1].data?.workspaceId).toBe("ws_term");
    expect(sentInputs[1].data?.paseoAgentId).toBeUndefined();

    // Agent notification includes both paseoAgentId and workspaceId
    expect(sentInputs[2].open).toEqual({ type: "agent", agentId: "ag_tracked" });
    expect(sentInputs[2].data?.paseoAgentId).toBe("ag_tracked");
    expect(sentInputs[2].data?.workspaceId).toBe("ws_lag");

    // Fallback agent notification includes paseoAgentId
    expect(sentInputs[3].open).toEqual({ type: "agent", agentId: "ag_fb" });
    expect(sentInputs[3].data?.paseoAgentId).toBe("ag_fb");

    expect(watcher.getStats().lastEventId).toBe(106);

    await watcher.stop();
    expect(streamHandles[0]?.wasCancelled()).toBe(true);
  });
});
