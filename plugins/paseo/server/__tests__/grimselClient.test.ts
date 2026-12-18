import { describe, expect, it, vi } from "vitest";
import {
  createGrimselClient,
  decodeRegistryListEnvelope,
  GrimselApiError,
  resolveBoxGrimselBaseUrl,
  resolveGrimselEndpointUrl,
} from "../grimselClient";
import { syntheticKey } from "./testHelpers";

function makeStreamResponse(chunks: string[], status = 200): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(stream as unknown as ConstructorParameters<typeof Response>[0], {
    status,
    headers: { "Content-Type": "text/event-stream" },
  });
}

describe("resolveGrimselEndpointUrl", () => {
  it("appends /v1 for direct dbox-server URLs", () => {
    expect(resolveGrimselEndpointUrl("http://127.0.0.1:8080", "health")).toBe(
      "http://127.0.0.1:8080/v1/health",
    );
    expect(resolveGrimselEndpointUrl("http://127.0.0.1:8080/", "/keys")).toBe(
      "http://127.0.0.1:8080/v1/keys",
    );
  });

  it("does not duplicate /v1 when baseUrl already ends with /v1", () => {
    expect(resolveGrimselEndpointUrl("http://127.0.0.1:8080/v1", "policies")).toBe(
      "http://127.0.0.1:8080/v1/policies",
    );
    expect(resolveGrimselEndpointUrl("https://grimsel.local/custom/v1/", "agents")).toBe(
      "https://grimsel.local/custom/v1/agents",
    );
  });

  it("appends endpoint directly without /v1 for gateway /api/dbox URLs", () => {
    expect(resolveGrimselEndpointUrl("http://127.0.0.1:8000/api/dbox", "health")).toBe(
      "http://127.0.0.1:8000/api/dbox/health",
    );
    expect(
      resolveGrimselEndpointUrl("https://grimsel.example.com/edge/api/dbox/", "audit/stream", {
        decision: "deny",
        agent_id: "paseo-claude-a1",
      }),
    ).toBe(
      "https://grimsel.example.com/edge/api/dbox/audit/stream?decision=deny&agent_id=paseo-claude-a1",
    );
  });

  it("rejects non-http/https protocols", () => {
    expect(() => resolveGrimselEndpointUrl("file:///etc/passwd", "health")).toThrow(
      /Unsupported URL protocol/,
    );
    expect(() => resolveGrimselEndpointUrl("ftp://127.0.0.1:8080", "health")).toThrow(
      /Unsupported URL protocol/,
    );
  });
});

describe("resolveBoxGrimselBaseUrl", () => {
  it("keeps direct dbox-server URLs unchanged without trailing slash", () => {
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8080/")).toBe("http://127.0.0.1:8080");
  });

  it("strips trailing /v1 so strands-box does not produce /v1/v1 paths", () => {
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8080/v1")).toBe("http://127.0.0.1:8080");
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8080/v1/")).toBe("http://127.0.0.1:8080");
    expect(resolveBoxGrimselBaseUrl("https://grimsel.local/custom/v1/")).toBe(
      "https://grimsel.local/custom",
    );
  });

  it("preserves gateway /api/dbox URLs and normalizes /api/dbox/v1", () => {
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8000/api/dbox")).toBe(
      "http://127.0.0.1:8000/api/dbox",
    );
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8000/api/dbox/")).toBe(
      "http://127.0.0.1:8000/api/dbox",
    );
    expect(resolveBoxGrimselBaseUrl("http://127.0.0.1:8000/api/dbox/v1")).toBe(
      "http://127.0.0.1:8000/api/dbox",
    );
  });
});

describe("createGrimselClient", () => {
  it("sends Bearer auth on protected endpoints and omits it on /health", async () => {
    const calls: Array<{ url: string; method: string; auth: string | null }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(input),
        method: init?.method ?? "GET",
        auth: headers.get("Authorization"),
      });
      if (String(input).endsWith("/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            generation: 4,
            policy_hash: "abc123",
            retained_events: 10,
            retention_secs: 3600,
            poisoned: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          source: "permit(principal, action, resource);",
          generation: 4,
          policy_hash: "abc123",
          rule_count: 1,
          stable_ids: true,
          rules: [{ id: "allow_all", revision: "1" }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "super-secret-admin-token",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const health = await client.health();
    expect(health.generation).toBe(4);
    expect(health.poisoned).toBe(false);

    const policies = await client.getPolicies();
    expect(policies.rule_count).toBe(1);

    expect(calls).toEqual([
      { url: "http://127.0.0.1:8080/v1/health", method: "GET", auth: null },
      {
        url: "http://127.0.0.1:8080/v1/policies",
        method: "GET",
        auth: "Bearer super-secret-admin-token",
      },
    ]);
  });

  it("preserves poisoned HealthResponse returned with HTTP 503", async () => {
    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          status: "poisoned",
          generation: 7,
          policy_hash: "deadbeef",
          retained_events: 0,
          retention_secs: 3600,
          poisoned: true,
          storage_error: "disk full",
        }),
        { status: 503, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8000/api/dbox",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const health = await client.health();
    expect(health.poisoned).toBe(true);
    expect(health.status).toBe("poisoned");
    expect(health.storage_error).toBe("disk full");
  });

  it("normalizes dbox-server AgentSummary conf/integ fields into AgentAsset taints", async () => {
    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          agents: [
            {
              agent_id: "paseo-claude-a1",
              group_id: "paseo-ws-w1",
              status: "online",
              mode: "grimsel-box",
              first_seen_ns: 100,
              last_seen_ns: 200,
              policy_generation: 3,
              conf: ["secret.env"],
              integ: ["untrusted.web"],
              risk: 2,
              quarantined: false,
              deny_count: 1,
              labels: { provider: "claude" },
            },
          ],
          total: 1,
          online_count: 1,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const res = await client.listAgents({ groupId: "paseo-ws-w1" });
    expect(res.agents).toHaveLength(1);
    expect(res.agents[0].taints).toEqual({
      conf: ["secret.env"],
      integ: ["untrusted.web"],
    });
    expect(res.agents[0].status).toBe("online");
  });

  it("parses ApiErrorEnvelope and redacts Bearer tokens in error messages", async () => {
    const secret = "tok_ultra_sensitive_999";
    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          error: {
            code: "FORBIDDEN",
            message: `invalid admin token Bearer ${secret} (${secret})`,
            details: [`rejected ${secret}`],
          },
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: secret,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    await expect(client.listGroups()).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(GrimselApiError);
      const apiErr = err as GrimselApiError;
      expect(apiErr.status).toBe(403);
      expect(apiErr.code).toBe("FORBIDDEN");
      expect(apiErr.isAuthError).toBe(true);
      expect(apiErr.message).not.toContain(secret);
      expect(apiErr.message).toContain("[REDACTED]");
      expect(apiErr.details[0]).not.toContain(secret);
      return true;
    });
  });

  it("parses SSE decision and lagged events across split chunks and forwards Last-Event-ID", async () => {
    let capturedUrl = "";
    let capturedHeaders: Headers | null = null;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedHeaders = new Headers(init?.headers);
      return makeStreamResponse([
        ":connected\n\n",
        "event: decision\nid: 41\ndata: {\"audit_id\":41,\"ts_ns\":1000,\"request_id\":\"r1\",",
        "\"group_id\":\"g1\",\"agent_id\":\"paseo-claude-a1\",\"action\":\"http:request\",",
        "\"input\":{\"host\":\"evil.test\"},\"decision\":\"deny\",\"determining_policies\":[\"block_exfil\"],",
        "\"errors\":[\"tainted flow\"],\"generation\":5,\"policy_hash\":\"h5\"}\n\n",
        ":keep-alive\n\n",
        "event: lagged\ndata: {\"skipped\":12,\"resync_required\":true,\"last_audit_id\":55}\n\n",
      ]);
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8000/api/dbox",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const decisions: Array<{ auditId: number; eventId: string | null }> = [];
    const laggedEvents: Array<{ skipped: number; lastAuditId: number }> = [];
    let opened = false;

    const ac = new AbortController();
    await client.openAuditStream(
      { decision: "deny", groupId: "g1", lastEventId: 40 },
      {
        onOpen: () => {
          opened = true;
        },
        onDecision: (rec, id) => {
          decisions.push({ auditId: rec.audit_id, eventId: id });
        },
        onLagged: (payload) => {
          laggedEvents.push({ skipped: payload.skipped, lastAuditId: payload.last_audit_id });
        },
      },
      ac.signal,
    );

    expect(opened).toBe(true);
    expect(capturedUrl).toBe(
      "http://127.0.0.1:8000/api/dbox/audit/stream?decision=deny&group_id=g1&since_audit_id=40",
    );
    expect(capturedHeaders!.get("Last-Event-ID")).toBe("40");
    expect(capturedHeaders!.get("Authorization")).toBe("Bearer adm-tok");
    expect(decisions).toEqual([{ auditId: 41, eventId: "41" }]);
    expect(laggedEvents).toEqual([{ skipped: 12, lastAuditId: 55 }]);
  });

  it("aborts an open SSE stream cleanly when signal aborts", async () => {
    let readerCancelled = false;
    const encoder = new TextEncoder();
    const fetchMock = vi.fn(async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(":connected\n\n"));
        },
        cancel() {
          readerCancelled = true;
        },
      });
      return new Response(stream as unknown as ConstructorParameters<typeof Response>[0], {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const ac = new AbortController();
    const streamDone = client.openAuditStream(
      {},
      {
        onOpen: () => {
          ac.abort();
        },
        onDecision: () => {},
      },
      ac.signal,
    );

    await expect(streamDone).resolves.toBeUndefined();
    expect(readerCancelled).toBe(true);
  });

  it("cancels a hanging non-200 error body immediately when signal aborts without throwing", async () => {
    let errorStreamCancelled = false;
    let bodyReadStarted!: () => void;
    const bodyReadPromise = new Promise<void>((resolve) => {
      bodyReadStarted = resolve;
    });

    const fetchMock = vi.fn(async () => {
      const hangingStream = new ReadableStream<Uint8Array>({
        pull() {
          bodyReadStarted();
          // Intentionally never enqueues or closes until cancelled.
          return new Promise<void>(() => {});
        },
        cancel() {
          errorStreamCancelled = true;
        },
      });
      return new Response(hangingStream as unknown as ConstructorParameters<typeof Response>[0], {
        status: 503,
        headers: { "Content-Type": "text/plain" },
      });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const ac = new AbortController();
    const streamPromise = client.openAuditStream(
      {},
      { onDecision: () => {} },
      ac.signal,
    );

    await bodyReadPromise;
    ac.abort();

    await expect(streamPromise).resolves.toBeUndefined();
    expect(errorStreamCancelled).toBe(true);
  });

  it("bounds hanging non-200 error body reads with errorBodyTimeoutMs and throws GrimselApiError", async () => {
    let errorStreamCancelled = false;
    const fetchMock = vi.fn(async () => {
      const hangingStream = new ReadableStream<Uint8Array>({
        pull() {
          return new Promise<void>(() => {});
        },
        cancel() {
          errorStreamCancelled = true;
        },
      });
      return new Response(hangingStream as unknown as ConstructorParameters<typeof Response>[0], {
        status: 503,
        headers: { "Content-Type": "text/plain" },
      });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm-tok",
      errorBodyTimeoutMs: 40,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const ac = new AbortController();
    await expect(
      client.openAuditStream({}, { onDecision: () => {} }, ac.signal),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(GrimselApiError);
      expect((err as GrimselApiError).status).toBe(503);
      return true;
    });
    expect(errorStreamCancelled).toBe(true);
  });

  it("provisions/revokes Agent Keys via /v1/keys, falls back to /v1/tokens on 404, issues Release Approvals via /v1/approvals, and normalizes white-box audit telemetry without flow_ok", async () => {
    const calls: Array<{ method: string; url: string; body?: Record<string, unknown> }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ method, url, body });

      if (method === "POST" && url.endsWith("/v1/keys")) {
        return new Response(
          JSON.stringify({
            key_id: "key_1",
            key: syntheticKey("agt", "secret_1"),
            agent_id: body?.agent_id,
            workspace_id: body?.workspace_id,
            group_id: body?.workspace_id,
            roles: ["coder"],
            require_delegation: Boolean(body?.require_delegation),
            created_at_ns: 1000,
            expires_at_ns: 2000,
            note: body?.note ?? null,
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.endsWith("/v1/keys")) {
        return new Response(
          JSON.stringify({
            keys: [
              {
                key_id: "key_1",
                agent_id: "paseo-claude-a1",
                workspace_id: "ws-1",
                group_id: "ws-1",
                roles: ["coder"],
                require_delegation: false,
                created_at_ns: 1000,
                expires_at_ns: 2000,
                revoked: false,
                status: "active",
                note: "test",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (method === "DELETE" && url.endsWith("/v1/keys/key_1")) {
        return new Response(JSON.stringify({ key_id: "key_1", revoked: true }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/v1/approvals")) {
        return new Response(
          JSON.stringify({
            release_approval: "grl_apr_v1",
            approval_token: "grl_apr_v1",
            nonce: "n1",
            expires_at_ns: 9999,
            action: "taint:declassify",
          }),
          { status: 200 },
        );
      }
      if (method === "GET" && url.includes("/v1/audit/decisions")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                audit_id: 77,
                ts_ns: 5000,
                request_id: "req-wb-1",
                group_id: "ws-1",
                agent_id: "paseo-claude-a1",
                action: "http:request",
                input: { host: "api.example.com" },
                decision: "deny",
                determining_policies: ["global_block_secret_egress"],
                errors: [],
                generation: 4,
                policy_hash: "ph-4",
                model_hash: "mh-4",
                roles: ["coder"],
                resource_tags: ["res:external_http"],
                taints: {
                  conf: ["secret:env"],
                  integ: ["untrusted:web"],
                  conf_classes: ["secret:env"],
                  integ_classes: ["untrusted:web"],
                  payload_conf: ["secret:env"],
                  payload_conf_classes: ["secret:env"],
                  risk: 3,
                },
              },
            ],
            total_matched: 1,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: syntheticKey("adm", "test"),
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const created = await client.createKey({
      agent_id: "paseo-claude-a1",
      workspace_id: "ws-1",
      require_delegation: false,
      ttl_secs: 3600,
    });
    expect(created.key_id).toBe("key_1");
    expect(created.key).toBe(syntheticKey("agt", "secret_1"));

    const listed = await client.listKeys();
    expect(listed.keys).toHaveLength(1);
    expect(listed.keys[0].workspace_id).toBe("ws-1");

    const revoked = await client.revokeKey("key_1");
    expect(revoked).toEqual({ key_id: "key_1", revoked: true });

    const approval = await client.issueApproval({
      objectId: "fs:/workspace/outbox/report.md",
      contentSha256: "a".repeat(64),
      toLabel: { conf: [], integ: [] },
      ttlSecs: 300,
    });
    expect(approval.release_approval).toBe("grl_apr_v1");
    expect(approval.approval_token).toBe("grl_apr_v1");

    const audit = await client.queryAudit({ decision: "deny" });
    expect(audit.items).toHaveLength(1);
    expect(audit.items[0].model_hash).toBe("mh-4");
    expect(audit.items[0].roles).toEqual(["coder"]);
    expect(audit.items[0].resource_tags).toEqual(["res:external_http"]);
    expect(audit.items[0].taints?.conf_classes).toEqual(["secret:env"]);
    expect(audit.items[0].taints?.payload_conf).toEqual(["secret:env"]);
    expect("flow_ok" in (audit.items[0].taints ?? {})).toBe(false);

    // Verify 404 fallback to legacy /v1/tokens when talking to an older server
    const legacyFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/v1/keys")) {
        return new Response("not found", { status: 404 });
      }
      if (url.endsWith("/v1/tokens")) {
        return new Response(
          JSON.stringify({
            tokens: [
              {
                token_id: "tok_legacy",
                agent_id: "legacy-a1",
                group_id: "legacy-ws",
                ambient: true,
                created_at_ns: 1,
                revoked: false,
                status: "active",
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });
    const legacyClient = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: "adm",
      fetchImpl: legacyFetch as unknown as typeof fetch,
    });
    const legacyKeys = await legacyClient.listKeys();
    expect(legacyKeys.keys).toHaveLength(1);
    expect(legacyKeys.keys[0].key_id).toBe("tok_legacy");
  });

  it("supports real dbox-server ResetAgentRiskResponse, DELETE unquarantine, closeTask, and agent restrictions", async () => {
    const calls: Array<{ method: string; url: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url });

      if (method === "GET" && url.includes("/v1/agents")) {
        return new Response(
          JSON.stringify({
            agents: [
              {
                agent_id: "paseo-claude-a1",
                group_id: "paseo-ws-w1",
                status: "online",
                mode: "grimsel-box",
                first_seen_ns: 100,
                last_seen_ns: 200,
                policy_generation: 4,
                conf: [],
                integ: [],
                risk: 100,
                quarantined: true,
                restrictions: [
                  {
                    source: "admin",
                    reason: "manual quarantine",
                  },
                  {
                    source: "task_ttl",
                    reason: "task exceeded ttl",
                    scope: "task-42",
                    expires_at_ns: 999_000_000,
                  },
                  {
                    source: "delegation_risk",
                    reason: "delegation risk >= 3",
                  },
                ],
                deny_count: 2,
              },
            ],
            total: 1,
            online_count: 1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (method === "POST" && url.endsWith("/v1/agent/paseo-claude-a1/risk/reset")) {
        return new Response(
          JSON.stringify({
            agent_id: "paseo-claude-a1",
            previous_risk: 4,
            risk: 100,
            quarantined: true,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (method === "DELETE" && url.endsWith("/v1/agent/paseo-claude-a1/quarantine")) {
        return new Response(
          JSON.stringify({
            agent_id: "paseo-claude-a1",
            quarantined: false,
            risk: 0,
            reason: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (method === "POST" && url.endsWith("/v1/task/task-42/close")) {
        return new Response(
          JSON.stringify({
            task_id: "task-42",
            closed: true,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: syntheticKey("adm", "test"),
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const listed = await client.listAgents();
    expect(listed.agents[0].restrictions).toEqual([
      { source: "admin", reason: "manual quarantine" },
      {
        source: "task_ttl",
        reason: "task exceeded ttl",
        scope: "task-42",
        expires_at_ns: 999_000_000,
      },
      { source: "delegation_risk", reason: "delegation risk >= 3" },
    ]);

    const resetRes = await client.resetAgentRisk("paseo-claude-a1");
    expect(resetRes).toEqual({
      agent_id: "paseo-claude-a1",
      previous_risk: 4,
      risk: 100,
      quarantined: true,
    });

    const unqRes = await client.unquarantineAgent("paseo-claude-a1");
    expect(unqRes).toEqual({
      agent_id: "paseo-claude-a1",
      quarantined: false,
      risk: 0,
      reason: null,
    });

    const closeRes = await client.closeTask("task-42");
    expect(closeRes).toEqual({
      task_id: "task-42",
      closed: true,
    });

    expect(calls).toEqual([
      { method: "GET", url: "http://127.0.0.1:8080/v1/agents" },
      { method: "POST", url: "http://127.0.0.1:8080/v1/agent/paseo-claude-a1/risk/reset" },
      { method: "DELETE", url: "http://127.0.0.1:8080/v1/agent/paseo-claude-a1/quarantine" },
      { method: "POST", url: "http://127.0.0.1:8080/v1/task/task-42/close" },
    ]);
  });

  it("decodes both v1 bare arrays and { items } envelopes in listRegistryAgents", async () => {
    expect(decodeRegistryListEnvelope([{ id: "a" }])).toEqual([{ id: "a" }]);
    expect(decodeRegistryListEnvelope({ items: [{ id: "b" }] })).toEqual([{ id: "b" }]);
    expect(decodeRegistryListEnvelope(null)).toEqual([]);

    let call = 0;
    const fetchMock = vi.fn(async () => {
      call += 1;
      if (call === 1) {
        return new Response(
          JSON.stringify([{ id: "paseo-grimsel-*", roles: ["coder"] }]),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "paseo-grimsel-custom",
              roles: ["coder", "reviewer"],
              endpoint: "https://agent.internal",
            },
          ],
        }),
        { status: 200 },
      );
    });

    const client = createGrimselClient({
      baseUrl: "http://127.0.0.1:8080",
      token: syntheticKey("adm", "reg"),
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    expect((await client.listRegistryAgents?.())?.map((a) => a.id)).toEqual(["paseo-grimsel-*"]);
    expect((await client.listRegistryAgents?.())?.[0]).toMatchObject({
      id: "paseo-grimsel-custom",
      roles: ["coder", "reviewer"],
      endpoint: "https://agent.internal",
    });
  });
});
