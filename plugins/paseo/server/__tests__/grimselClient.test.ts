import { describe, expect, it, vi } from "vitest";
import {
  createGrimselClient,
  GrimselApiError,
  resolveBoxGrimselBaseUrl,
  resolveGrimselEndpointUrl,
} from "../grimselClient";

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
    expect(resolveGrimselEndpointUrl("http://127.0.0.1:8080/", "/tokens")).toBe(
      "http://127.0.0.1:8080/v1/tokens",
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
});
