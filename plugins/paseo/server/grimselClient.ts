import {
  type AgentAsset,
  type AuditLaggedPayload,
  type DboxHealth,
  type DecisionAuditRecord,
  type GetPoliciesResponse,
  type GroupSummary,
  type TaintLabel,
  type TaintStateResponse,
} from "../shared/contracts";
import { normalizeBaseUrl } from "../shared/identity";
import { redactSecrets } from "./secretStore";

export interface GrimselApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: string[];
  };
}

export class GrimselApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: string[];

  constructor(status: number, code: string, message: string, details: string[] = []) {
    super(message);
    this.name = "GrimselApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  get isAuthError(): boolean {
    return (
      this.status === 401 ||
      this.status === 403 ||
      this.code === "UNAUTHORIZED" ||
      this.code === "FORBIDDEN"
    );
  }
}

export interface GrimselClientOptions {
  baseUrl: string;
  token?: string | null;
  timeoutMs?: number;
  streamConnectTimeoutMs?: number;
  errorBodyTimeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface ListAgentsParams {
  groupId?: string;
  status?: "online" | "offline";
}

export interface ListAgentsResponse {
  agents: AgentAsset[];
  total: number;
  online_count: number;
}

export interface ListGroupsResponse {
  groups: GroupSummary[];
}

export interface GrimselTokenInfo {
  token_id: string;
  agent_id: string;
  group_id: string;
  ambient: boolean;
  created_at_ns: number;
  expires_at_ns?: number | null;
  revoked: boolean;
  status: string;
  note?: string | null;
}

export interface ListTokensResponse {
  tokens: GrimselTokenInfo[];
}

export interface CreateGrimselTokenRequest {
  agent_id: string;
  group_id: string;
  ambient: boolean;
  ttl_secs?: number;
  note?: string;
}

export interface CreateGrimselTokenResponse {
  token_id: string;
  token: string;
  agent_id: string;
  group_id: string;
  ambient: boolean;
  created_at_ns: number;
  expires_at_ns?: number | null;
  note?: string | null;
}

export interface RevokeTokenResponse {
  token_id: string;
  revoked: boolean;
}

export interface QueryAuditParams {
  decision?: "allow" | "deny";
  groupId?: string;
  agentId?: string;
  action?: string;
  policyId?: string;
  cursor?: number;
  limit?: number;
}

export interface QueryAuditResponse {
  items: DecisionAuditRecord[];
  next_cursor?: number | null;
  total_matched?: number;
}

export interface TaintStateParams {
  agentId?: string;
  taskId?: string;
}

export interface QuarantineResponse {
  agent_id: string;
  quarantined: boolean;
  risk: number;
  reason?: string | null;
}

export interface ResetRiskResponse {
  agent_id: string;
  reset: boolean;
  quarantined?: boolean;
  risk?: number;
}

export interface IssueApprovalParams {
  objectId: string;
  contentSha256: string;
  toLabel: TaintLabel;
  ttlSecs: number;
  requester?: string;
}

export interface IssueApprovalResponse {
  approval_token: string;
  nonce: string;
  expires_at_ns: number;
}

export interface AuditStreamParams {
  decision?: "allow" | "deny";
  groupId?: string;
  agentId?: string;
  lastEventId?: number;
}

export interface AuditStreamHandlers {
  onOpen?: () => void | Promise<void>;
  onDecision: (record: DecisionAuditRecord, eventId: string | null) => void | Promise<void>;
  onLagged?: (payload: AuditLaggedPayload) => void | Promise<void>;
  onParseError?: (error: Error) => void;
}

export interface GrimselClient {
  readonly baseUrl: string;
  health(signal?: AbortSignal): Promise<DboxHealth>;
  getPolicies(signal?: AbortSignal): Promise<GetPoliciesResponse>;
  listAgents(params?: ListAgentsParams, signal?: AbortSignal): Promise<ListAgentsResponse>;
  listGroups(signal?: AbortSignal): Promise<ListGroupsResponse>;
  listTokens(signal?: AbortSignal): Promise<ListTokensResponse>;
  createToken(req: CreateGrimselTokenRequest, signal?: AbortSignal): Promise<CreateGrimselTokenResponse>;
  revokeToken(tokenId: string, signal?: AbortSignal): Promise<RevokeTokenResponse>;
  queryAudit(params?: QueryAuditParams, signal?: AbortSignal): Promise<QueryAuditResponse>;
  getTaintState(params?: TaintStateParams, signal?: AbortSignal): Promise<TaintStateResponse>;
  quarantineAgent(
    agentId: string,
    reason?: string,
    signal?: AbortSignal,
  ): Promise<QuarantineResponse>;
  resetAgentRisk(agentId: string, signal?: AbortSignal): Promise<ResetRiskResponse>;
  issueApproval(req: IssueApprovalParams, signal?: AbortSignal): Promise<IssueApprovalResponse>;
  openAuditStream(
    params: AuditStreamParams,
    handlers: AuditStreamHandlers,
    signal: AbortSignal,
  ): Promise<void>;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_STREAM_CONNECT_TIMEOUT_MS = 15_000;
const DEFAULT_ERROR_BODY_TIMEOUT_MS = 5_000;
const MAX_ERROR_BODY_BYTES = 64 * 1024;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === "string");
}

function sanitizeUrlForDiagnostics(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
    }
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

/**
 * Resolves a dbox-server API endpoint URL against either:
 * - Direct dbox-server URL (e.g. `http://127.0.0.1:8080` -> `.../v1/<apiPath>`)
 * - Direct dbox-server URL already ending in `/v1` (`http://127.0.0.1:8080/v1` -> `.../v1/<apiPath>`)
 * - Gateway proxy URL ending in `/api/dbox` (`http://127.0.0.1:8000/api/dbox` -> `.../api/dbox/<apiPath>`)
 */
export function resolveGrimselEndpointUrl(
  rawBaseUrl: string,
  apiPath: string,
  query?: Record<string, string | number | undefined>,
): string {
  const normalized = normalizeBaseUrl(rawBaseUrl);
  const parsed = new URL(normalized);
  const cleanPathname = parsed.pathname.replace(/\/+$/, "");

  let prefix: string;
  if (cleanPathname === "/api/dbox" || cleanPathname.endsWith("/api/dbox")) {
    prefix = cleanPathname;
  } else if (cleanPathname === "/v1" || cleanPathname.endsWith("/v1")) {
    prefix = cleanPathname;
  } else {
    prefix = `${cleanPathname}/v1`;
  }

  const trimmedPath = apiPath.replace(/^\/+/, "");
  parsed.pathname = `${prefix}/${trimmedPath}`;
  parsed.search = "";
  parsed.hash = "";

  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== "") {
        parsed.searchParams.set(key, String(value));
      }
    }
  }

  return parsed.toString();
}

/**
 * Resolves the GRIMSEL_URL injected into `strands-box` (which always appends `/v1/...`):
 * - Direct `http://host:8080` -> `http://host:8080`
 * - Direct `http://host:8080/v1` -> `http://host:8080` (strips `/v1` to avoid `/v1/v1/...`)
 * - Gateway `http://host:8000/api/dbox` -> `http://host:8000/api/dbox` (nginx rewrites `/api/dbox/v1/*` -> `/v1/*`)
 * - Gateway `http://host:8000/api/dbox/v1` -> `http://host:8000/api/dbox`
 */
export function resolveBoxGrimselBaseUrl(rawDboxUrl: string): string {
  const normalized = normalizeBaseUrl(rawDboxUrl);
  const parsed = new URL(normalized);
  const cleanPathname = parsed.pathname.replace(/\/+$/, "");

  if (cleanPathname === "/v1") {
    parsed.pathname = "/";
  } else if (cleanPathname.endsWith("/v1")) {
    parsed.pathname = cleanPathname.slice(0, -"/v1".length) || "/";
  } else {
    parsed.pathname = cleanPathname || "/";
  }

  parsed.search = "";
  parsed.hash = "";
  return parsed.toString().replace(/\/+$/, "");
}

function normalizeAgentAsset(raw: unknown): AgentAsset {
  const obj = isPlainObject(raw) ? raw : {};
  const rawTaints = isPlainObject(obj.taints) ? obj.taints : null;
  const conf = rawTaints ? asStringArray(rawTaints.conf) : asStringArray(obj.conf);
  const integ = rawTaints ? asStringArray(rawTaints.integ) : asStringArray(obj.integ);
  const status = obj.status === "online" ? "online" : "offline";
  const labels = isPlainObject(obj.labels)
    ? Object.fromEntries(
        Object.entries(obj.labels).filter(
          (entry): entry is [string, string] => typeof entry[1] === "string",
        ),
      )
    : undefined;

  return {
    agent_id: typeof obj.agent_id === "string" ? obj.agent_id : "",
    group_id: typeof obj.group_id === "string" ? obj.group_id : "default",
    mode: typeof obj.mode === "string" ? obj.mode : "unknown",
    host: typeof obj.host === "string" ? obj.host : null,
    pid: typeof obj.pid === "number" ? obj.pid : null,
    conversation_id: typeof obj.conversation_id === "string" ? obj.conversation_id : null,
    workload: typeof obj.workload === "string" ? obj.workload : null,
    status,
    ...(typeof obj.first_seen_ns === "number" ? { first_seen_ns: obj.first_seen_ns } : {}),
    last_seen_ns: typeof obj.last_seen_ns === "number" ? obj.last_seen_ns : 0,
    policy_generation: typeof obj.policy_generation === "number" ? obj.policy_generation : 0,
    taints: { conf, integ },
    risk: typeof obj.risk === "number" ? obj.risk : 0,
    quarantined: Boolean(obj.quarantined),
    deny_count: typeof obj.deny_count === "number" ? obj.deny_count : 0,
    ...(labels ? { labels } : {}),
  };
}

function normalizeDecisionRecord(raw: unknown): DecisionAuditRecord {
  const obj = isPlainObject(raw) ? raw : {};
  const rawDeleg = isPlainObject(obj.delegation) ? obj.delegation : null;
  const rawTaints = isPlainObject(obj.taints) ? obj.taints : null;

  return {
    audit_id: typeof obj.audit_id === "number" ? obj.audit_id : 0,
    ts_ns: typeof obj.ts_ns === "number" ? obj.ts_ns : 0,
    request_id: typeof obj.request_id === "string" ? obj.request_id : "",
    group_id: typeof obj.group_id === "string" ? obj.group_id : "default",
    agent_id: typeof obj.agent_id === "string" ? obj.agent_id : "",
    action: typeof obj.action === "string" ? obj.action : "",
    input: isPlainObject(obj.input) ? obj.input : {},
    decision: obj.decision === "deny" ? "deny" : "allow",
    determining_policies: asStringArray(obj.determining_policies),
    errors: asStringArray(obj.errors),
    generation: typeof obj.generation === "number" ? obj.generation : 0,
    policy_hash: typeof obj.policy_hash === "string" ? obj.policy_hash : "",
    delegation: rawDeleg
      ? {
          origin: typeof rawDeleg.origin === "string" ? rawDeleg.origin : "",
          chain: asStringArray(rawDeleg.chain),
          hop_count: typeof rawDeleg.hop_count === "number" ? rawDeleg.hop_count : 0,
          task_id: typeof rawDeleg.task_id === "string" ? rawDeleg.task_id : "",
          in_scope: Boolean(rawDeleg.in_scope),
        }
      : null,
    taints: rawTaints
      ? {
          conf: asStringArray(rawTaints.conf),
          integ: asStringArray(rawTaints.integ),
          flow_ok: Boolean(rawTaints.flow_ok),
          risk: typeof rawTaints.risk === "number" ? rawTaints.risk : 0,
        }
      : null,
  };
}

function isHealthResponseShape(raw: unknown): raw is DboxHealth {
  if (!isPlainObject(raw)) {
    return false;
  }
  return (
    typeof raw.status === "string" &&
    typeof raw.generation === "number" &&
    typeof raw.policy_hash === "string" &&
    typeof raw.poisoned === "boolean"
  );
}

function normalizeHealthResponse(raw: DboxHealth): DboxHealth {
  return {
    status: raw.status,
    generation: raw.generation,
    policy_hash: raw.policy_hash,
    retained_events: typeof raw.retained_events === "number" ? raw.retained_events : 0,
    retention_secs: typeof raw.retention_secs === "number" ? raw.retention_secs : 0,
    poisoned: Boolean(raw.poisoned),
    storage_error: typeof raw.storage_error === "string" ? raw.storage_error : null,
  };
}

function linkAbortController(
  parentSignal: AbortSignal | undefined,
  timeoutMs: number | null,
): {
  controller: AbortController;
  timedOut: () => boolean;
  clearTimer: () => void;
  cleanup: () => void;
} {
  const controller = new AbortController();
  let didTimeout = false;

  const onParentAbort = (): void => {
    controller.abort();
  };

  if (parentSignal) {
    if (parentSignal.aborted) {
      controller.abort();
    } else {
      parentSignal.addEventListener("abort", onParentAbort, { once: true });
    }
  }

  let timer: ReturnType<typeof setTimeout> | null = null;
  if (timeoutMs !== null && timeoutMs > 0 && !controller.signal.aborted) {
    timer = setTimeout(() => {
      didTimeout = true;
      controller.abort();
    }, timeoutMs);
  }

  const clearTimer = (): void => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const cleanup = (): void => {
    clearTimer();
    if (parentSignal) {
      parentSignal.removeEventListener("abort", onParentAbort);
    }
  };

  return {
    controller,
    timedOut: () => didTimeout,
    clearTimer,
    cleanup,
  };
}

function buildGrimselApiErrorFromText(
  status: number,
  rawText: string,
  knownSecrets: readonly (string | null | undefined)[],
): GrimselApiError {
  if (rawText.trim().length > 0) {
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (isPlainObject(parsed) && isPlainObject(parsed.error)) {
        const errObj = parsed.error;
        const code =
          typeof errObj.code === "string" && errObj.code.length > 0
            ? errObj.code
            : `HTTP_${status}`;
        const rawMessage =
          typeof errObj.message === "string" && errObj.message.length > 0
            ? errObj.message
            : `dbox-server returned HTTP ${status}`;
        const details = asStringArray(errObj.details).map((d) => redactSecrets(d, knownSecrets));
        const message = redactSecrets(rawMessage, knownSecrets);
        return new GrimselApiError(status, code, message, details);
      }
    } catch {
      // Not a JSON ApiError envelope; fall through to raw snippet.
    }
  }

  const snippet = redactSecrets(rawText.trim().slice(0, 240), knownSecrets);
  const message = snippet.length > 0 ? `HTTP ${status}: ${snippet}` : `HTTP ${status}`;
  return new GrimselApiError(status, `HTTP_${status}`, message);
}

async function readErrorBodyBounded(
  response: Response,
  signal: AbortSignal | undefined,
  timeoutMs: number,
): Promise<{ text: string; aborted: boolean }> {
  if (signal?.aborted) {
    try {
      await response.body?.cancel();
    } catch {
      // ignore
    }
    return { text: "", aborted: true };
  }

  if (!response.body) {
    try {
      const text = await response.text();
      return { text, aborted: Boolean(signal?.aborted) };
    } catch {
      return { text: "", aborted: Boolean(signal?.aborted) };
    }
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let abortedBySignal = false;
  let timedOut = false;

  const cancelReader = (): void => {
    void reader.cancel().catch(() => {});
  };

  const onAbort = (): void => {
    abortedBySignal = true;
    cancelReader();
  };

  if (signal) {
    signal.addEventListener("abort", onAbort, { once: true });
  }

  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          cancelReader();
        }, timeoutMs)
      : null;

  let text = "";
  let totalBytes = 0;

  try {
    while (!abortedBySignal && !timedOut && !signal?.aborted) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        const remaining = MAX_ERROR_BODY_BYTES - totalBytes;
        if (remaining <= 0) {
          cancelReader();
          break;
        }
        const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
        totalBytes += slice.byteLength;
        text += decoder.decode(slice, { stream: true });
        if (totalBytes >= MAX_ERROR_BODY_BYTES) {
          cancelReader();
          break;
        }
      }
    }
    if (!abortedBySignal && !signal?.aborted) {
      text += decoder.decode();
    }
  } catch {
    // Abort or stream read error: fall through cleanly.
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
    if (signal) {
      signal.removeEventListener("abort", onAbort);
    }
    try {
      await reader.cancel();
    } catch {
      // ignore
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  return { text, aborted: abortedBySignal || Boolean(signal?.aborted) };
}

async function parseErrorResponse(
  response: Response,
  knownSecrets: readonly (string | null | undefined)[],
  signal?: AbortSignal,
  timeoutMs = DEFAULT_ERROR_BODY_TIMEOUT_MS,
): Promise<GrimselApiError> {
  const { text } = await readErrorBodyBounded(response, signal, timeoutMs);
  return buildGrimselApiErrorFromText(response.status, text, knownSecrets);
}

export function createGrimselClient(options: GrimselClientOptions): GrimselClient {
  const normalizedBaseUrl = normalizeBaseUrl(options.baseUrl);
  const token = options.token?.trim() || null;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const streamConnectTimeoutMs =
    options.streamConnectTimeoutMs ?? DEFAULT_STREAM_CONNECT_TIMEOUT_MS;
  const errorBodyTimeoutMs = options.errorBodyTimeoutMs ?? DEFAULT_ERROR_BODY_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const knownSecrets = token ? [token] : [];

  if (typeof fetchImpl !== "function") {
    throw new Error("Global fetch API is unavailable in this Node runtime.");
  }

  const buildHeaders = (opts: { auth: boolean; jsonBody?: boolean; accept?: string }): Headers => {
    const headers = new Headers();
    headers.set("Accept", opts.accept ?? "application/json");
    if (opts.jsonBody) {
      headers.set("Content-Type", "application/json");
    }
    if (opts.auth && token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    return headers;
  };

  async function requestJson<T>(config: {
    method: "GET" | "POST" | "DELETE";
    apiPath: string;
    query?: Record<string, string | number | undefined>;
    body?: unknown;
    auth?: boolean;
    signal?: AbortSignal;
    allowHealth503?: boolean;
  }): Promise<T> {
    const url = resolveGrimselEndpointUrl(normalizedBaseUrl, config.apiPath, config.query);
    const linked = linkAbortController(config.signal, timeoutMs);

    try {
      const hasBody = config.body !== undefined;
      const response = await fetchImpl(url, {
        method: config.method,
        headers: buildHeaders({ auth: config.auth ?? true, jsonBody: hasBody }),
        body: hasBody ? JSON.stringify(config.body) : undefined,
        signal: linked.controller.signal,
      });

      if (!response.ok) {
        if (config.allowHealth503 && response.status === 503) {
          const text = await response.text().catch(() => "");
          if (text.trim().length > 0) {
            try {
              const parsed = JSON.parse(text) as unknown;
              if (isHealthResponseShape(parsed)) {
                return parsed as unknown as T;
              }
            } catch {
              // Fall through to standard error handling.
            }
          }
          throw new GrimselApiError(
            503,
            "SERVICE_UNAVAILABLE",
            redactSecrets(
              text.trim().slice(0, 240) || "dbox-server returned HTTP 503",
              knownSecrets,
            ),
          );
        }
        throw await parseErrorResponse(
          response,
          knownSecrets,
          linked.controller.signal,
          errorBodyTimeoutMs,
        );
      }

      const text = await response.text();
      if (text.trim().length === 0) {
        return {} as T;
      }
      try {
        return JSON.parse(text) as T;
      } catch (err) {
        throw new GrimselApiError(
          response.status,
          "INVALID_RESPONSE_JSON",
          redactSecrets(
            `Failed to parse JSON response from ${sanitizeUrlForDiagnostics(url)}: ${
              err instanceof Error ? err.message : String(err)
            }`,
            knownSecrets,
          ),
        );
      }
    } catch (err) {
      if (err instanceof GrimselApiError) {
        throw err;
      }
      if (linked.timedOut()) {
        throw new Error(
          `Grimsel request timed out after ${timeoutMs}ms (${config.method} ${sanitizeUrlForDiagnostics(url)})`,
        );
      }
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(
        redactSecrets(
          `Grimsel request failed (${config.method} ${sanitizeUrlForDiagnostics(url)}): ${message}`,
          knownSecrets,
        ),
      );
    } finally {
      linked.cleanup();
    }
  }

  return {
    baseUrl: normalizedBaseUrl,

    async health(signal?: AbortSignal): Promise<DboxHealth> {
      const raw = await requestJson<DboxHealth>({
        method: "GET",
        apiPath: "health",
        auth: false,
        signal,
        allowHealth503: true,
      });
      return normalizeHealthResponse(raw);
    },

    async getPolicies(signal?: AbortSignal): Promise<GetPoliciesResponse> {
      return requestJson<GetPoliciesResponse>({
        method: "GET",
        apiPath: "policies",
        auth: true,
        signal,
      });
    },

    async listAgents(
      params: ListAgentsParams = {},
      signal?: AbortSignal,
    ): Promise<ListAgentsResponse> {
      const raw = await requestJson<{
        agents?: unknown[];
        total?: number;
        online_count?: number;
      }>({
        method: "GET",
        apiPath: "agents",
        query: {
          group_id: params.groupId,
          status: params.status,
        },
        auth: true,
        signal,
      });
      const agents = Array.isArray(raw.agents) ? raw.agents.map(normalizeAgentAsset) : [];
      return {
        agents,
        total: typeof raw.total === "number" ? raw.total : agents.length,
        online_count:
          typeof raw.online_count === "number"
            ? raw.online_count
            : agents.filter((a) => a.status === "online").length,
      };
    },

    async listGroups(signal?: AbortSignal): Promise<ListGroupsResponse> {
      const raw = await requestJson<{ groups?: GroupSummary[] }>({
        method: "GET",
        apiPath: "groups",
        auth: true,
        signal,
      });
      return {
        groups: Array.isArray(raw.groups) ? raw.groups : [],
      };
    },

    async listTokens(signal?: AbortSignal): Promise<ListTokensResponse> {
      const raw = await requestJson<{ tokens?: GrimselTokenInfo[] }>({
        method: "GET",
        apiPath: "tokens",
        auth: true,
        signal,
      });
      return {
        tokens: Array.isArray(raw.tokens) ? raw.tokens : [],
      };
    },

    async createToken(
      req: CreateGrimselTokenRequest,
      signal?: AbortSignal,
    ): Promise<CreateGrimselTokenResponse> {
      const payload: Record<string, unknown> = {
        agent_id: req.agent_id,
        group_id: req.group_id,
        ambient: req.ambient,
      };
      if (req.ttl_secs !== undefined) {
        payload.ttl_secs = req.ttl_secs;
      }
      if (req.note !== undefined) {
        payload.note = req.note;
      }
      return requestJson<CreateGrimselTokenResponse>({
        method: "POST",
        apiPath: "tokens",
        body: payload,
        auth: true,
        signal,
      });
    },

    async revokeToken(tokenId: string, signal?: AbortSignal): Promise<RevokeTokenResponse> {
      return requestJson<RevokeTokenResponse>({
        method: "DELETE",
        apiPath: `tokens/${encodeURIComponent(tokenId)}`,
        auth: true,
        signal,
      });
    },

    async queryAudit(
      params: QueryAuditParams = {},
      signal?: AbortSignal,
    ): Promise<QueryAuditResponse> {
      const raw = await requestJson<{
        items?: unknown[];
        next_cursor?: number | null;
        total_matched?: number;
      }>({
        method: "GET",
        apiPath: "audit/decisions",
        query: {
          decision: params.decision,
          group_id: params.groupId,
          agent_id: params.agentId,
          action: params.action,
          policy_id: params.policyId,
          cursor: params.cursor,
          limit: params.limit,
        },
        auth: true,
        signal,
      });
      return {
        items: Array.isArray(raw.items) ? raw.items.map(normalizeDecisionRecord) : [],
        next_cursor: raw.next_cursor ?? null,
        total_matched: typeof raw.total_matched === "number" ? raw.total_matched : undefined,
      };
    },

    async getTaintState(
      params: TaintStateParams = {},
      signal?: AbortSignal,
    ): Promise<TaintStateResponse> {
      return requestJson<TaintStateResponse>({
        method: "GET",
        apiPath: "taint/state",
        query: {
          agent_id: params.agentId,
          task_id: params.taskId,
        },
        auth: true,
        signal,
      });
    },

    async quarantineAgent(
      agentId: string,
      reason?: string,
      signal?: AbortSignal,
    ): Promise<QuarantineResponse> {
      const body = reason && reason.trim().length > 0 ? { reason: reason.trim() } : {};
      return requestJson<QuarantineResponse>({
        method: "POST",
        apiPath: `agent/${encodeURIComponent(agentId)}/quarantine`,
        body,
        auth: true,
        signal,
      });
    },

    async resetAgentRisk(agentId: string, signal?: AbortSignal): Promise<ResetRiskResponse> {
      return requestJson<ResetRiskResponse>({
        method: "POST",
        apiPath: `agent/${encodeURIComponent(agentId)}/risk/reset`,
        auth: true,
        signal,
      });
    },

    async issueApproval(
      req: IssueApprovalParams,
      signal?: AbortSignal,
    ): Promise<IssueApprovalResponse> {
      const body: Record<string, unknown> = {
        object_id: req.objectId,
        content_sha256: req.contentSha256,
        to_label: req.toLabel,
        ttl_secs: req.ttlSecs,
      };
      if (req.requester && req.requester.trim().length > 0) {
        body.requester = req.requester.trim();
      }
      return requestJson<IssueApprovalResponse>({
        method: "POST",
        apiPath: "taint/approval",
        body,
        auth: true,
        signal,
      });
    },

    async openAuditStream(
      params: AuditStreamParams,
      handlers: AuditStreamHandlers,
      signal: AbortSignal,
    ): Promise<void> {
      if (signal.aborted) {
        return;
      }

      const url = resolveGrimselEndpointUrl(normalizedBaseUrl, "audit/stream", {
        decision: params.decision,
        group_id: params.groupId,
        agent_id: params.agentId,
        since_audit_id: params.lastEventId,
      });

      const headers = buildHeaders({ auth: true, accept: "text/event-stream" });
      headers.set("Cache-Control", "no-cache");
      if (params.lastEventId !== undefined) {
        headers.set("Last-Event-ID", String(params.lastEventId));
      }

      const connectLink = linkAbortController(signal, streamConnectTimeoutMs);
      try {
        let response: Response;
        try {
          response = await fetchImpl(url, {
            method: "GET",
            headers,
            signal: connectLink.controller.signal,
          });
        } catch (err) {
          if (signal.aborted) {
            return;
          }
          if (connectLink.timedOut()) {
            throw new Error(
              `Grimsel audit stream connect timed out after ${streamConnectTimeoutMs}ms (${sanitizeUrlForDiagnostics(url)})`,
            );
          }
          const message = err instanceof Error ? err.message : String(err);
          throw new Error(
            redactSecrets(
              `Grimsel audit stream failed (${sanitizeUrlForDiagnostics(url)}): ${message}`,
              knownSecrets,
            ),
          );
        }

        // Clear connect timeout once headers have arrived, keeping parent signal wired to abort fetch/body.
        connectLink.clearTimer();

        if (signal.aborted) {
          try {
            await response.body?.cancel();
          } catch {
            // ignore
          }
          return;
        }

        if (!response.ok) {
          const { text, aborted } = await readErrorBodyBounded(
            response,
            signal,
            errorBodyTimeoutMs,
          );
          if (aborted || signal.aborted) {
            return;
          }
          throw buildGrimselApiErrorFromText(response.status, text, knownSecrets);
        }

        if (!response.body) {
          throw new GrimselApiError(
            response.status,
            "EMPTY_STREAM_BODY",
            "Grimsel audit stream returned an empty response body.",
          );
        }

        await handlers.onOpen?.();

        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8");
        const onAbort = (): void => {
          void reader.cancel().catch(() => {});
        };
        signal.addEventListener("abort", onAbort, { once: true });

        let buffer = "";
        let eventType = "";
        let eventId: string | null = null;
        let dataLines: string[] = [];

        const dispatchEvent = async (): Promise<void> => {
          if (dataLines.length === 0) {
            eventType = "";
            return;
          }
          const payloadText = dataLines.join("\n");
          const resolvedEvent = eventType || "message";
          const currentId = eventId;
          eventType = "";
          dataLines = [];

          if (signal.aborted) {
            return;
          }

          if (resolvedEvent === "lagged") {
            try {
              const parsed = JSON.parse(payloadText) as unknown;
              if (isPlainObject(parsed)) {
                const lagged: AuditLaggedPayload = {
                  skipped: typeof parsed.skipped === "number" ? parsed.skipped : 0,
                  resync_required: Boolean(parsed.resync_required ?? true),
                  last_audit_id: typeof parsed.last_audit_id === "number" ? parsed.last_audit_id : 0,
                };
                await handlers.onLagged?.(lagged);
              }
            } catch (err) {
              handlers.onParseError?.(
                new Error(
                  redactSecrets(
                    `Failed to parse SSE lagged payload: ${
                      err instanceof Error ? err.message : String(err)
                    }`,
                    knownSecrets,
                  ),
                ),
              );
            }
            return;
          }

          if (resolvedEvent === "decision" || resolvedEvent === "message") {
            try {
              const parsed = JSON.parse(payloadText) as unknown;
              if (isPlainObject(parsed) && typeof parsed.audit_id === "number") {
                await handlers.onDecision(normalizeDecisionRecord(parsed), currentId);
              }
            } catch (err) {
              handlers.onParseError?.(
                new Error(
                  redactSecrets(
                    `Failed to parse SSE decision payload: ${
                      err instanceof Error ? err.message : String(err)
                    }`,
                    knownSecrets,
                  ),
                ),
              );
            }
          }
        };

        const processLine = async (rawLine: string): Promise<void> => {
          const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
          if (line === "") {
            await dispatchEvent();
            return;
          }
          if (line.startsWith(":")) {
            // SSE comment / keep-alive line
            return;
          }
          const colonIdx = line.indexOf(":");
          const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
          let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
          if (value.startsWith(" ")) {
            value = value.slice(1);
          }

          if (field === "event") {
            eventType = value;
          } else if (field === "data") {
            dataLines.push(value);
          } else if (field === "id") {
            if (!value.includes("\0")) {
              eventId = value;
            }
          }
          // `retry:` and unknown fields are safely ignored.
        };

        try {
          while (!signal.aborted) {
            const { done, value } = await reader.read();
            if (done) {
              break;
            }
            buffer += decoder.decode(value, { stream: true });
            let newlineIdx = buffer.indexOf("\n");
            while (newlineIdx !== -1) {
              const line = buffer.slice(0, newlineIdx);
              buffer = buffer.slice(newlineIdx + 1);
              await processLine(line);
              if (signal.aborted) {
                break;
              }
              newlineIdx = buffer.indexOf("\n");
            }
          }

          // Flush remaining UTF-8 bytes and any final buffered line/event when stream ends normally.
          if (!signal.aborted) {
            buffer += decoder.decode();
            if (buffer.length > 0) {
              const remainingLines = buffer.split("\n");
              for (const line of remainingLines) {
                await processLine(line);
              }
            }
            if (dataLines.length > 0) {
              await dispatchEvent();
            }
          }
        } catch (err) {
          if (signal.aborted) {
            return;
          }
          const message = err instanceof Error ? err.message : String(err);
          throw new Error(
            redactSecrets(
              `Grimsel audit stream read error (${sanitizeUrlForDiagnostics(url)}): ${message}`,
              knownSecrets,
            ),
          );
        } finally {
          signal.removeEventListener("abort", onAbort);
          try {
            await reader.cancel();
          } catch {
            // ignore cancellation errors on already-closed readers
          }
          try {
            reader.releaseLock();
          } catch {
            // ignore
          }
        }
      } finally {
        connectLink.cleanup();
      }
    },
  };
}
