import {
  type AgentAsset,
  type AgentRestriction,
  type AgentRestrictionSource,
  type AuditLaggedPayload,
  type CloseTaskResponse,
  type DboxHealth,
  type DecisionAuditRecord,
  type GetPoliciesResponse,
  type GroupSummary,
  type ResetRiskResponse,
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

export interface GrimselKeyInfo {
  key_id: string;
  agent_id: string;
  workspace_id: string;
  group_id: string;
  roles: string[];
  require_delegation: boolean;
  created_at_ns: number;
  expires_at_ns?: number | null;
  revoked: boolean;
  status: string;
  note?: string | null;
}

export interface ListKeysResponse {
  keys: GrimselKeyInfo[];
}

export interface CreateGrimselKeyRequest {
  agent_id: string;
  workspace_id: string;
  require_delegation?: boolean;
  roles?: string[];
  ttl_secs?: number;
  note?: string;
}

export interface CreateGrimselKeyResponse {
  key_id: string;
  key: string;
  agent_id: string;
  workspace_id: string;
  group_id: string;
  roles: string[];
  require_delegation: boolean;
  created_at_ns: number;
  expires_at_ns?: number | null;
  note?: string | null;
}

export interface RevokeKeyResponse {
  key_id: string;
  revoked: boolean;
}

export interface RegistryAgentEntry {
  id: string;
  roles?: string[];
  workspace?: string | null;
  workspaces?: Record<string, string[]>;
  description?: string | null;
  endpoint?: string | null;
  require_delegation?: boolean | null;
}

export interface RegistrySnapshot {
  generation?: number;
  agents: RegistryAgentEntry[];
}

export interface UpsertRegistryAgentOptions {
  expectedGeneration?: number;
  author?: string;
  comment?: string;
  signal?: AbortSignal;
}

export interface GrimselTokenInfo {
  token_id: string;
  key_id?: string;
  agent_id: string;
  group_id: string;
  workspace_id?: string;
  roles?: string[];
  ambient: boolean;
  require_delegation?: boolean;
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
  workspace_id?: string;
  ambient: boolean;
  require_delegation?: boolean;
  roles?: string[];
  ttl_secs?: number;
  note?: string;
}

export interface CreateGrimselTokenResponse {
  token_id: string;
  key_id?: string;
  token: string;
  key?: string;
  agent_id: string;
  group_id: string;
  workspace_id?: string;
  roles?: string[];
  ambient: boolean;
  require_delegation?: boolean;
  created_at_ns: number;
  expires_at_ns?: number | null;
  note?: string | null;
}

export interface RevokeTokenResponse {
  token_id: string;
  key_id?: string;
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

export type { CloseTaskResponse, ResetRiskResponse };

export interface IssueApprovalParams {
  objectId: string;
  contentSha256: string;
  toLabel: TaintLabel;
  ttlSecs: number;
  requester?: string;
  action?: string;
  workspaceId?: string;
  objectVersion?: number;
}

export interface IssueApprovalResponse {
  release_approval: string;
  approval_token?: string;
  nonce: string;
  expires_at_ns: number;
  action?: string | null;
  workspace_id?: string | null;
  object_version?: number | null;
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
  listKeys(signal?: AbortSignal): Promise<ListKeysResponse>;
  createKey(req: CreateGrimselKeyRequest, signal?: AbortSignal): Promise<CreateGrimselKeyResponse>;
  revokeKey(keyId: string, signal?: AbortSignal): Promise<RevokeKeyResponse>;
  listRegistryAgents?(signal?: AbortSignal): Promise<RegistryAgentEntry[] | null>;
  getRegistry?(signal?: AbortSignal): Promise<RegistrySnapshot | null>;
  upsertRegistryAgent(
    agentId: string,
    workspaceId: string,
    roles: string[],
    optionsOrSignal?: AbortSignal | UpsertRegistryAgentOptions,
  ): Promise<boolean>;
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
  unquarantineAgent(agentId: string, signal?: AbortSignal): Promise<QuarantineResponse>;
  resetAgentRisk(agentId: string, signal?: AbortSignal): Promise<ResetRiskResponse>;
  closeTask(taskId: string, signal?: AbortSignal): Promise<CloseTaskResponse>;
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

/**
 * Decodes both v1 bare JSON arrays (`T[]`) and `{ items: T[] }` envelopes.
 */
export function decodeRegistryListEnvelope<T>(raw: unknown): T[] {
  if (Array.isArray(raw)) {
    return raw as T[];
  }
  if (isPlainObject(raw) && Array.isArray(raw.items)) {
    return raw.items as T[];
  }
  return [];
}

function normalizeRegistryAgentEntry(raw: unknown): RegistryAgentEntry | null {
  if (!isPlainObject(raw) || typeof raw.id !== "string" || raw.id.trim().length === 0) {
    return null;
  }
  const workspaces: Record<string, string[]> = {};
  if (isPlainObject(raw.workspaces)) {
    for (const [ws, roles] of Object.entries(raw.workspaces)) {
      workspaces[ws] = asStringArray(roles);
    }
  }
  return {
    id: raw.id.trim(),
    ...(Array.isArray(raw.roles) ? { roles: asStringArray(raw.roles) } : {}),
    ...(typeof raw.workspace === "string" || raw.workspace === null
      ? { workspace: raw.workspace }
      : {}),
    ...(Object.keys(workspaces).length > 0 ? { workspaces } : {}),
    ...(typeof raw.description === "string" || raw.description === null
      ? { description: raw.description }
      : {}),
    ...(typeof raw.endpoint === "string" || raw.endpoint === null
      ? { endpoint: raw.endpoint }
      : {}),
    ...(typeof raw.require_delegation === "boolean" || raw.require_delegation === null
      ? { require_delegation: raw.require_delegation }
      : {}),
  };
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

function isRestrictionSource(val: unknown): val is AgentRestrictionSource {
  return val === "admin" || val === "task_ttl" || val === "delegation_risk";
}

function normalizeRestrictions(raw: unknown): AgentRestriction[] | undefined {
  if (!Array.isArray(raw)) {
    return undefined;
  }
  const result: AgentRestriction[] = [];
  for (const item of raw) {
    if (!isPlainObject(item) || !isRestrictionSource(item.source)) {
      continue;
    }
    const entry: AgentRestriction = {
      source: item.source,
      reason: typeof item.reason === "string" ? item.reason : "",
    };
    if (typeof item.scope === "string" && item.scope.length > 0) {
      entry.scope = item.scope;
    }
    if (typeof item.expires_at_ns === "number") {
      entry.expires_at_ns = item.expires_at_ns;
    }
    result.push(entry);
  }
  return result;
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

  const roles = asStringArray(obj.roles);
  const workspaceId = typeof obj.workspace_id === "string" ? obj.workspace_id : undefined;
  const instanceId = typeof obj.instance_id === "string" ? obj.instance_id : null;
  const restrictions = normalizeRestrictions(obj.restrictions);

  return {
    agent_id: typeof obj.agent_id === "string" ? obj.agent_id : "",
    group_id: typeof obj.group_id === "string" ? obj.group_id : (workspaceId ?? "default"),
    ...(workspaceId ? { workspace_id: workspaceId } : {}),
    ...(instanceId !== null ? { instance_id: instanceId } : {}),
    ...(roles.length > 0 ? { roles } : {}),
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
    ...(restrictions !== undefined ? { restrictions } : {}),
    deny_count: typeof obj.deny_count === "number" ? obj.deny_count : 0,
    ...(labels ? { labels } : {}),
  };
}

function normalizeKeyInfo(raw: unknown): GrimselKeyInfo {
  const obj = isPlainObject(raw) ? raw : {};
  const keyId =
    typeof obj.key_id === "string"
      ? obj.key_id
      : typeof obj.token_id === "string"
        ? obj.token_id
        : "";
  const workspaceId =
    typeof obj.workspace_id === "string"
      ? obj.workspace_id
      : typeof obj.group_id === "string"
        ? obj.group_id
        : "default";
  const groupId = typeof obj.group_id === "string" ? obj.group_id : workspaceId;
  const requireDelegation =
    typeof obj.require_delegation === "boolean"
      ? obj.require_delegation
      : typeof obj.ambient === "boolean"
        ? !obj.ambient
        : false;
  return {
    key_id: keyId,
    agent_id: typeof obj.agent_id === "string" ? obj.agent_id : "",
    workspace_id: workspaceId,
    group_id: groupId,
    roles: asStringArray(obj.roles),
    require_delegation: requireDelegation,
    created_at_ns: typeof obj.created_at_ns === "number" ? obj.created_at_ns : 0,
    expires_at_ns: typeof obj.expires_at_ns === "number" ? obj.expires_at_ns : null,
    revoked: Boolean(obj.revoked),
    status: typeof obj.status === "string" ? obj.status : "active",
    note: typeof obj.note === "string" ? obj.note : null,
  };
}

function keyInfoToTokenInfo(info: GrimselKeyInfo): GrimselTokenInfo {
  return {
    token_id: info.key_id,
    key_id: info.key_id,
    agent_id: info.agent_id,
    group_id: info.group_id,
    workspace_id: info.workspace_id,
    roles: info.roles,
    ambient: !info.require_delegation,
    require_delegation: info.require_delegation,
    created_at_ns: info.created_at_ns,
    expires_at_ns: info.expires_at_ns ?? null,
    revoked: info.revoked,
    status: info.status,
    note: info.note ?? null,
  };
}

function normalizeCreateKeyResponse(raw: unknown): CreateGrimselKeyResponse {
  const obj = isPlainObject(raw) ? raw : {};
  const keyId =
    typeof obj.key_id === "string"
      ? obj.key_id
      : typeof obj.token_id === "string"
        ? obj.token_id
        : "";
  const secret =
    typeof obj.key === "string"
      ? obj.key
      : typeof obj.token === "string"
        ? obj.token
        : "";
  const workspaceId =
    typeof obj.workspace_id === "string"
      ? obj.workspace_id
      : typeof obj.group_id === "string"
        ? obj.group_id
        : "default";
  const groupId = typeof obj.group_id === "string" ? obj.group_id : workspaceId;
  const requireDelegation =
    typeof obj.require_delegation === "boolean"
      ? obj.require_delegation
      : typeof obj.ambient === "boolean"
        ? !obj.ambient
        : false;
  return {
    key_id: keyId,
    key: secret,
    agent_id: typeof obj.agent_id === "string" ? obj.agent_id : "",
    workspace_id: workspaceId,
    group_id: groupId,
    roles: asStringArray(obj.roles),
    require_delegation: requireDelegation,
    created_at_ns: typeof obj.created_at_ns === "number" ? obj.created_at_ns : 0,
    expires_at_ns: typeof obj.expires_at_ns === "number" ? obj.expires_at_ns : null,
    note: typeof obj.note === "string" ? obj.note : null,
  };
}

function normalizeDecisionRecord(raw: unknown): DecisionAuditRecord {
  const obj = isPlainObject(raw) ? raw : {};
  const rawDeleg = isPlainObject(obj.delegation) ? obj.delegation : null;
  const rawTaints = isPlainObject(obj.taints) ? obj.taints : null;
  const modelHash = typeof obj.model_hash === "string" && obj.model_hash.length > 0 ? obj.model_hash : undefined;
  const roles = asStringArray(obj.roles);
  const resourceTags = asStringArray(obj.resource_tags);

  const normalizedTaints = rawTaints
    ? {
        conf: asStringArray(rawTaints.conf),
        integ: asStringArray(rawTaints.integ),
        ...(asStringArray(rawTaints.conf_classes).length > 0
          ? { conf_classes: asStringArray(rawTaints.conf_classes) }
          : {}),
        ...(asStringArray(rawTaints.integ_classes).length > 0
          ? { integ_classes: asStringArray(rawTaints.integ_classes) }
          : {}),
        ...(asStringArray(rawTaints.payload_conf).length > 0
          ? { payload_conf: asStringArray(rawTaints.payload_conf) }
          : {}),
        ...(asStringArray(rawTaints.payload_integ).length > 0
          ? { payload_integ: asStringArray(rawTaints.payload_integ) }
          : {}),
        ...(asStringArray(rawTaints.payload_conf_classes).length > 0
          ? { payload_conf_classes: asStringArray(rawTaints.payload_conf_classes) }
          : {}),
        ...(asStringArray(rawTaints.payload_integ_classes).length > 0
          ? { payload_integ_classes: asStringArray(rawTaints.payload_integ_classes) }
          : {}),
        risk: typeof rawTaints.risk === "number" ? rawTaints.risk : 0,
      }
    : null;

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
    ...(modelHash ? { model_hash: modelHash } : {}),
    delegation: rawDeleg
      ? {
          origin: typeof rawDeleg.origin === "string" ? rawDeleg.origin : "",
          chain: asStringArray(rawDeleg.chain),
          hop_count: typeof rawDeleg.hop_count === "number" ? rawDeleg.hop_count : 0,
          task_id: typeof rawDeleg.task_id === "string" ? rawDeleg.task_id : "",
          in_scope: Boolean(rawDeleg.in_scope),
        }
      : null,
    taints: normalizedTaints,
    ...(roles.length > 0 ? { roles } : {}),
    ...(resourceTags.length > 0 ? { resource_tags: resourceTags } : {}),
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
  const rec = raw as unknown as Record<string, unknown>;
  const registryHash =
    typeof rec.registry_hash === "string" && rec.registry_hash.length > 0
      ? rec.registry_hash
      : undefined;
  const modelHash =
    typeof rec.model_hash === "string" && rec.model_hash.length > 0 ? rec.model_hash : undefined;
  const rawStorageError =
    typeof raw.storage_error === "string" && raw.storage_error.trim().length > 0
      ? raw.storage_error.trim()
      : null;
  const derivedStorageError =
    rawStorageError ??
    (raw.status === "storage_error"
      ? "dbox-server reported storage_error (durable storage failure)"
      : null);
  return {
    status: raw.status,
    generation: raw.generation,
    policy_hash: raw.policy_hash,
    ...(registryHash ? { registry_hash: registryHash } : {}),
    ...(modelHash ? { model_hash: modelHash } : {}),
    retained_events: typeof raw.retained_events === "number" ? raw.retained_events : 0,
    retention_secs: typeof raw.retention_secs === "number" ? raw.retention_secs : 0,
    poisoned: Boolean(raw.poisoned),
    storage_error: derivedStorageError,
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
    method: "GET" | "POST" | "PUT" | "DELETE";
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

    async listKeys(signal?: AbortSignal): Promise<ListKeysResponse> {
      try {
        const raw = await requestJson<{ keys?: unknown[]; tokens?: unknown[] }>({
          method: "GET",
          apiPath: "keys",
          auth: true,
          signal,
        });
        const items = Array.isArray(raw.keys)
          ? raw.keys
          : Array.isArray(raw.tokens)
            ? raw.tokens
            : [];
        return { keys: items.map(normalizeKeyInfo) };
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          const legacy = await requestJson<{ tokens?: unknown[] }>({
            method: "GET",
            apiPath: "tokens",
            auth: true,
            signal,
          });
          const items = Array.isArray(legacy.tokens) ? legacy.tokens : [];
          return { keys: items.map(normalizeKeyInfo) };
        }
        throw err;
      }
    },

    async createKey(
      req: CreateGrimselKeyRequest,
      signal?: AbortSignal,
    ): Promise<CreateGrimselKeyResponse> {
      const requireDelegation = Boolean(req.require_delegation);
      const payload: Record<string, unknown> = {
        agent_id: req.agent_id,
        workspace_id: req.workspace_id,
        require_delegation: requireDelegation,
      };
      if (req.roles && req.roles.length > 0) {
        payload.roles = req.roles;
      }
      if (req.ttl_secs !== undefined) {
        payload.ttl_secs = req.ttl_secs;
      }
      if (req.note !== undefined) {
        payload.note = req.note;
      }
      try {
        const raw = await requestJson<unknown>({
          method: "POST",
          apiPath: "keys",
          body: payload,
          auth: true,
          signal,
        });
        return normalizeCreateKeyResponse(raw);
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          const legacyPayload: Record<string, unknown> = {
            agent_id: req.agent_id,
            group_id: req.workspace_id,
            ambient: !requireDelegation,
          };
          if (req.ttl_secs !== undefined) {
            legacyPayload.ttl_secs = req.ttl_secs;
          }
          if (req.note !== undefined) {
            legacyPayload.note = req.note;
          }
          const raw = await requestJson<unknown>({
            method: "POST",
            apiPath: "tokens",
            body: legacyPayload,
            auth: true,
            signal,
          });
          return normalizeCreateKeyResponse(raw);
        }
        throw err;
      }
    },

    async revokeKey(keyId: string, signal?: AbortSignal): Promise<RevokeKeyResponse> {
      try {
        const raw = await requestJson<{ key_id?: string; token_id?: string; revoked?: boolean }>({
          method: "DELETE",
          apiPath: `keys/${encodeURIComponent(keyId)}`,
          auth: true,
          signal,
        });
        return {
          key_id: raw.key_id ?? raw.token_id ?? keyId,
          revoked: Boolean(raw.revoked ?? true),
        };
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          const raw = await requestJson<{ token_id?: string; key_id?: string; revoked?: boolean }>({
            method: "DELETE",
            apiPath: `tokens/${encodeURIComponent(keyId)}`,
            auth: true,
            signal,
          });
          return {
            key_id: raw.key_id ?? raw.token_id ?? keyId,
            revoked: Boolean(raw.revoked ?? true),
          };
        }
        throw err;
      }
    },

    async listRegistryAgents(signal?: AbortSignal): Promise<RegistryAgentEntry[] | null> {
      try {
        const raw = await requestJson<unknown>({
          method: "GET",
          apiPath: "registry/agents",
          auth: true,
          signal,
        });
        return decodeRegistryListEnvelope<unknown>(raw)
          .map(normalizeRegistryAgentEntry)
          .filter((entry): entry is RegistryAgentEntry => entry !== null);
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          return null;
        }
        throw err;
      }
    },

    async getRegistry(signal?: AbortSignal): Promise<RegistrySnapshot | null> {
      try {
        const raw = await requestJson<unknown>({
          method: "GET",
          apiPath: "registry",
          auth: true,
          signal,
        });
        if (!isPlainObject(raw)) {
          return { agents: [] };
        }
        const generation =
          typeof raw.generation === "number" && Number.isFinite(raw.generation)
            ? raw.generation
            : undefined;
        const registryObj = isPlainObject(raw.registry) ? raw.registry : raw;
        const rawAgents = decodeRegistryListEnvelope<unknown>(registryObj.agents);
        const agents = rawAgents
          .map(normalizeRegistryAgentEntry)
          .filter((entry): entry is RegistryAgentEntry => entry !== null);
        return { generation, agents };
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          return null;
        }
        throw err;
      }
    },

    async upsertRegistryAgent(
      agentId: string,
      workspaceId: string,
      roles: string[],
      optionsOrSignal?: AbortSignal | UpsertRegistryAgentOptions,
    ): Promise<boolean> {
      const opts: UpsertRegistryAgentOptions =
        optionsOrSignal && typeof (optionsOrSignal as AbortSignal).aborted === "boolean"
          ? { signal: optionsOrSignal as AbortSignal }
          : ((optionsOrSignal as UpsertRegistryAgentOptions | undefined) ?? {});
      const normalizedRoles = roles
        .map((role) => role.trim())
        .filter((role) => role.length > 0);
      const body: Record<string, unknown> = {
        id: agentId,
        workspace: workspaceId,
        roles: normalizedRoles,
        description: "Managed Paseo sandbox agent",
      };
      if (opts.expectedGeneration !== undefined) {
        body.expected_generation = opts.expectedGeneration;
      }
      if (opts.author) {
        body.author = opts.author;
      }
      if (opts.comment) {
        body.comment = opts.comment;
      }
      try {
        await requestJson<unknown>({
          method: "PUT",
          apiPath: `registry/agents/${encodeURIComponent(agentId)}`,
          body,
          auth: true,
          signal: opts.signal,
        });
        return true;
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          return false;
        }
        throw err;
      }
    },

    async listTokens(signal?: AbortSignal): Promise<ListTokensResponse> {
      const resp = await this.listKeys(signal);
      return {
        tokens: resp.keys.map(keyInfoToTokenInfo),
      };
    },

    async createToken(
      req: CreateGrimselTokenRequest,
      signal?: AbortSignal,
    ): Promise<CreateGrimselTokenResponse> {
      const requireDelegation =
        req.require_delegation !== undefined ? req.require_delegation : !req.ambient;
      const created = await this.createKey(
        {
          agent_id: req.agent_id,
          workspace_id: req.workspace_id ?? req.group_id,
          require_delegation: requireDelegation,
          roles: req.roles,
          ttl_secs: req.ttl_secs,
          note: req.note,
        },
        signal,
      );
      return {
        token_id: created.key_id,
        key_id: created.key_id,
        token: created.key,
        key: created.key,
        agent_id: created.agent_id,
        group_id: created.group_id,
        workspace_id: created.workspace_id,
        roles: created.roles,
        ambient: !created.require_delegation,
        require_delegation: created.require_delegation,
        created_at_ns: created.created_at_ns,
        expires_at_ns: created.expires_at_ns ?? null,
        note: created.note ?? null,
      };
    },

    async revokeToken(tokenId: string, signal?: AbortSignal): Promise<RevokeTokenResponse> {
      const res = await this.revokeKey(tokenId, signal);
      return {
        token_id: res.key_id,
        key_id: res.key_id,
        revoked: res.revoked,
      };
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

    async unquarantineAgent(
      agentId: string,
      signal?: AbortSignal,
    ): Promise<QuarantineResponse> {
      return requestJson<QuarantineResponse>({
        method: "DELETE",
        apiPath: `agent/${encodeURIComponent(agentId)}/quarantine`,
        auth: true,
        signal,
      });
    },

    async resetAgentRisk(agentId: string, signal?: AbortSignal): Promise<ResetRiskResponse> {
      const raw = await requestJson<Record<string, unknown>>({
        method: "POST",
        apiPath: `agent/${encodeURIComponent(agentId)}/risk/reset`,
        auth: true,
        signal,
      });
      return {
        agent_id: typeof raw.agent_id === "string" ? raw.agent_id : agentId,
        previous_risk: typeof raw.previous_risk === "number" ? raw.previous_risk : 0,
        risk: typeof raw.risk === "number" ? raw.risk : 0,
        quarantined: Boolean(raw.quarantined),
        ...(typeof raw.reset === "boolean" ? { reset: raw.reset } : {}),
      };
    },

    async closeTask(taskId: string, signal?: AbortSignal): Promise<CloseTaskResponse> {
      return requestJson<CloseTaskResponse>({
        method: "POST",
        apiPath: `task/${encodeURIComponent(taskId)}/close`,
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
      if (req.action && req.action.trim().length > 0) {
        body.action = req.action.trim();
      }
      if (req.workspaceId && req.workspaceId.trim().length > 0) {
        body.workspace_id = req.workspaceId.trim();
      }
      if (req.objectVersion !== undefined) {
        body.object_version = req.objectVersion;
      }
      const normalizeApproval = (raw: Record<string, unknown>): IssueApprovalResponse => {
        const approval =
          typeof raw.release_approval === "string" && raw.release_approval.length > 0
            ? raw.release_approval
            : typeof raw.approval_token === "string"
              ? raw.approval_token
              : "";
        return {
          release_approval: approval,
          approval_token:
            typeof raw.approval_token === "string" && raw.approval_token.length > 0
              ? raw.approval_token
              : approval,
          nonce: typeof raw.nonce === "string" ? raw.nonce : "",
          expires_at_ns: typeof raw.expires_at_ns === "number" ? raw.expires_at_ns : 0,
          ...(typeof raw.action === "string" ? { action: raw.action } : {}),
          ...(typeof raw.workspace_id === "string" ? { workspace_id: raw.workspace_id } : {}),
          ...(typeof raw.object_version === "number"
            ? { object_version: raw.object_version }
            : {}),
        };
      };
      try {
        const raw = await requestJson<Record<string, unknown>>({
          method: "POST",
          apiPath: "approvals",
          body,
          auth: true,
          signal,
        });
        return normalizeApproval(raw);
      } catch (err) {
        if (err instanceof GrimselApiError && err.status === 404) {
          const raw = await requestJson<Record<string, unknown>>({
            method: "POST",
            apiPath: "taint/approval",
            body,
            auth: true,
            signal,
          });
          return normalizeApproval(raw);
        }
        throw err;
      }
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
