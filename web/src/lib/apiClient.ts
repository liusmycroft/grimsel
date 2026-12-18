import { streamSse, streamSseWithReconnect } from './sse';
import { isSameEffectiveOrigin, validateHttpUrl } from './urlValidation';
import { normalizeDecision } from './format';
import { defaultMockBackend, MockGrimselBackend } from '../mock/mockBackend';
import {
  GrimselApiError,
  type AgentAsset,
  type AgentKeyInfo,
  type AgentRegistryEntry,
  type AgentRestriction,
  type AgentRestrictionSource,
  type AgentRolesResponse,
  type AnalyzerHealthResponse,
  type AnalyzerJobStatus,
  type ApiErrorEnvelope,
  type AuditDecisionsQuery,
  type AuditDecisionsResponse,
  type AuditLaggedPayload,
  type AuditTaintsInfo,
  type CloseTaskResponse,
  type CompletionsLaggedPayload,
  type CompletionsQuery,
  type CompletionsResponse,
  type ConnectionConfig,
  type CreateKeyRequest,
  type CreateKeyResponse,
  type DboxHealthResponse,
  type DecisionAuditRecord,
  type DeclassifyRequest,
  type DeclassifyResponse,
  type DeletePolicyDocumentResponse,
  type DeleteRegistryItemResponse,
  type DeleteResourceGroupResponse,
  type DeleteRoleResponse,
  type EndorseRequest,
  type EndorseResponse,
  type ExplainPolicyResponse,
  type FileCompletionRecord,
  type FindingLifecycleStatus,
  type GetPoliciesResponse,
  type GetRegistryResponse,
  type GroupSummary,
  type IssueApprovalRequest,
  type IssueApprovalResponse,
  type IssueDelegationRequest,
  type IssueDelegationResponse,
  type KeyLifecycleStatus,
  type ListPolicyDocumentsResponse,
  type ListResourceGroupsResponse,
  type ListRolesResponse,
  type OperationTraceResponse,
  type PatchCompletionStatusRequest,
  type PerimeterPreset,
  type PolicyDocumentDetail,
  type PolicyHistoryDetail,
  type PolicyHistorySummary,
  type PolicyRollbackRequest,
  type PolicyRollbackResponse,
  type PolicyValidateRequest,
  type PolicyValidateResponse,
  type PutPoliciesRequest,
  type PutPoliciesResponse,
  type PutPolicyDocumentResponse,
  type PutRegistryRequest,
  type PutRegistryResponse,
  type PutRegistryRoleResponse,
  type QuarantineResponse,
  type ResetRiskResponse,
  type ResourceGroup,
  type ResourceRegistryEntry,
  type RevokeKeyResponse,
  type RoleSummary,
  type SetAgentRolesRequest,
  type StoredFinding,
  type SubmitAnalyzerJobRequest,
  type SubmitAnalyzerJobResponse,
  type TaintStateResponse,
  type TogglePolicyDocumentRequest,
  type UpsertPolicyDocumentRequest,
  type UpsertRegistryAgentRequest,
  type UpsertRegistryResourceRequest,
  type UpsertRegistryRoleRequest,
  type UpsertResourceGroupRequest,
  type UpsertRoleRequest,
  type ValidatePolicyDocumentRequest,
  type VerificationBundleResponse,
} from '../types/api';

/**
 * Shared list decoder accepting both v1 bare JSON arrays and `{ items: T[] }` envelopes.
 */
export function decodeListEnvelope<T>(
  raw: T[] | { items?: T[] } | null | undefined,
): T[] {
  if (Array.isArray(raw)) {
    return raw;
  }
  if (raw && typeof raw === 'object' && Array.isArray(raw.items)) {
    return raw.items;
  }
  return [];
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

function normalizeAuditTaints(raw: unknown): AuditTaintsInfo | null {
  if (!raw || typeof raw !== 'object') return null;
  const t = raw as Record<string, unknown>;
  return {
    conf: Array.isArray(t.conf) ? t.conf.map(String) : [],
    integ: Array.isArray(t.integ) ? t.integ.map(String) : [],
    conf_classes: Array.isArray(t.conf_classes) ? t.conf_classes.map(String) : undefined,
    integ_classes: Array.isArray(t.integ_classes) ? t.integ_classes.map(String) : undefined,
    payload_conf: Array.isArray(t.payload_conf) ? t.payload_conf.map(String) : undefined,
    payload_integ: Array.isArray(t.payload_integ) ? t.payload_integ.map(String) : undefined,
    payload_conf_classes: Array.isArray(t.payload_conf_classes)
      ? t.payload_conf_classes.map(String)
      : undefined,
    payload_integ_classes: Array.isArray(t.payload_integ_classes)
      ? t.payload_integ_classes.map(String)
      : undefined,
    risk: Number(t.risk ?? 0),
  };
}

function normalizeAuditRecord(raw: Record<string, unknown>): DecisionAuditRecord {
  const dp = raw.determining_policies;
  const determiningPolicies: string[] = Array.isArray(dp)
    ? dp.map((item) =>
        typeof item === 'string'
          ? item
          : typeof item === 'object' && item !== null && 'id' in item
            ? String((item as { id: unknown }).id)
            : String(item),
      )
    : [];

  return {
    audit_id: Number(raw.audit_id ?? 0),
    ts_ns: Number(raw.ts_ns ?? 0),
    request_id: String(raw.request_id ?? ''),
    group_id: String(raw.group_id ?? raw.workspace_id ?? ''),
    agent_id: String(raw.agent_id ?? ''),
    action: String(raw.action ?? ''),
    input: (raw.input as Record<string, unknown>) ?? {},
    decision: normalizeDecision(String(raw.decision ?? 'deny')),
    determining_policies: determiningPolicies,
    errors: Array.isArray(raw.errors) ? raw.errors.map(String) : [],
    generation: Number(raw.generation ?? 0),
    policy_hash: String(raw.policy_hash ?? ''),
    model_hash: raw.model_hash ? String(raw.model_hash) : undefined,
    delegation: (raw.delegation as DecisionAuditRecord['delegation']) ?? null,
    taints: normalizeAuditTaints(raw.taints),
    roles: Array.isArray(raw.roles) ? raw.roles.map(String) : undefined,
    resource_tags: Array.isArray(raw.resource_tags) ? raw.resource_tags.map(String) : undefined,
  };
}

function normalizeRestrictions(raw: unknown): AgentRestriction[] {
  if (!Array.isArray(raw)) return [];
  const validSources = new Set<AgentRestrictionSource>(['admin', 'task_ttl', 'delegation_risk']);
  const out: AgentRestriction[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const src = String(obj.source ?? '') as AgentRestrictionSource;
    if (!validSources.has(src)) continue;
    out.push({
      source: src,
      reason: String(obj.reason ?? ''),
      scope: obj.scope !== undefined && obj.scope !== null ? String(obj.scope) : null,
      expires_at_ns:
        obj.expires_at_ns !== undefined && obj.expires_at_ns !== null
          ? Number(obj.expires_at_ns)
          : null,
    });
  }
  return out;
}

function normalizeAgent(raw: Record<string, unknown>): AgentAsset {
  const taintsObj = raw.taints as { conf?: string[]; integ?: string[] } | undefined;
  const conf = Array.isArray(taintsObj?.conf)
    ? taintsObj.conf
    : Array.isArray(raw.conf)
      ? (raw.conf as string[])
      : [];
  const integ = Array.isArray(taintsObj?.integ)
    ? taintsObj.integ
    : Array.isArray(raw.integ)
      ? (raw.integ as string[])
      : [];

  const groupId = String(raw.group_id ?? raw.workspace_id ?? '');
  const workspaceId = raw.workspace_id ? String(raw.workspace_id) : groupId;

  return {
    agent_id: String(raw.agent_id ?? ''),
    group_id: groupId,
    workspace_id: workspaceId,
    instance_id: raw.instance_id ? String(raw.instance_id) : null,
    mode: String(raw.mode ?? 'grimsel-box'),
    host: raw.host ? String(raw.host) : null,
    pid: raw.pid !== undefined && raw.pid !== null ? Number(raw.pid) : null,
    conversation_id: raw.conversation_id ? String(raw.conversation_id) : null,
    workload: raw.workload ? String(raw.workload) : null,
    status: String(raw.status).toLowerCase() === 'online' ? 'online' : 'offline',
    first_seen_ns: raw.first_seen_ns !== undefined ? Number(raw.first_seen_ns) : undefined,
    last_seen_ns: Number(raw.last_seen_ns ?? 0),
    policy_generation: Number(raw.policy_generation ?? 0),
    taints: { conf, integ },
    risk: Number(raw.risk ?? 0),
    quarantined: Boolean(raw.quarantined),
    restrictions: normalizeRestrictions(raw.restrictions),
    restrictions_present: Array.isArray(raw.restrictions),
    deny_count: Number(raw.deny_count ?? 0),
    labels: (raw.labels as Record<string, string>) ?? undefined,
    roles: Array.isArray(raw.roles) ? raw.roles.map(String) : [],
  };
}

function normalizeGroup(raw: Record<string, unknown>): GroupSummary {
  const used =
    raw.egress_budget_used_bytes !== undefined
      ? (raw.egress_budget_used_bytes as number | null)
      : raw.egress_bytes_used !== undefined
        ? Number(raw.egress_bytes_used)
        : null;
  const reserved =
    raw.egress_budget_reserved_bytes !== undefined
      ? (raw.egress_budget_reserved_bytes as number | null)
      : null;
  const max =
    raw.egress_budget_max_bytes !== undefined
      ? (raw.egress_budget_max_bytes as number | null)
      : raw.egress_bytes_limit !== undefined
        ? Number(raw.egress_bytes_limit)
        : null;

  return {
    group_id: String(raw.group_id ?? ''),
    active_agents: Number(raw.active_agents ?? 0),
    online_agents: Number(raw.online_agents ?? 0),
    retained_events: Number(raw.retained_events ?? 0),
    max_retained_events: Number(raw.max_retained_events ?? 0),
    retained_bytes: Number(raw.retained_bytes ?? 0),
    max_retained_bytes: Number(raw.max_retained_bytes ?? 0),
    egress_budget_used_bytes: used,
    egress_budget_reserved_bytes: reserved,
    egress_budget_max_bytes: max,
  };
}

function normalizeKey(raw: Record<string, unknown>): AgentKeyInfo {
  const revoked = Boolean(raw.revoked);
  const rawStatus = String(raw.status || '').toLowerCase();
  const expiresAt =
    raw.expires_at_ns !== undefined && raw.expires_at_ns !== null
      ? Number(raw.expires_at_ns)
      : null;

  let status: KeyLifecycleStatus;
  if (rawStatus === 'revoked' || revoked) {
    status = 'revoked';
  } else if (
    rawStatus === 'expired' ||
    (expiresAt !== null && expiresAt <= Date.now() * 1_000_000)
  ) {
    status = 'expired';
  } else {
    status = 'active';
  }

  const workspaceId = String(raw.workspace_id ?? raw.group_id ?? 'default');
  const requireDelegation =
    raw.require_delegation !== undefined
      ? Boolean(raw.require_delegation)
      : raw.ambient !== undefined
        ? !Boolean(raw.ambient)
        : false;

  return {
    key_id: String(raw.key_id ?? raw.token_id ?? ''),
    agent_id: String(raw.agent_id ?? ''),
    workspace_id: workspaceId,
    group_id: String(raw.group_id ?? workspaceId),
    require_delegation: requireDelegation,
    created_at_ns: raw.created_at_ns !== undefined ? Number(raw.created_at_ns) : undefined,
    expires_at_ns: expiresAt,
    revoked: status === 'revoked',
    status,
    note: raw.note ? String(raw.note) : null,
    roles: Array.isArray(raw.roles) ? raw.roles.map(String) : [],
  };
}

function normalizeCompletion(raw: Record<string, unknown>): FileCompletionRecord {
  return {
    completion_id: Number(raw.completion_id ?? 0),
    request_id: String(raw.request_id ?? ''),
    workspace_id: String(raw.workspace_id ?? ''),
    producer_id: String(raw.producer_id ?? ''),
    object_ref: String(raw.object_ref ?? ''),
    object_version: Number(raw.object_version ?? 0),
    path: String(raw.path ?? ''),
    content_sha256: String(raw.content_sha256 ?? ''),
    effective_conf: Array.isArray(raw.effective_conf) ? raw.effective_conf.map(String) : [],
    effective_integ: Array.isArray(raw.effective_integ) ? raw.effective_integ.map(String) : [],
    effective_conf_classes: Array.isArray(raw.effective_conf_classes)
      ? raw.effective_conf_classes.map(String)
      : [],
    effective_integ_classes: Array.isArray(raw.effective_integ_classes)
      ? raw.effective_integ_classes.map(String)
      : [],
    review_status: String(raw.review_status ?? 'Pending') as FileCompletionRecord['review_status'],
    review_reason: raw.review_reason ? String(raw.review_reason) : null,
    reviewer_id: raw.reviewer_id ? String(raw.reviewer_id) : null,
    model_hash: String(raw.model_hash ?? ''),
    created_at_ns: Number(raw.created_at_ns ?? 0),
    updated_at_ns: Number(raw.updated_at_ns ?? 0),
    ...(raw.updated_seq !== undefined && raw.updated_seq !== null
      ? { updated_seq: Number(raw.updated_seq) }
      : {}),
  };
}

export class GrimselApiClient {
  private config: ConnectionConfig;
  private mock: MockGrimselBackend;

  constructor(config: ConnectionConfig, mockBackend: MockGrimselBackend = defaultMockBackend) {
    this.config = { ...config };
    this.mock = mockBackend;
  }

  getConfig(): ConnectionConfig {
    return { ...this.config };
  }

  updateConfig(next: ConnectionConfig): void {
    this.config = { ...next };
  }

  isDboxMock(): boolean {
    return this.config.useMock;
  }

  isAnalyzerMock(): boolean {
    return this.config.useMock || this.config.analyzerFallbackMock;
  }

  getMockBackend(): MockGrimselBackend {
    return this.mock;
  }

  private resolveValidatedBase(base: 'dbox' | 'analyzer'): string {
    const raw = base === 'dbox' ? this.config.dboxBaseUrl : this.config.analyzerBaseUrl;
    const checked = validateHttpUrl(raw);
    if (!checked.valid) {
      throw new GrimselApiError(
        400,
        'INVALID_ENDPOINT_URL',
        checked.error || 'Invalid endpoint URL',
      );
    }
    return checked.normalized === '/' ? '' : checked.normalized;
  }

  /**
   * Computes Authorization header per target service.
   * Never leaks dbox-server Admin Key to a cross-origin analyzer-service.
   */
  private authHeaders(
    base: 'dbox' | 'analyzer',
    extra?: Record<string, string>,
  ): Record<string, string> {
    const headers: Record<string, string> = { ...extra };
    if (base === 'dbox') {
      if (this.config.adminToken.trim()) {
        headers.Authorization = `Bearer ${this.config.adminToken.trim()}`;
      }
      return headers;
    }

    const analyzerTok = (this.config.analyzerApiToken || '').trim();
    if (analyzerTok) {
      headers.Authorization = `Bearer ${analyzerTok}`;
    } else if (
      this.config.adminToken.trim() &&
      isSameEffectiveOrigin(this.config.dboxBaseUrl, this.config.analyzerBaseUrl)
    ) {
      headers.Authorization = `Bearer ${this.config.adminToken.trim()}`;
    }
    return headers;
  }

  private async requestJson<T>(
    base: 'dbox' | 'analyzer',
    path: string,
    init?: RequestInit,
    options?: { allow503Health?: boolean },
  ): Promise<T> {
    const baseUrl = this.resolveValidatedBase(base);
    const url = `${baseUrl}${path}`;
    const headers = this.authHeaders(base, {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    });

    const resp = await fetch(url, { ...init, headers });
    const text = await resp.text();
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (
      options?.allow503Health &&
      resp.status === 503 &&
      typeof parsed === 'object' &&
      parsed !== null &&
      'poisoned' in parsed
    ) {
      return parsed as T;
    }

    if (!resp.ok) {
      const envelope = parsed as Partial<ApiErrorEnvelope> | undefined;
      if (envelope?.error?.code) {
        throw new GrimselApiError(
          resp.status,
          envelope.error.code,
          envelope.error.message || resp.statusText,
          envelope.error.details,
        );
      }
      throw new GrimselApiError(
        resp.status,
        `HTTP_${resp.status}`,
        typeof parsed === 'string' && parsed ? parsed : resp.statusText || 'Request failed',
      );
    }

    return parsed as T;
  }

  private async patchJson<T>(base: 'dbox' | 'analyzer', path: string, body: unknown): Promise<T> {
    return this.requestJson<T>(base, path, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  }

  private normalizeValidateResponse(raw: PolicyValidateResponse): PolicyValidateResponse {
    if (raw.replay_diff?.samples) {
      raw.replay_diff.samples = raw.replay_diff.samples.map((s) => ({
        ...s,
        old_decision: normalizeDecision(s.old_decision),
        new_decision: normalizeDecision(s.new_decision),
      }));
    }
    return raw;
  }

  // ---------- Unified Registry & Verification Bundle API ----------

  async getVerificationBundle(): Promise<VerificationBundleResponse> {
    if (this.isDboxMock()) return this.mock.getVerificationBundle();
    return this.requestJson<VerificationBundleResponse>('dbox', '/verification/bundle');
  }

  async getRegistry(): Promise<GetRegistryResponse> {
    if (this.isDboxMock()) return this.mock.getRegistry();
    return this.requestJson<GetRegistryResponse>('dbox', '/registry');
  }

  async putRegistry(req: PutRegistryRequest): Promise<PutRegistryResponse> {
    if (this.isDboxMock()) return this.mock.putRegistry(req);
    return this.requestJson<PutRegistryResponse>('dbox', '/registry', {
      method: 'PUT',
      body: JSON.stringify(req),
    });
  }

  async listRegistryAgents(): Promise<AgentRegistryEntry[]> {
    if (this.isDboxMock()) return this.mock.listRegistryAgents();
    const raw = await this.requestJson<
      AgentRegistryEntry[] | { items?: AgentRegistryEntry[] }
    >('dbox', '/registry/agents');
    return decodeListEnvelope(raw);
  }

  async createRegistryAgent(req: UpsertRegistryAgentRequest): Promise<PutRegistryResponse> {
    if (this.isDboxMock()) return this.mock.upsertRegistryAgent(null, req);
    return this.requestJson<PutRegistryResponse>('dbox', '/registry/agents', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async upsertRegistryAgent(
    id: string,
    req: UpsertRegistryAgentRequest,
  ): Promise<PutRegistryResponse> {
    if (this.isDboxMock()) return this.mock.upsertRegistryAgent(id, req);
    return this.requestJson<PutRegistryResponse>(
      'dbox',
      `/registry/agents/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async deleteRegistryAgent(id: string): Promise<DeleteRegistryItemResponse> {
    if (this.isDboxMock()) return this.mock.deleteRegistryAgent(id);
    return this.requestJson<DeleteRegistryItemResponse>(
      'dbox',
      `/registry/agents/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  }

  async listRegistryResources(): Promise<ResourceRegistryEntry[]> {
    if (this.isDboxMock()) return this.mock.listRegistryResources();
    const raw = await this.requestJson<
      ResourceRegistryEntry[] | { items?: ResourceRegistryEntry[] }
    >('dbox', '/registry/resources');
    return decodeListEnvelope(raw);
  }

  async createRegistryResource(req: UpsertRegistryResourceRequest): Promise<PutRegistryResponse> {
    if (this.isDboxMock()) return this.mock.upsertRegistryResource(null, req);
    return this.requestJson<PutRegistryResponse>('dbox', '/registry/resources', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async upsertRegistryResource(
    id: string,
    req: UpsertRegistryResourceRequest,
  ): Promise<PutRegistryResponse> {
    if (this.isDboxMock()) return this.mock.upsertRegistryResource(id, req);
    return this.requestJson<PutRegistryResponse>(
      'dbox',
      `/registry/resources/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async deleteRegistryResource(id: string): Promise<DeleteRegistryItemResponse> {
    if (this.isDboxMock()) return this.mock.deleteRegistryResource(id);
    return this.requestJson<DeleteRegistryItemResponse>(
      'dbox',
      `/registry/resources/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  }

  async listRegistryRoles(): Promise<ListRolesResponse> {
    if (this.isDboxMock()) return this.mock.listRegistryRoles();
    return this.requestJson<ListRolesResponse>('dbox', '/registry/roles');
  }

  async upsertRegistryRole(
    id: string,
    req: UpsertRegistryRoleRequest,
  ): Promise<PutRegistryRoleResponse> {
    if (this.isDboxMock()) return this.mock.upsertRegistryRole(id, req);
    return this.requestJson<PutRegistryRoleResponse>(
      'dbox',
      `/registry/roles/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async deleteRegistryRole(id: string): Promise<DeleteRegistryItemResponse> {
    if (this.isDboxMock()) return this.mock.deleteRegistryRole(id);
    return this.requestJson<DeleteRegistryItemResponse>(
      'dbox',
      `/registry/roles/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  }

  async rollbackRegistry(req: PolicyRollbackRequest): Promise<PolicyRollbackResponse> {
    if (this.isDboxMock()) return this.mock.rollbackRegistry(req);
    return this.requestJson<PolicyRollbackResponse>('dbox', '/registry/rollback', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  // ---------- dbox-server Health & Policies API ----------

  async getDboxHealth(): Promise<DboxHealthResponse> {
    if (this.isDboxMock()) return this.mock.getDboxHealth();
    return this.requestJson<DboxHealthResponse>('dbox', '/health', undefined, {
      allow503Health: true,
    });
  }

  async getPolicies(): Promise<GetPoliciesResponse> {
    if (this.isDboxMock()) return this.mock.getPolicies();
    return this.requestJson<GetPoliciesResponse>('dbox', '/policies');
  }

  async putPolicies(req: PutPoliciesRequest): Promise<PutPoliciesResponse> {
    if (this.isDboxMock()) return this.mock.putPolicies(req);
    return this.requestJson<PutPoliciesResponse>('dbox', '/policies', {
      method: 'PUT',
      body: JSON.stringify(req),
    });
  }

  async validatePolicies(req: PolicyValidateRequest): Promise<PolicyValidateResponse> {
    if (this.isDboxMock()) return this.mock.validatePolicies(req);
    const raw = await this.requestJson<PolicyValidateResponse>('dbox', '/policies/validate', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return this.normalizeValidateResponse(raw);
  }

  async listPolicyDocuments(): Promise<ListPolicyDocumentsResponse> {
    if (this.isDboxMock()) return this.mock.listPolicyDocuments();
    return this.requestJson<ListPolicyDocumentsResponse>('dbox', '/policies/documents');
  }

  async getPolicyDocument(docId: string): Promise<PolicyDocumentDetail> {
    if (this.isDboxMock()) return this.mock.getPolicyDocument(docId);
    return this.requestJson<PolicyDocumentDetail>(
      'dbox',
      `/policies/documents/${encodeURIComponent(docId)}`,
    );
  }

  async upsertPolicyDocument(
    docId: string,
    req: UpsertPolicyDocumentRequest,
  ): Promise<PutPolicyDocumentResponse> {
    if (this.isDboxMock()) return this.mock.upsertPolicyDocument(docId, req);
    return this.requestJson<PutPolicyDocumentResponse>(
      'dbox',
      `/policies/documents/${encodeURIComponent(docId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async togglePolicyDocument(
    docId: string,
    req: TogglePolicyDocumentRequest,
  ): Promise<PutPolicyDocumentResponse> {
    if (this.isDboxMock()) return this.mock.togglePolicyDocument(docId, req);
    return this.patchJson<PutPolicyDocumentResponse>(
      'dbox',
      `/policies/documents/${encodeURIComponent(docId)}/enabled`,
      req,
    );
  }

  async deletePolicyDocument(
    docId: string,
    params?: { expected_generation?: number; author?: string; comment?: string },
  ): Promise<DeletePolicyDocumentResponse> {
    if (this.isDboxMock()) return this.mock.deletePolicyDocument(docId, params);
    const qs = buildQuery({
      expected_generation: params?.expected_generation,
      author: params?.author,
      comment: params?.comment,
    });
    return this.requestJson<DeletePolicyDocumentResponse>(
      'dbox',
      `/policies/documents/${encodeURIComponent(docId)}${qs}`,
      { method: 'DELETE' },
    );
  }

  async validatePolicyDocument(
    req: ValidatePolicyDocumentRequest,
  ): Promise<PolicyValidateResponse> {
    if (this.isDboxMock()) return this.mock.validatePolicyDocument(req);
    const raw = await this.requestJson<PolicyValidateResponse>(
      'dbox',
      '/policies/documents/validate',
      {
        method: 'POST',
        body: JSON.stringify(req),
      },
    );
    return this.normalizeValidateResponse(raw);
  }

  async listRoles(): Promise<ListRolesResponse> {
    if (this.isDboxMock()) return this.mock.listRoles();
    return this.requestJson<ListRolesResponse>('dbox', '/roles');
  }

  async upsertRole(roleId: string, req: UpsertRoleRequest): Promise<RoleSummary> {
    if (this.isDboxMock()) return this.mock.upsertRole(roleId, req);
    return this.requestJson<RoleSummary>('dbox', `/roles/${encodeURIComponent(roleId)}`, {
      method: 'PUT',
      body: JSON.stringify(req),
    });
  }

  async deleteRole(roleId: string): Promise<DeleteRoleResponse> {
    if (this.isDboxMock()) return this.mock.deleteRole(roleId);
    return this.requestJson<DeleteRoleResponse>('dbox', `/roles/${encodeURIComponent(roleId)}`, {
      method: 'DELETE',
    });
  }

  async getAgentRoles(agentId: string): Promise<AgentRolesResponse> {
    if (this.isDboxMock()) return this.mock.getAgentRoles(agentId);
    return this.requestJson<AgentRolesResponse>(
      'dbox',
      `/agents/${encodeURIComponent(agentId)}/roles`,
    );
  }

  async setAgentRoles(agentId: string, req: SetAgentRolesRequest): Promise<AgentRolesResponse> {
    if (this.isDboxMock()) return this.mock.setAgentRoles(agentId, req);
    return this.requestJson<AgentRolesResponse>(
      'dbox',
      `/agents/${encodeURIComponent(agentId)}/roles`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async listResourceGroups(): Promise<ListResourceGroupsResponse> {
    if (this.isDboxMock()) return this.mock.listResourceGroups();
    return this.requestJson<ListResourceGroupsResponse>('dbox', '/resources/groups');
  }

  async getResourceGroup(groupId: string): Promise<ResourceGroup> {
    if (this.isDboxMock()) return this.mock.getResourceGroup(groupId);
    return this.requestJson<ResourceGroup>(
      'dbox',
      `/resources/groups/${encodeURIComponent(groupId)}`,
    );
  }

  async upsertResourceGroup(
    groupId: string,
    req: UpsertResourceGroupRequest,
  ): Promise<ResourceGroup> {
    if (this.isDboxMock()) return this.mock.upsertResourceGroup(groupId, req);
    return this.requestJson<ResourceGroup>(
      'dbox',
      `/resources/groups/${encodeURIComponent(groupId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(req),
      },
    );
  }

  async deleteResourceGroup(groupId: string): Promise<DeleteResourceGroupResponse> {
    if (this.isDboxMock()) return this.mock.deleteResourceGroup(groupId);
    return this.requestJson<DeleteResourceGroupResponse>(
      'dbox',
      `/resources/groups/${encodeURIComponent(groupId)}`,
      { method: 'DELETE' },
    );
  }

  async getPolicyHistory(): Promise<PolicyHistorySummary[]> {
    if (this.isDboxMock()) return this.mock.getPolicyHistory();
    const raw = await this.requestJson<
      PolicyHistorySummary[] | { items?: PolicyHistorySummary[]; history?: PolicyHistorySummary[] }
    >('dbox', '/policies/history');
    if (Array.isArray(raw)) return raw;
    return raw.items ?? raw.history ?? [];
  }

  async getPolicyHistoryDetail(generation: number): Promise<PolicyHistoryDetail> {
    if (this.isDboxMock()) return this.mock.getPolicyHistoryDetail(generation);
    return this.requestJson<PolicyHistoryDetail>('dbox', `/policies/history/${generation}`);
  }

  async rollbackPolicies(req: PolicyRollbackRequest): Promise<PolicyRollbackResponse> {
    if (this.isDboxMock()) return this.mock.rollbackPolicies(req);
    return this.requestJson<PolicyRollbackResponse>('dbox', '/policies/rollback', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  // ---------- Agents & Structured Runtime Controls ----------

  async listAgents(query?: { group_id?: string; status?: string }): Promise<AgentAsset[]> {
    if (this.isDboxMock()) return this.mock.listAgents(query);
    const qs = buildQuery({ group_id: query?.group_id, status: query?.status });
    const raw = await this.requestJson<
      Record<string, unknown>[] | { agents?: Record<string, unknown>[]; items?: Record<string, unknown>[] }
    >('dbox', `/agents${qs}`);
    const list = Array.isArray(raw) ? raw : (raw.agents ?? raw.items ?? []);
    return list.map(normalizeAgent);
  }

  async listGroups(): Promise<GroupSummary[]> {
    if (this.isDboxMock()) return this.mock.listGroups();
    const raw = await this.requestJson<
      Record<string, unknown>[] | { groups?: Record<string, unknown>[]; items?: Record<string, unknown>[] }
    >('dbox', '/groups');
    const list = Array.isArray(raw) ? raw : (raw.groups ?? raw.items ?? []);
    return list.map(normalizeGroup);
  }

  async quarantineAgent(agentId: string, reason: string): Promise<QuarantineResponse> {
    if (this.isDboxMock()) return this.mock.quarantineAgent(agentId, reason);
    return this.requestJson<QuarantineResponse>(
      'dbox',
      `/agent/${encodeURIComponent(agentId)}/quarantine`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      },
    );
  }

  async unquarantineAgent(agentId: string): Promise<QuarantineResponse> {
    if (this.isDboxMock()) return this.mock.unquarantineAgent(agentId);
    return this.requestJson<QuarantineResponse>(
      'dbox',
      `/agent/${encodeURIComponent(agentId)}/quarantine`,
      {
        method: 'DELETE',
      },
    );
  }

  async resetAgentRisk(agentId: string): Promise<ResetRiskResponse> {
    if (this.isDboxMock()) return this.mock.resetAgentRisk(agentId);
    const raw = await this.requestJson<Record<string, unknown>>(
      'dbox',
      `/agent/${encodeURIComponent(agentId)}/risk/reset`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      },
    );
    return {
      agent_id: String(raw.agent_id ?? agentId),
      previous_risk: Number(raw.previous_risk ?? 0),
      risk: Number(raw.risk ?? 0),
      quarantined: Boolean(raw.quarantined),
    };
  }

  async closeTask(taskId: string): Promise<CloseTaskResponse> {
    if (this.isDboxMock()) return this.mock.closeTask(taskId);
    return this.requestJson<CloseTaskResponse>(
      'dbox',
      `/task/${encodeURIComponent(taskId)}/close`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      },
    );
  }

  // ---------- Agent Keys, Delegation Permits & Release Approvals ----------

  async listKeys(): Promise<AgentKeyInfo[]> {
    if (this.isDboxMock()) return this.mock.listKeys();
    const raw = await this.requestJson<
      Record<string, unknown>[] | { keys?: Record<string, unknown>[]; items?: Record<string, unknown>[] }
    >('dbox', '/keys');
    const list = Array.isArray(raw) ? raw : (raw.keys ?? raw.items ?? []);
    return list.map(normalizeKey);
  }

  async createKey(req: CreateKeyRequest): Promise<CreateKeyResponse> {
    if (this.isDboxMock()) return this.mock.createKey(req);
    const payload: Record<string, unknown> = {
      agent_id: req.agent_id,
      workspace_id: req.workspace_id,
      require_delegation: Boolean(req.require_delegation),
    };
    if (req.ttl_secs !== undefined && req.ttl_secs !== null) {
      payload.ttl_secs = req.ttl_secs;
    }
    if (req.note) {
      payload.note = req.note;
    }
    if (req.roles && req.roles.length > 0) {
      payload.roles = req.roles;
    }
    return this.requestJson<CreateKeyResponse>('dbox', '/keys', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async revokeKey(keyId: string): Promise<RevokeKeyResponse> {
    if (this.isDboxMock()) return this.mock.revokeKey(keyId);
    return this.requestJson<RevokeKeyResponse>('dbox', `/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    });
  }

  async issueDelegationPermit(req: IssueDelegationRequest): Promise<IssueDelegationResponse> {
    if (this.isDboxMock()) return this.mock.issueDelegationPermit(req);
    const raw = await this.requestJson<Record<string, unknown>>('dbox', '/delegate/root', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return {
      delegation_permit: String(raw.delegation_permit ?? raw.token ?? ''),
      task_id: String(raw.task_id ?? req.task_id),
      nonce: String(raw.nonce ?? ''),
      expires_at_ns: Number(raw.expires_at_ns ?? 0),
    };
  }

  async issueReleaseApproval(req: IssueApprovalRequest): Promise<IssueApprovalResponse> {
    if (this.isDboxMock()) return this.mock.issueReleaseApproval(req);
    const raw = await this.requestJson<Record<string, unknown>>('dbox', '/approvals', {
      method: 'POST',
      body: JSON.stringify(req),
    });
    return {
      release_approval: String(raw.release_approval ?? raw.approval_token ?? ''),
      nonce: String(raw.nonce ?? ''),
      expires_at_ns: Number(raw.expires_at_ns ?? 0),
      action: raw.action ? String(raw.action) : null,
      workspace_id: raw.workspace_id ? String(raw.workspace_id) : null,
      object_version:
        raw.object_version !== undefined && raw.object_version !== null
          ? Number(raw.object_version)
          : null,
    };
  }

  async declassifyObject(req: DeclassifyRequest): Promise<DeclassifyResponse> {
    if (this.isDboxMock()) return this.mock.declassifyObject(req);
    return this.requestJson<DeclassifyResponse>('dbox', '/taint/declassify', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async endorseObject(req: EndorseRequest): Promise<EndorseResponse> {
    if (this.isDboxMock()) return this.mock.endorseObject(req);
    return this.requestJson<EndorseResponse>('dbox', '/taint/endorse', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  // ---------- Operations & File Completions ----------

  async listCompletions(query?: CompletionsQuery): Promise<CompletionsResponse> {
    if (this.isDboxMock()) return this.mock.listCompletions(query);
    const qs = buildQuery({
      workspace_id: query?.workspace_id,
      since_id: query?.since_id,
      since_seq: query?.since_seq,
      status: query?.status || undefined,
      limit: query?.limit,
    });
    const raw = await this.requestJson<{
      completions?: Record<string, unknown>[];
      latest_completion_id?: number;
      latest_updated_seq?: number;
      ready_count?: number;
    }>('dbox', `/operations/completions${qs}`);
    return {
      completions: (raw.completions ?? []).map(normalizeCompletion),
      latest_completion_id: Number(raw.latest_completion_id ?? 0),
      ...(raw.latest_updated_seq !== undefined
        ? { latest_updated_seq: Number(raw.latest_updated_seq) }
        : {}),
      ...(raw.ready_count !== undefined && raw.ready_count !== null
        ? { ready_count: Number(raw.ready_count) }
        : {}),
    };
  }

  subscribeCompletionsStream(
    query: {
      workspace_id?: string;
      since_id?: number;
      since_seq?: number;
      getLastEventId?: () => string | undefined;
    },
    callbacks: {
      onCompletion: (rec: FileCompletionRecord) => void;
      onLagged?: (payload?: CompletionsLaggedPayload) => void;
      onOpen?: () => void;
      onClose?: () => void;
      onError?: (err: Error) => void;
    },
    signal: AbortSignal,
  ): void {
    if (this.isDboxMock()) {
      callbacks.onOpen?.();
      this.mock.subscribeCompletionsStream(query, callbacks.onCompletion, signal);
      signal.addEventListener('abort', () => callbacks.onClose?.(), { once: true });
      return;
    }
    let baseUrl: string;
    try {
      baseUrl = this.resolveValidatedBase('dbox');
    } catch (err) {
      callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    const qs = buildQuery({
      workspace_id: query.workspace_id,
      since_id: query.since_id,
      since_seq: query.since_seq,
    });
    const url = `${baseUrl}/operations/completions/stream${qs}`;
    void streamSseWithReconnect({
      url,
      headers: this.authHeaders('dbox'),
      signal,
      getLastEventId: query.getLastEventId,
      onOpen: callbacks.onOpen,
      onClose: callbacks.onClose,
      onError: callbacks.onError,
      onEvent: (evt) => {
        if (evt.event === 'lagged') {
          let payload: CompletionsLaggedPayload | undefined;
          try {
            const raw = JSON.parse(evt.data) as Record<string, unknown>;
            payload = {
              skipped: Number(raw.skipped ?? 0),
              latest_completion_id: Number(raw.latest_completion_id ?? 0),
              ...(raw.resync_required !== undefined
                ? { resync_required: Boolean(raw.resync_required) }
                : {}),
              ...(raw.last_updated_seq !== undefined
                ? { last_updated_seq: Number(raw.last_updated_seq) }
                : {}),
            };
          } catch {
            // ignore
          }
          callbacks.onLagged?.(payload);
          return;
        }
        if (evt.event !== 'completion' && evt.event !== 'message') return;
        try {
          const parsed = JSON.parse(evt.data) as Record<string, unknown>;
          callbacks.onCompletion(normalizeCompletion(parsed));
        } catch {
          // ignore keepalive / non-JSON frame
        }
      },
    });
  }

  async patchCompletionStatus(
    completionId: number,
    req: PatchCompletionStatusRequest,
  ): Promise<FileCompletionRecord> {
    if (this.isDboxMock()) return this.mock.patchCompletionStatus(completionId, req);
    const raw = await this.patchJson<Record<string, unknown>>(
      'dbox',
      `/operations/completions/${completionId}/status`,
      req,
    );
    return normalizeCompletion(raw);
  }

  async getOperationTrace(requestId: string): Promise<OperationTraceResponse> {
    if (this.isDboxMock()) return this.mock.getOperationTrace(requestId);
    const raw = await this.requestJson<Record<string, unknown>>(
      'dbox',
      `/operations/${encodeURIComponent(requestId)}`,
    );
    return {
      request_id: String(raw.request_id ?? requestId),
      state: String(raw.state ?? 'Requested') as OperationTraceResponse['state'],
      workspace_id: raw.workspace_id ? String(raw.workspace_id) : null,
      agent_id: raw.agent_id ? String(raw.agent_id) : null,
      action: raw.action ? String(raw.action) : null,
      model_hash: raw.model_hash ? String(raw.model_hash) : null,
      decision: raw.decision
        ? normalizeAuditRecord(raw.decision as Record<string, unknown>)
        : null,
      events: Array.isArray(raw.events) ? (raw.events as OperationTraceResponse['events']) : [],
      completions: Array.isArray(raw.completions)
        ? (raw.completions as Record<string, unknown>[]).map(normalizeCompletion)
        : [],
      release_audits: Array.isArray(raw.release_audits)
        ? (raw.release_audits as OperationTraceResponse['release_audits'])
        : [],
    };
  }

  // ---------- Decision Audit & Taint ----------

  async queryAuditDecisions(query: AuditDecisionsQuery): Promise<AuditDecisionsResponse> {
    if (this.isDboxMock()) return this.mock.queryAuditDecisions(query);
    const qs = buildQuery({
      decision: query.decision || undefined,
      group_id: query.group_id,
      agent_id: query.agent_id,
      action: query.action,
      policy_id: query.policy_id,
      since_ts_ns: query.since_ts_ns,
      until_ts_ns: query.until_ts_ns,
      cursor: query.cursor,
      limit: query.limit,
    });
    const raw = await this.requestJson<{
      items?: Record<string, unknown>[];
      next_cursor?: number | null;
      total_matched?: number;
    }>('dbox', `/audit/decisions${qs}`);
    return {
      items: (raw.items ?? []).map(normalizeAuditRecord),
      next_cursor: raw.next_cursor ?? null,
      total_matched: raw.total_matched,
    };
  }

  subscribeAuditStream(
    query: {
      decision?: 'allow' | 'deny' | '';
      group_id?: string;
      agent_id?: string;
      initialLastEventId?: string;
      getLastEventId?: () => string | undefined;
    },
    callbacks: {
      onDecision: (rec: DecisionAuditRecord) => void;
      onLagged?: (payload?: AuditLaggedPayload, rawData?: string) => void;
      onOpen?: () => void;
      onClose?: () => void;
      onError?: (err: Error) => void;
    },
    signal: AbortSignal,
  ): void {
    if (this.isDboxMock()) {
      callbacks.onOpen?.();
      this.mock.subscribeAuditStream(query, callbacks.onDecision, signal);
      signal.addEventListener('abort', () => callbacks.onClose?.(), { once: true });
      return;
    }
    let baseUrl: string;
    try {
      baseUrl = this.resolveValidatedBase('dbox');
    } catch (err) {
      callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    const qs = buildQuery({
      decision: query.decision || undefined,
      group_id: query.group_id,
      agent_id: query.agent_id,
    });
    const url = `${baseUrl}/audit/stream${qs}`;
    void streamSseWithReconnect({
      url,
      headers: this.authHeaders('dbox'),
      signal,
      initialLastEventId: query.initialLastEventId,
      getLastEventId: query.getLastEventId,
      onOpen: callbacks.onOpen,
      onClose: callbacks.onClose,
      onError: callbacks.onError,
      onEvent: (evt) => {
        if (evt.event === 'lagged') {
          let parsedPayload: AuditLaggedPayload | undefined;
          try {
            const raw = JSON.parse(evt.data) as Record<string, unknown>;
            parsedPayload = {
              skipped: Number(raw.skipped ?? 0),
              resync_required: Boolean(raw.resync_required ?? true),
              last_audit_id: Number(raw.last_audit_id ?? 0),
            };
          } catch {
            // keep undefined and pass rawData
          }
          callbacks.onLagged?.(parsedPayload, evt.data);
          return;
        }
        if (evt.event !== 'decision' && evt.event !== 'message') return;
        try {
          const parsed = JSON.parse(evt.data) as Record<string, unknown>;
          callbacks.onDecision(normalizeAuditRecord(parsed));
        } catch {
          // ignore keepalive / non-JSON frame
        }
      },
    });
  }

  async getTaintState(query?: {
    agent_id?: string;
    task_id?: string;
  }): Promise<TaintStateResponse> {
    if (this.isDboxMock()) return this.mock.getTaintState(query);
    const qs = buildQuery({ agent_id: query?.agent_id, task_id: query?.task_id });
    return this.requestJson<TaintStateResponse>('dbox', `/taint/state${qs}`);
  }

  // ---------- analyzer-service API ----------

  async getAnalyzerHealth(): Promise<AnalyzerHealthResponse> {
    if (this.isAnalyzerMock()) return this.mock.getAnalyzerHealth();
    return this.requestJson<AnalyzerHealthResponse>('analyzer', '/health');
  }

  async getPresets(): Promise<PerimeterPreset[]> {
    if (this.isAnalyzerMock()) return this.mock.getPresets();
    const raw = await this.requestJson<PerimeterPreset[] | { presets?: PerimeterPreset[] }>(
      'analyzer',
      '/presets',
    );
    if (Array.isArray(raw)) return raw;
    return raw.presets ?? [];
  }

  async explainPolicy(req: {
    policy: string;
    schema?: string;
    event_schema?: string;
  }): Promise<ExplainPolicyResponse> {
    if (this.isAnalyzerMock()) return this.mock.explainPolicy(req.policy);
    return this.requestJson<ExplainPolicyResponse>('analyzer', '/explain', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async submitAnalyzerJob(req: SubmitAnalyzerJobRequest): Promise<SubmitAnalyzerJobResponse> {
    if (this.isAnalyzerMock()) return this.mock.submitAnalyzerJob(req);
    return this.requestJson<SubmitAnalyzerJobResponse>('analyzer', '/jobs', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async getAnalyzerJob<TResult = unknown>(jobId: string): Promise<AnalyzerJobStatus<TResult>> {
    if (this.isAnalyzerMock()) {
      return this.mock.getAnalyzerJob(jobId) as AnalyzerJobStatus<TResult>;
    }
    return this.requestJson<AnalyzerJobStatus<TResult>>(
      'analyzer',
      `/jobs/${encodeURIComponent(jobId)}`,
    );
  }

  async cancelAnalyzerJob(jobId: string): Promise<void> {
    if (this.isAnalyzerMock()) {
      this.mock.cancelAnalyzerJob(jobId);
      return;
    }
    await this.requestJson('analyzer', `/jobs/${encodeURIComponent(jobId)}`, {
      method: 'DELETE',
    });
  }

  subscribeJobStream<TResult = unknown>(
    jobId: string,
    callbacks: {
      onUpdate: (status: AnalyzerJobStatus<TResult>) => void;
      onDone: (status: AnalyzerJobStatus<TResult>) => void;
      onError?: (err: Error) => void;
    },
    signal: AbortSignal,
  ): void {
    if (this.isAnalyzerMock()) {
      this.mock.subscribeJobStream(
        jobId,
        (evt) => {
          const typed = evt.data as AnalyzerJobStatus<TResult>;
          if (evt.event === 'done') {
            callbacks.onDone(typed);
          } else {
            callbacks.onUpdate(typed);
          }
        },
        signal,
      );
      return;
    }

    let baseUrl: string;
    try {
      baseUrl = this.resolveValidatedBase('analyzer');
    } catch (err) {
      callbacks.onError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }

    const url = `${baseUrl}/jobs/${encodeURIComponent(jobId)}/stream`;
    let terminalSeen = false;
    const pollFallback = async (err?: Error) => {
      if (terminalSeen || signal.aborted) return;
      try {
        const latest = await this.getAnalyzerJob<TResult>(jobId);
        if (
          latest.status === 'succeeded' ||
          latest.status === 'failed' ||
          latest.status === 'cancelled'
        ) {
          terminalSeen = true;
          callbacks.onDone(latest);
          return;
        }
      } catch {
        // fall through to error
      }
      if (err) callbacks.onError?.(err);
    };

    void streamSse({
      url,
      headers: this.authHeaders('analyzer'),
      signal,
      onClose: () => {
        void pollFallback();
      },
      onError: (err) => {
        void pollFallback(err);
      },
      onEvent: (evt) => {
        try {
          const payload = JSON.parse(evt.data) as AnalyzerJobStatus<TResult>;
          if (
            evt.event === 'done' ||
            payload.status === 'succeeded' ||
            payload.status === 'failed' ||
            payload.status === 'cancelled'
          ) {
            terminalSeen = true;
            callbacks.onDone(payload);
          } else {
            callbacks.onUpdate(payload);
          }
        } catch {
          // ignore malformed keepalive
        }
      },
    });
  }

  async listFindings(filter?: {
    status?: FindingLifecycleStatus | '';
    severity?: string;
    kind?: string;
  }): Promise<StoredFinding[]> {
    if (this.isAnalyzerMock()) return this.mock.listFindings(filter);
    const qs = buildQuery({
      status: filter?.status || undefined,
      severity: filter?.severity,
      kind: filter?.kind,
    });
    const raw = await this.requestJson<
      StoredFinding[] | { findings?: StoredFinding[]; items?: StoredFinding[] }
    >('analyzer', `/findings${qs}`);
    if (Array.isArray(raw)) return raw;
    return raw.findings ?? raw.items ?? [];
  }

  async patchFinding(
    findingHash: string,
    patch: { status: FindingLifecycleStatus; reason?: string; operator?: string },
  ): Promise<StoredFinding> {
    if (this.isAnalyzerMock()) return this.mock.patchFinding(findingHash, patch);
    return this.patchJson<StoredFinding>(
      'analyzer',
      `/findings/${encodeURIComponent(findingHash)}`,
      patch,
    );
  }
}
