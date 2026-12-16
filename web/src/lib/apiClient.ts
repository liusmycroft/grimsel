import { streamSse, streamSseWithReconnect } from './sse';
import { isSameEffectiveOrigin, validateHttpUrl } from './urlValidation';
import { normalizeDecision } from './format';
import { defaultMockBackend, MockGrimselBackend } from '../mock/mockBackend';
import {
  GrimselApiError,
  type AgentAsset,
  type AnalyzerJobStatus,
  type ApiErrorEnvelope,
  type AuditDecisionsQuery,
  type AuditDecisionsResponse,
  type AuditLaggedPayload,
  type ConnectionConfig,
  type CreateTokenRequest,
  type CreateTokenResponse,
  type DboxHealthResponse,
  type DecisionAuditRecord,
  type ExplainPolicyResponse,
  type FindingLifecycleStatus,
  type GetPoliciesResponse,
  type GroupSummary,
  type IssueApprovalRequest,
  type IssueApprovalResponse,
  type AnalyzerHealthResponse,
  type PerimeterPreset,
  type PolicyHistoryDetail,
  type PolicyHistorySummary,
  type PolicyRollbackRequest,
  type PolicyRollbackResponse,
  type PolicyValidateRequest,
  type PolicyValidateResponse,
  type PutPoliciesRequest,
  type PutPoliciesResponse,
  type QuarantineResponse,
  type ResetRiskResponse,
  type ScopedTokenInfo,
  type StoredFinding,
  type SubmitAnalyzerJobRequest,
  type SubmitAnalyzerJobResponse,
  type TaintStateResponse,
  type TokenLifecycleStatus,
} from '../types/api';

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
    group_id: String(raw.group_id ?? ''),
    agent_id: String(raw.agent_id ?? ''),
    action: String(raw.action ?? ''),
    input: (raw.input as Record<string, unknown>) ?? {},
    decision: normalizeDecision(String(raw.decision ?? 'deny')),
    determining_policies: determiningPolicies,
    errors: Array.isArray(raw.errors) ? raw.errors.map(String) : [],
    generation: Number(raw.generation ?? 0),
    policy_hash: String(raw.policy_hash ?? ''),
    delegation: (raw.delegation as DecisionAuditRecord['delegation']) ?? null,
    taints: (raw.taints as DecisionAuditRecord['taints']) ?? null,
  };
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

  return {
    agent_id: String(raw.agent_id ?? ''),
    group_id: String(raw.group_id ?? ''),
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
    deny_count: Number(raw.deny_count ?? 0),
    labels: (raw.labels as Record<string, string>) ?? undefined,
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

function normalizeToken(raw: Record<string, unknown>): ScopedTokenInfo {
  const revoked = Boolean(raw.revoked);
  const rawStatus = String(raw.status || '').toLowerCase();
  const expiresAt =
    raw.expires_at_ns !== undefined && raw.expires_at_ns !== null
      ? Number(raw.expires_at_ns)
      : null;

  let status: TokenLifecycleStatus;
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

  return {
    token_id: String(raw.token_id ?? ''),
    agent_id: String(raw.agent_id ?? ''),
    group_id: String(raw.group_id ?? ''),
    ambient: raw.ambient !== undefined ? Boolean(raw.ambient) : true,
    created_at_ns: raw.created_at_ns !== undefined ? Number(raw.created_at_ns) : undefined,
    expires_at_ns: expiresAt,
    revoked: status === 'revoked',
    status,
    note: raw.note ? String(raw.note) : null,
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
      throw new GrimselApiError(400, 'INVALID_ENDPOINT_URL', checked.error || 'Invalid endpoint URL');
    }
    return checked.normalized === '/' ? '' : checked.normalized;
  }

  /**
   * Computes Authorization header per target service.
   * Never leaks dbox-server adminToken to a cross-origin analyzer-service.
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

  // ---------- dbox-server API ----------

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
    if (raw.replay_diff?.samples) {
      raw.replay_diff.samples = raw.replay_diff.samples.map((s) => ({
        ...s,
        old_decision: normalizeDecision(s.old_decision),
        new_decision: normalizeDecision(s.new_decision),
      }));
    }
    return raw;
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
      reset: Boolean(raw.reset ?? raw.ok ?? true),
      quarantined: raw.quarantined !== undefined ? Boolean(raw.quarantined) : false,
      risk: raw.risk !== undefined ? Number(raw.risk) : 0,
    };
  }

  async listTokens(): Promise<ScopedTokenInfo[]> {
    if (this.isDboxMock()) return this.mock.listTokens();
    const raw = await this.requestJson<
      Record<string, unknown>[] | { tokens?: Record<string, unknown>[]; items?: Record<string, unknown>[] }
    >('dbox', '/tokens');
    const list = Array.isArray(raw) ? raw : (raw.tokens ?? raw.items ?? []);
    return list.map(normalizeToken);
  }

  async createToken(req: CreateTokenRequest): Promise<CreateTokenResponse> {
    if (this.isDboxMock()) return this.mock.createToken(req);
    const payload: Record<string, unknown> = {
      agent_id: req.agent_id,
      group_id: req.group_id,
      ambient: req.ambient,
    };
    if (req.ttl_secs !== undefined && req.ttl_secs !== null) {
      payload.ttl_secs = req.ttl_secs;
    }
    if (req.note) {
      payload.note = req.note;
    }
    return this.requestJson<CreateTokenResponse>('dbox', '/tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async revokeToken(tokenId: string): Promise<void> {
    if (this.isDboxMock()) {
      this.mock.revokeToken(tokenId);
      return;
    }
    await this.requestJson('dbox', `/tokens/${encodeURIComponent(tokenId)}`, {
      method: 'DELETE',
    });
  }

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

  async getTaintState(query?: { agent_id?: string; task_id?: string }): Promise<TaintStateResponse> {
    if (this.isDboxMock()) return this.mock.getTaintState(query);
    const qs = buildQuery({ agent_id: query?.agent_id, task_id: query?.task_id });
    return this.requestJson<TaintStateResponse>('dbox', `/taint/state${qs}`);
  }

  async issueTaintApproval(req: IssueApprovalRequest): Promise<IssueApprovalResponse> {
    if (this.isDboxMock()) return this.mock.issueTaintApproval(req);
    return this.requestJson<IssueApprovalResponse>('dbox', '/taint/approval', {
      method: 'POST',
      body: JSON.stringify(req),
    });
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
    if (this.isAnalyzerMock()) return this.mock.getAnalyzerJob(jobId) as AnalyzerJobStatus<TResult>;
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
    return this.requestJson<StoredFinding>(
      'analyzer',
      `/findings/${encodeURIComponent(findingHash)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      },
    );
  }
}
