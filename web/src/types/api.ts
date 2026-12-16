// Shared API DTO types aligned 1:1 with dbox-proto and grimsel-analyzer/symcc.

export interface ApiErrorBody {
  code: string;
  message: string;
  details?: string[] | Record<string, unknown>;
}

export interface ApiErrorEnvelope {
  error: ApiErrorBody;
}

export class GrimselApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: string[] | Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: string[] | Record<string, unknown>,
  ) {
    super(message);
    this.name = 'GrimselApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface ConnectionConfig {
  dboxBaseUrl: string;
  analyzerBaseUrl: string;
  /** Admin Bearer token for dbox-server (kept in memory / sessionStorage only, never localStorage). */
  adminToken: string;
  /** Optional dedicated Bearer token for analyzer-service so cross-origin analyzer never receives dbox admin token. */
  analyzerApiToken: string;
  useMock: boolean;
  /** When useMock is false, allows analyzer-service calls alone to fall back to built-in Mock engine. */
  analyzerFallbackMock: boolean;
}

export interface HostContext {
  embedded?: boolean;
  conversationId?: string;
  dboxBaseUrl?: string;
  analyzerBaseUrl?: string;
  adminToken?: string;
  analyzerApiToken?: string;
  initialPanel?: 'panel1' | 'panel2';
  defaultMock?: boolean;
  hostName?: string;
}

// ---------- dbox-server (Runtime Control Plane, crates/dbox-proto/src/wire.rs) ----------

export interface DboxHealthResponse {
  status: string;
  generation: number;
  policy_hash: string;
  retained_events: number;
  retention_secs: number;
  poisoned: boolean;
}

export interface PolicyRuleInfo {
  id: string;
  revision: string;
}

export interface GetPoliciesResponse {
  source: string;
  generation: number;
  policy_hash: string;
  rule_count: number;
  stable_ids: boolean;
  rules: PolicyRuleInfo[];
}

export interface PutPoliciesRequest {
  source: string;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface PutPoliciesResponse {
  generation: number;
  policy_hash: string;
  rule_count: number;
  stable_ids: boolean;
  replayed_events: number;
  warnings: string[];
}

export interface PolicyValidateRequest {
  source: string;
  replay_diff: boolean;
  group_id?: string | null;
  max_samples?: number;
}

/** Matches `dbox_proto::wire::PolicyReplayDiffSample`. */
export interface ReplayDiffSample {
  offset?: number;
  request_id?: string;
  ts_ns?: number;
  agent_id: string;
  group_id: string;
  action: string;
  old_decision: 'allow' | 'deny';
  new_decision: 'allow' | 'deny';
  input?: Record<string, unknown>;
  old_policies?: string[];
  new_policies?: string[];
  /** Legacy fallback field if older mocks/servers send it. */
  determining_policies?: string[];
}

export interface ReplayDiffSummary {
  evaluated_requests: number;
  newly_denied: number;
  newly_allowed: number;
  samples: ReplayDiffSample[];
}

export interface PolicyValidateResponse {
  valid: boolean;
  errors: string[];
  warnings: string[];
  rule_count: number;
  stable_ids: boolean;
  rules?: PolicyRuleInfo[];
  replay_diff?: ReplayDiffSummary | null;
}

export interface PolicyHistorySummary {
  generation: number;
  policy_hash: string;
  created_at_ns?: number;
  author?: string | null;
  comment?: string | null;
  rule_count?: number;
  stable_ids?: boolean;
  restored_from?: number | null;
}

export interface PolicyHistoryDetail extends PolicyHistorySummary {
  source: string;
}

export interface PolicyRollbackRequest {
  target_generation: number;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface PolicyRollbackResponse {
  generation: number;
  restored_from: number;
  policy_hash: string;
  rule_count?: number;
  stable_ids?: boolean;
  replayed_events?: number;
  warnings?: string[];
}

export interface TaintLabel {
  conf: string[];
  integ: string[];
}

export interface AgentAsset {
  agent_id: string;
  group_id: string;
  mode: 'grimsel-box' | 'dbox-node' | string;
  host?: string | null;
  pid?: number | null;
  conversation_id?: string | null;
  workload?: string | null;
  status: 'online' | 'offline';
  first_seen_ns?: number;
  last_seen_ns: number;
  policy_generation: number;
  taints: TaintLabel;
  risk: number;
  quarantined: boolean;
  deny_count: number;
  labels?: Record<string, string>;
}

/** Matches `dbox_proto::wire::GroupSummary`. */
export interface GroupSummary {
  group_id: string;
  active_agents: number;
  online_agents: number;
  retained_events: number;
  max_retained_events: number;
  retained_bytes: number;
  max_retained_bytes: number;
  egress_budget_used_bytes?: number | null;
  egress_budget_reserved_bytes?: number | null;
  egress_budget_max_bytes?: number | null;
}

export interface QuarantineResponse {
  agent_id: string;
  quarantined: boolean;
  risk: number;
  reason?: string | null;
}

/** Matches `dbox-server` `POST /v1/agent/{id}/risk/reset` `{ agent_id, reset }`. */
export interface ResetRiskResponse {
  agent_id: string;
  reset: boolean;
  quarantined?: boolean;
  risk?: number;
}

export interface CreateTokenRequest {
  agent_id: string;
  group_id: string;
  ambient: boolean;
  ttl_secs?: number | null;
  note?: string;
}

export interface CreateTokenResponse {
  token_id: string;
  token: string;
  agent_id: string;
  group_id: string;
  ambient: boolean;
  created_at_ns?: number;
  expires_at_ns?: number | null;
  note?: string | null;
}

export type TokenLifecycleStatus = 'active' | 'expired' | 'revoked';

export interface ScopedTokenInfo {
  token_id: string;
  agent_id: string;
  group_id: string;
  ambient: boolean;
  created_at_ns?: number;
  expires_at_ns?: number | null;
  revoked: boolean;
  status: TokenLifecycleStatus;
  note?: string | null;
}

export interface AuditDelegationInfo {
  origin: string;
  chain: string[];
  hop_count: number;
  task_id: string;
  in_scope: boolean;
}

export interface AuditTaintsInfo {
  conf: string[];
  integ: string[];
  flow_ok: boolean;
  risk: number;
}

export interface DecisionAuditRecord {
  audit_id: number;
  ts_ns: number;
  request_id: string;
  group_id: string;
  agent_id: string;
  action: string;
  input: Record<string, unknown>;
  decision: 'allow' | 'deny';
  determining_policies: string[];
  errors: string[];
  generation: number;
  policy_hash: string;
  delegation?: AuditDelegationInfo | null;
  taints?: AuditTaintsInfo | null;
}

export interface AuditDecisionsQuery {
  decision?: 'allow' | 'deny' | '';
  group_id?: string;
  agent_id?: string;
  action?: string;
  policy_id?: string;
  since_ts_ns?: number;
  until_ts_ns?: number;
  cursor?: number;
  limit?: number;
}

export interface AuditDecisionsResponse {
  items: DecisionAuditRecord[];
  next_cursor?: number | null;
  total_matched?: number;
}

/** Matches `dbox-server` SSE `event: lagged` JSON payload. */
export interface AuditLaggedPayload {
  skipped: number;
  resync_required: boolean;
  last_audit_id: number;
}

export interface PrincipalTaintSummary {
  agent_id: string;
  task_id: string;
  epoch: number;
  version: number;
  label: TaintLabel;
  quarantined: boolean;
}

export interface TaintObjectNode {
  object_id: string;
  kind: 'file' | 'external' | 'message' | 'sink';
  label: TaintLabel;
  source_agent?: string;
  target_agent?: string;
  action?: string;
}

export interface TaintStateResponse {
  principal_count: number;
  tainted_principal_count: number;
  object_count: number;
  taint_spread: number;
  alerts: string[];
  principals: PrincipalTaintSummary[];
  /** Optional enriched object list when available (populated in mock or enriched servers). */
  objects?: TaintObjectNode[];
}

export interface IssueApprovalRequest {
  object_id: string;
  content_sha256: string;
  to_label: TaintLabel;
  ttl_secs: number;
  requester?: string;
}

export interface IssueApprovalResponse {
  approval_token: string;
  nonce: string;
  expires_at_ns: number;
}

// ---------- analyzer-service (Static Policy Analyzer, grimsel-analyzer & grimsel-symcc) ----------

export interface AnalyzerHealthResponse {
  status: string;
  cvc5_available: boolean;
  cvc5_version?: string;
  active_jobs: number;
  queued_jobs: number;
  max_concurrency: number;
}

export interface SourceSpan {
  start_byte: number;
  end_byte: number;
  start_line: number; // 1-based
  start_col: number; // 1-based
  end_line: number;
  end_col: number;
}

export type Severity = 'high' | 'medium' | 'info';

export type DefectKind =
  | 'ValidationError'
  | 'UnsatisfiableTemporalGuard'
  | 'RedundantTemporalGuard'
  | 'CrossPartitionStateBleed'
  | 'UnconditionalPermitBypassingTemporalGuard'
  | 'ShadowedForbid'
  | 'ResponseBasedRateLimitRace';

export type PerimeterDimension = 'identity' | 'resource' | 'network' | 'flow';

export type SigmaKind = 'zero' | 'may' | 'cond';

export type CubeStatus = 'verified-irreducible' | 'may' | 'budget-capped-over-approx';

export type GreenlightVerdict =
  | 'verified'
  | 'verified-assuming'
  | 'verified-not-replayed'
  | 'holds-only-for-these-spellings'
  | 'not-verified'
  | 'inconclusive';

export interface RequestEnvSummary {
  principal: string;
  action: string;
  resource: string;
}

export type TierLevelWire =
  | 'tier0-zero-history'
  | 'tier1-abstract-over'
  | 'tier2-exact-decidable'
  | { 'tier3-bounded-k': number }
  | string;

export interface BoundCertificateWire {
  kind: string;
  max_history_k?: number;
  [key: string]: unknown;
}

export interface PlatformContractConfigWire {
  require_response_after_allowed_request?: boolean;
  require_at_most_one_outcome_per_request?: boolean;
  require_unique_request_key?: boolean;
}

export interface ProofScope {
  domain?: string;
  requested_domain?: string | null;
  tier_used?: TierLevelWire;
  provider_tier?: string;
  history_bound?: number | null;
  max_phys_history?: number | null;
  bound_certificate?: BoundCertificateWire | string | null;
  platform_contract?: PlatformContractConfigWire | Record<string, unknown>;
}

export type WitnessStatus =
  | { kind: 'verified-replay' }
  | { kind: 'symbolic-sat-over-budget'; required_len: number; max_replay: number };

export type DeploymentSchedule =
  | { kind: 'cold-start' }
  | { kind: 'live-update'; switch_at: number };

export interface WitnessEvent {
  index: number;
  timestamp: number;
  action: string;
  kind: string;
  principal?: string | null;
  resource?: string | null;
  logged: Record<string, unknown>;
  request_context: Record<string, unknown>;
}

/** Matches `grimsel_symcc::witness::SideReplayVerdict` (PascalCase DecisionKind + omitted empty Vecs). */
export interface SideReplayVerdict {
  label: string;
  ingested_mask: boolean[];
  decision: 'Allow' | 'Deny' | 'allow' | 'deny';
  determining_rules?: string[];
  errors?: string[];
}

export interface TraceWitness {
  status: WitnessStatus;
  schedule: DeploymentSchedule;
  events: WitnessEvent[];
  entities?: Array<{
    uid: string;
    attrs: Record<string, unknown>;
    parents: string[];
  }>;
  verdicts: SideReplayVerdict[];
}

export type CheckOutcome =
  | { status: 'proved'; scope: ProofScope }
  | { status: 'counterexample'; witness: TraceWitness }
  | {
      status: 'symbolic-sat';
      scope: ProofScope;
      required_len: number;
      reason: string;
      witness?: TraceWitness | null;
    }
  | { status: 'unknown'; reason: string };

export interface DefectFinding {
  finding_hash?: string;
  kind: DefectKind;
  severity: Severity;
  policy_id?: string | null;
  leaf_id?: string | null;
  envs?: RequestEnvSummary[];
  message: string;
  span?: SourceSpan | null;
  proof_scope?: ProofScope | null;
  witnesses?: TraceWitness[];
}

export type FindingLifecycleStatus = 'active' | 'archived' | 'suppressed';

export interface StoredFinding {
  finding_hash: string;
  status: FindingLifecycleStatus;
  reason?: string | null;
  operator?: string | null;
  updated_at_ns?: number;
  first_seen_ns?: number;
  finding: DefectFinding;
}

export interface SummaryCube {
  static_predicates: Record<string, string>;
  static_cedar_exprs?: Record<string, string>;
  temporal_predicates?: Record<string, string>;
  status: CubeStatus;
  semantically_minimal: boolean;
  witnesses?: TraceWitness[];
  note?: string | null;
}

export interface AccessSummaryResult {
  env: RequestEnvSummary;
  sigma_kind: SigmaKind;
  dimensions: string[];
  cubes: SummaryCube[];
  queries_used: number;
  truncated: boolean;
  global_minimality_certified: boolean;
  proof_scope?: ProofScope | null;
}

export interface PerimeterViolation {
  dimension: PerimeterDimension;
  env: RequestEnvSummary;
  message: string;
  outcome: CheckOutcome;
  verdict?: GreenlightVerdict;
}

export interface PerimeterReport {
  clean: boolean;
  violations: PerimeterViolation[];
  dimension_scopes?: Record<string, ProofScope>;
  warnings?: string[];
}

export interface ValidateReport {
  clean: boolean;
  findings: DefectFinding[];
  warnings?: string[];
}

export interface AnalyzeReport {
  summaries: AccessSummaryResult[];
  perimeter?: PerimeterReport | null;
  warnings?: string[];
}

export interface EnvComparisonOutcome {
  env: RequestEnvSummary;
  outcome: CheckOutcome;
  verdict?: GreenlightVerdict;
}

export interface ComparisonReport {
  kind: 'implies' | 'equivalent' | 'disjoint';
  passed: boolean;
  inconclusive: boolean;
  verdict?: GreenlightVerdict;
  env_outcomes: EnvComparisonOutcome[];
}

/** Compatible with both direct `grimsel_symcc::CheckOutcome` and wrapped `{ env_outcomes }` payloads. */
export type HealthCheckEntry =
  | CheckOutcome
  | ComparisonReport
  | { verdict?: GreenlightVerdict; env_outcomes: EnvComparisonOutcome[] };

export interface HealthChecksReport {
  never_errors: HealthCheckEntry;
  always_allows: HealthCheckEntry;
  always_denies: HealthCheckEntry;
}

export interface PerimeterConfig {
  identity: {
    trusted_orgs: string[];
    trusted_org_attr?: string | null;
    delegation_actions: string[];
  };
  resource: {
    trusted_owners: string[];
    readonly_public_exemptions: Array<[string, string]>;
  };
  network: {
    expected_vpcs: string[];
    expected_cidrs: string[];
    source_ip_attr?: string | null;
    vpc_attr?: string | null;
    trusted_providers: string[];
    block_all_providers: boolean;
  };
  flow: {
    untrusted_sources: string[];
    sensitive_sinks: string[];
    trusted_approvals: string[];
    critical_params: Record<string, string[]>;
    approval_lifetime_secs?: number | null;
  };
  expected_isolation_keys: string[][];
  quota_rules: Array<{
    request_action: string;
    completion_action: string;
    intended_limit: number;
    window_secs: number;
    weight_field?: string | null;
  }>;
  static_exemptions: Array<{
    guarded_policy_id: string;
    exempt_policy_ids: string[];
  }>;
}

export interface PerimeterPreset {
  id: string;
  name: string;
  description: string;
  config: PerimeterConfig;
}

export type AnalyzerJobKind =
  | 'validate'
  | 'analyze'
  | 'perimeter'
  | 'check_no_new_access'
  | 'check_equivalent'
  | 'check_disjoint'
  | 'health_checks';

export interface AnalyzerJobOptions {
  summary_mode?: 'all' | 'zero' | 'may' | 'cond';
  update_mode?: 'live' | 'cold';
  switch_at?: number;
  max_history_k?: number;
  timeout_ms?: number;
  allow_bounded_bmc?: boolean;
  export_ceiling?: boolean;
}

export interface SubmitAnalyzerJobRequest {
  kind: AnalyzerJobKind;
  policy: string;
  existing_policy?: string;
  access_policy?: string;
  schema?: string;
  event_schema?: string;
  perimeter_preset?: string;
  perimeter_config?: PerimeterConfig | null;
  options?: AnalyzerJobOptions;
}

export interface SubmitAnalyzerJobResponse {
  job_id: string;
  status: 'queued' | 'running' | 'succeeded';
  created_at_ns: number;
}

export interface JobProgress {
  stage: string;
  message?: string;
  percent?: number;
  completed?: number;
  total?: number;
}

export interface AnalyzerJobStatus<TResult = unknown> {
  job_id: string;
  kind?: AnalyzerJobKind;
  status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
  progress?: JobProgress | null;
  elapsed_ms?: number;
  result?: TResult;
  ceiling_cedar?: string | null;
  error?: string | null;
}

export interface ExplainRuleItem {
  policy_id: string;
  explanation: string;
}

export interface ExplainPolicyResponse {
  rules: ExplainRuleItem[];
}
