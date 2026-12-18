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
  /** Admin Key Bearer credential for dbox-server (kept in memory / sessionStorage only, never localStorage). */
  adminToken: string;
  /** Optional dedicated Bearer key for analyzer-service so cross-origin analyzer never receives dbox Admin Key. */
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

// ---------- dbox-server (Runtime Control Plane, crates/dbox-proto) ----------

export interface DocumentSpan {
  id: string;
  name: string;
  start_line: number;
  end_line: number;
}

export interface DboxHealthResponse {
  status: string;
  generation: number;
  policy_hash: string;
  model_hash?: string;
  retained_events: number;
  retention_secs: number;
  poisoned: boolean;
  storage_error?: string | null;
}

export interface PolicyRuleInfo {
  id: string;
  revision: string;
}

export type PolicyLayer = 'global' | 'role' | 'workspace' | 'resource';

export interface PolicyBindings {
  roles: string[];
  workspaces: string[];
  resource_tags: string[];
}

export interface PolicyDocumentSummary {
  id: string;
  layer: PolicyLayer;
  description: string;
  enabled: boolean;
  priority: number;
  rule_count: number;
  policy_hash: string;
  version: number;
  updated_at_ns: number;
  author?: string | null;
  comment?: string | null;
  bindings: PolicyBindings;
}

export interface PolicyDocumentDetail extends PolicyDocumentSummary {
  source: string;
  rules: PolicyRuleInfo[];
}

export interface ListPolicyDocumentsResponse {
  generation: number;
  policy_hash: string;
  model_hash?: string;
  assembled_source?: string;
  document_spans?: DocumentSpan[];
  documents: PolicyDocumentSummary[];
}

export interface UpsertPolicyDocumentRequest {
  layer: PolicyLayer;
  description?: string;
  enabled?: boolean;
  priority?: number;
  source: string;
  bindings?: Partial<PolicyBindings>;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface PutPolicyDocumentResponse {
  document: PolicyDocumentDetail;
  generation: number;
  policy_hash: string;
  model_hash?: string;
  total_rule_count: number;
  stable_ids: boolean;
  replayed_events: number;
  warnings: string[];
}

export interface TogglePolicyDocumentRequest {
  enabled: boolean;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface ValidatePolicyDocumentRequest {
  document_id: string;
  layer?: PolicyLayer;
  enabled?: boolean;
  priority?: number;
  source: string;
  bindings?: Partial<PolicyBindings>;
  delete?: boolean;
  replay_diff?: boolean;
  group_id?: string | null;
  max_samples?: number;
}

export interface DeletePolicyDocumentResponse {
  deleted_id: string;
  generation: number;
  policy_hash: string;
  model_hash?: string;
  total_rule_count: number;
  stable_ids: boolean;
  replayed_events: number;
  warnings: string[];
}

// ---------- Unified Two-Block World Registry (crates/dbox-proto/src/registry.rs) ----------

export type EndpointSpec = string | string[];

export interface AgentRegistryEntry {
  id: string;
  description?: string;
  roles?: string[];
  workspace?: string | null;
  workspaces?: Record<string, string[]>;
  endpoint?: EndpointSpec | null;
  require_delegation?: boolean;
}

export interface ResourceRegistryEntry {
  id: string;
  enabled?: boolean;
  description?: string;
  match: string[];
  tags?: string[];
  shared?: boolean;
  write_methods?: string[] | null;
  read_methods?: string[] | null;
  channel_name?: string | null;
  enum_values?: string[];
  max_enum_size?: number | null;
  max_bits?: number | null;
}

export interface RegistryConfig {
  roles: Record<string, string[]>;
  agents: AgentRegistryEntry[];
  resources: ResourceRegistryEntry[];
}

export interface EffectiveResourceSummary {
  id: string;
  enabled: boolean;
  matchers: string[];
  conf_tags: string[];
  meta_conf_tags: string[];
  integ_tags: string[];
  res_tags: string[];
  shared: boolean;
  write_methods?: string[];
  read_methods?: string[];
  channel_name?: string | null;
  enum_values?: string[];
  max_enum_size?: number | null;
  max_bits?: number | null;
}

export interface RuntimeControlsConfig {
  max_objects: number;
  max_task_ttl_secs: number;
  spread_alert_threshold: number;
  risk_threshold: number;
  risk_window_secs: number;
  egress_budget_max_bytes?: number | null;
  egress_budget_window_secs?: number | null;
  retention_secs: number;
  max_retained_events: number;
  max_retained_bytes: number;
  ro_runtime_prefixes: string[];
  audit_retention_days: number;
  heartbeat_ttl_secs: number;
  policy_history_limit: number;
}

export interface GetRegistryResponse {
  generation: number;
  model_hash: string;
  registry_hash: string;
  registry: RegistryConfig;
  toml: string;
  effective_roles: Record<string, string[]>;
  effective_resources: EffectiveResourceSummary[];
}

export interface PutRegistryRequest {
  registry?: RegistryConfig;
  toml?: string;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface PutRegistryResponse {
  generation: number;
  model_hash: string;
  registry_hash: string;
  policy_hash: string;
  registry: RegistryConfig;
  warnings: string[];
}

export interface UpsertRegistryAgentRequest extends AgentRegistryEntry {
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface UpsertRegistryResourceRequest extends ResourceRegistryEntry {
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface UpsertRegistryRoleRequest {
  parent_roles?: string[];
  description?: string;
  expected_generation?: number;
  author?: string;
  comment?: string;
}

export interface PutRegistryRoleResponse extends PutRegistryResponse {
  role: RoleSummary;
}

export interface DeleteRegistryItemResponse {
  id: string;
  deleted: boolean;
  generation: number;
  model_hash: string;
  registry_hash: string;
}

export interface VerificationBundleResponse {
  generation: number;
  model_hash: string;
  registry_hash: string;
  policy_hash: string;
  schema_hash: string;
  schema_version?: string;
  assembled_source: string;
  documents: PolicyDocumentDetail[];
  document_spans: DocumentSpan[];
  schema_cedar: string;
  event_schema?: string;
  registry: RegistryConfig;
  effective_roles: Record<string, string[]>;
  effective_resources: EffectiveResourceSummary[];
  runtime_controls: RuntimeControlsConfig;
}

export interface RoleSummary {
  role_id: string;
  description: string;
  parent_roles: string[];
  assigned_agents: string[];
  created_at_ns: number;
  updated_at_ns: number;
}

export interface AgentRoleBinding {
  agent_id: string;
  group_id: string | null;
  roles: string[];
  updated_at_ns: number;
}

export interface ListRolesResponse {
  roles: RoleSummary[];
  bindings: AgentRoleBinding[];
}

export interface UpsertRoleRequest {
  description?: string;
  parent_roles?: string[];
}

export interface DeleteRoleResponse {
  role_id: string;
  deleted: boolean;
  detached_bindings: number;
}

export interface AgentRolesResponse {
  agent_id: string;
  global_roles: string[];
  workspace_roles: Record<string, string[]>;
}

export interface SetAgentRolesRequest {
  roles: string[];
  group_id?: string | null;
}

export type ResourceMatcherKind = 'fs_path' | 'http_host' | 'http_url' | 'mcp_server';

export interface ResourceMatcher {
  kind: ResourceMatcherKind;
  pattern: string;
  tool_pattern?: string | null;
  method?: string | null;
  url_path_pattern?: string | null;
}

export interface ResourceGroup {
  id: string;
  description: string;
  enabled: boolean;
  tags: string[];
  conf_tags: string[];
  integ_tags: string[];
  matchers: ResourceMatcher[];
  updated_at_ns: number;
}

export interface ListResourceGroupsResponse {
  groups: ResourceGroup[];
}

export interface UpsertResourceGroupRequest {
  description?: string;
  enabled?: boolean;
  tags?: string[];
  conf_tags?: string[];
  integ_tags?: string[];
  matchers: ResourceMatcher[];
}

export interface DeleteResourceGroupResponse {
  group_id: string;
  deleted: boolean;
}

export interface GetPoliciesResponse {
  source: string;
  generation: number;
  policy_hash: string;
  model_hash?: string;
  assembled_source?: string;
  document_spans?: DocumentSpan[];
  rule_count: number;
  stable_ids: boolean;
  rules: PolicyRuleInfo[];
  documents?: PolicyDocumentSummary[];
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
  model_hash?: string;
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
  /** Fallback field for older responses. */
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
  assembled_source?: string;
  document_spans?: DocumentSpan[];
  model_hash?: string;
  replay_diff?: ReplayDiffSummary | null;
}

export interface PolicyHistorySummary {
  generation: number;
  policy_hash: string;
  model_hash?: string;
  registry_hash?: string;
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
  registry_hash?: string;
  model_hash?: string;
  rule_count?: number;
  stable_ids?: boolean;
  replayed_events?: number;
  warnings?: string[];
}

export interface TaintLabel {
  conf: string[];
  integ: string[];
}

export type AgentRestrictionSource = 'admin' | 'task_ttl' | 'delegation_risk';

export interface AgentRestriction {
  source: AgentRestrictionSource;
  reason: string;
  scope?: string | null;
  expires_at_ns?: number | null;
}

export interface AgentAsset {
  agent_id: string;
  group_id: string;
  workspace_id?: string;
  instance_id?: string | null;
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
  restrictions: AgentRestriction[];
  /** Whether the raw server response explicitly included the `restrictions` field. */
  restrictions_present?: boolean;
  deny_count: number;
  labels?: Record<string, string>;
  roles?: string[];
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

/** Matches `dbox_proto::wire::ResetAgentRiskResponse`. */
export interface ResetRiskResponse {
  agent_id: string;
  previous_risk: number;
  risk: number;
  quarantined: boolean;
}

export interface CloseTaskResponse {
  task_id: string;
  closed: boolean;
}

// ---------- Keys, Delegation Permits & Release Approvals ----------

export type KeyLifecycleStatus = 'active' | 'expired' | 'revoked';

export interface CreateKeyRequest {
  agent_id: string;
  workspace_id: string;
  require_delegation?: boolean;
  ttl_secs?: number | null;
  note?: string;
  roles?: string[];
}

export interface CreateKeyResponse {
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

export interface AgentKeyInfo {
  key_id: string;
  agent_id: string;
  workspace_id: string;
  group_id: string;
  roles: string[];
  require_delegation: boolean;
  created_at_ns?: number;
  expires_at_ns?: number | null;
  revoked: boolean;
  status: KeyLifecycleStatus;
  note?: string | null;
}

export interface ListKeysResponse {
  keys: AgentKeyInfo[];
}

export interface RevokeKeyResponse {
  key_id: string;
  revoked: boolean;
}

export interface IssueDelegationRequest {
  origin: string;
  origin_group?: string | null;
  task_id: string;
  to_agent: string;
  to_group: string;
  scopes: string[];
  max_hops: number;
  max_fanout: number;
  max_total: number;
  ttl_secs: number;
  redelegate: boolean;
  cross_group_allowed: boolean;
  clearance?: string[];
}

export interface IssueDelegationResponse {
  delegation_permit: string;
  task_id: string;
  nonce: string;
  expires_at_ns: number;
}

export interface IssueApprovalRequest {
  object_id: string;
  action?: 'taint:declassify' | 'taint:endorse';
  workspace_id?: string | null;
  object_version?: number | null;
  from_label?: TaintLabel | null;
  content_sha256: string;
  to_label: TaintLabel;
  ttl_secs: number;
  requester?: string;
}

export interface IssueApprovalResponse {
  release_approval: string;
  nonce: string;
  expires_at_ns: number;
  action?: string | null;
  workspace_id?: string | null;
  object_version?: number | null;
}

export interface DeclassifyRequest {
  object_id: string;
  object_version?: number | null;
  workspace_id?: string | null;
  content_sha256: string;
  from_label: TaintLabel;
  to_label: TaintLabel;
  requester: string;
  reason: string;
  release_approval?: string | null;
}

export interface DeclassifyResponse {
  object_id: string;
  object_ref?: string;
  version: number;
  object_version: number;
  label: TaintLabel;
  model_hash?: string;
}

export interface EndorseRequest {
  object_id: string;
  object_version?: number | null;
  workspace_id?: string | null;
  content_sha256: string;
  remove_defects: string[];
  requester: string;
  reason: string;
  release_approval?: string | null;
}

export interface EndorseResponse {
  object_id: string;
  object_ref?: string;
  version: number;
  object_version: number;
  label: TaintLabel;
  model_hash?: string;
}

// ---------- Audit, Taint & Operations / File Completions ----------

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
  conf_classes?: string[];
  integ_classes?: string[];
  payload_conf?: string[];
  payload_integ?: string[];
  payload_conf_classes?: string[];
  payload_integ_classes?: string[];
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
  model_hash?: string;
  delegation?: AuditDelegationInfo | null;
  taints?: AuditTaintsInfo | null;
  roles?: string[];
  resource_tags?: string[];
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

export type OperationLifecycleState =
  | 'Requested'
  | 'Authorized'
  | 'Completed'
  | 'Failed'
  | 'Indeterminate'
  | 'Settled';

export type FileReviewStatus =
  | 'Pending'
  | 'Ready'
  | 'Scanning'
  | 'Approved'
  | 'Clean'
  | 'Rejected'
  | 'Superseded'
  | 'Error';

export type CompletionReviewStatus = FileReviewStatus;

export interface FileCompletionRecord {
  completion_id: number;
  request_id: string;
  workspace_id: string;
  producer_id: string;
  object_ref: string;
  object_version: number;
  path: string;
  content_sha256: string;
  effective_conf: string[];
  effective_integ: string[];
  effective_conf_classes: string[];
  effective_integ_classes: string[];
  review_status: FileReviewStatus;
  review_reason?: string | null;
  reviewer_id?: string | null;
  model_hash: string;
  created_at_ns: number;
  updated_at_ns: number;
  updated_seq?: number;
}

export interface CompletionsQuery {
  workspace_id?: string;
  since_id?: number;
  since_seq?: number;
  status?: FileReviewStatus | '';
  limit?: number;
}

export interface CompletionsResponse {
  completions: FileCompletionRecord[];
  latest_completion_id: number;
  latest_updated_seq?: number;
  ready_count?: number;
}

export type ListCompletionsResponse = CompletionsResponse;

export interface CompletionsLaggedPayload {
  skipped: number;
  latest_completion_id: number;
  resync_required?: boolean;
  last_updated_seq?: number;
}

export interface PatchCompletionStatusRequest {
  status: FileReviewStatus;
  reason?: string | null;
  object_version?: number | null;
  content_sha256?: string | null;
}

export interface ReleaseAuditItem {
  action: string;
  object_id: string;
  content_sha256: string;
  from: TaintLabel;
  to: TaintLabel;
  approver: string;
  requester: string;
  reason: string;
  model_hash?: string;
  ts_ns: number;
}

export interface EventRecordItem {
  offset: number;
  ts_ns: number;
  agent_id: string;
  group_id: string;
  action: string;
  kind: string;
  request_id: string;
  event: Record<string, unknown>;
}

export interface OperationTraceResponse {
  request_id: string;
  state: OperationLifecycleState;
  workspace_id?: string | null;
  agent_id?: string | null;
  action?: string | null;
  model_hash?: string | null;
  decision?: DecisionAuditRecord | null;
  events: EventRecordItem[];
  completions: FileCompletionRecord[];
  release_audits: ReleaseAuditItem[];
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
  | 'ResponseBasedRateLimitRace'
  | `PerimeterViolation:${PerimeterDimension}`
  | (string & {});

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
  dimension?: PerimeterDimension | null;
  check_id?: string | null;
  env?: RequestEnvSummary;
  envs?: RequestEnvSummary[];
  message: string;
  span?: SourceSpan | null;
  proof_scope?: ProofScope | null;
  outcome?: CheckOutcome;
  witnesses?: TraceWitness[];
}

export type FindingLifecycleStatus = 'active' | 'archived' | 'suppressed';

export interface StoredFinding {
  finding_hash: string;
  source?: string;
  kind?: string;
  severity?: Severity;
  status: FindingLifecycleStatus;
  policy_id?: string | null;
  leaf_id?: string | null;
  dimension?: PerimeterDimension | null;
  check_id?: string | null;
  envs?: RequestEnvSummary[];
  message?: string;
  span?: SourceSpan | null;
  reason?: string | null;
  operator?: string | null;
  updated_at_ns?: number | null;
  first_seen_ns?: number;
  last_seen_ns?: number;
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
  check_id?: string | null;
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

export type ComparisonVerdict = GreenlightVerdict | 'no_new_access' | 'new_access';

export interface ComparisonReport {
  kind: 'implies' | 'equivalent' | 'disjoint';
  passed: boolean;
  inconclusive: boolean;
  verdict?: ComparisonVerdict;
  env_outcomes: EnvComparisonOutcome[];
}

/** Primary `grimsel-analyzer-service` wire format for each `health_checks` entry. */
export interface LiveHealthCheckEntry {
  outcome: CheckOutcome;
  verdict?: GreenlightVerdict;
}

/** Primary `{ outcome, verdict }` wire format plus legacy direct `CheckOutcome` and `{ env_outcomes }` fallbacks. */
export type HealthCheckEntry =
  | LiveHealthCheckEntry
  | CheckOutcome
  | ComparisonReport
  | { verdict?: GreenlightVerdict; env_outcomes: EnvComparisonOutcome[] };

export interface HealthChecksReport {
  never_errors: HealthCheckEntry;
  always_allows: HealthCheckEntry;
  always_denies: HealthCheckEntry;
}

export interface SinkClearanceTarget {
  res_tag?: string | null;
  cleared_conf_classes?: string[];
  cleared_integ_classes?: string[];
}

export interface DirectRoleTransitionRule {
  role: string;
  actions?: string[];
  allowed_from_conf_classes?: string[] | null;
  require_empty_to_conf?: boolean;
}

export interface TransitionGuardConfig {
  actions: string[];
  provenance_clean_attr?: string | null;
  approval_verified_attr?: string | null;
  direct_roles_attr?: string | null;
  from_conf_classes_attr?: string | null;
  to_conf_attr?: string | null;
  from_integ_attr?: string | null;
  removed_integ_attr?: string | null;
  from_integ_classes_attr?: string | null;
  removed_integ_classes_attr?: string | null;
  to_integ_attr?: string | null;
  require_authority?: boolean;
  direct_role_rules?: DirectRoleTransitionRule[];
  require_positive_from_conf_bound?: boolean;
  from_conf_bound_actions?: string[];
  require_positive_from_integ_bound?: boolean;
  from_integ_bound_actions?: string[];
}

export interface RequiredContextAttrRule {
  actions?: string[];
  attr: string;
}

export interface RegistryConsistencyConfig {
  declared_roles?: string[];
  declared_res_tags?: string[];
  roles?:
    | Record<string, string[]>
    | string[]
    | Array<{ name: string; parents?: string[] }>
    | null;
  agents?: Array<{
    id?: string;
    roles?: string[];
    workspace?: string | null;
    workspaces?: Record<string, string[]>;
  }>;
  resources?: Array<{
    id?: string;
    enabled?: boolean;
    tags?: string[];
    match?: string[];
    matchers?: string[];
  }>;
}

export interface PerimeterConfig {
  identity: {
    trusted_orgs: string[];
    trusted_org_attr?: string | null;
    delegation_actions: string[];
    require_delegation_in_scope_attr?: string | null;
    max_delegation_hops_attr?: string | null;
    max_delegation_hops?: number | null;
    max_risk_attr?: string | null;
    max_risk_score?: number | null;
    max_risk_requires_attr?: string | null;
    guarded_actions?: string[];
  };
  resource: {
    trusted_owners: string[];
    readonly_public_exemptions: Array<[string, string]>;
    sensitive_path_actions?: string[];
    sensitive_path_attr?: string | null;
    sensitive_path_patterns?: string[];
    forbidden_res_conf_attr?: string | null;
    forbidden_res_conf_tags?: string[];
  };
  network: {
    expected_vpcs: string[];
    expected_cidrs: string[];
    source_ip_attr?: string | null;
    vpc_attr?: string | null;
    trusted_providers: string[];
    block_all_providers: boolean;
    egress_actions?: string[];
    egress_host_attr?: string | null;
    allowed_egress_hosts?: string[];
    egress_payload_conf_attr?: string | null;
    egress_payload_integ_attr?: string | null;
    egress_res_tags_attr?: string | null;
    cleared_targets?: SinkClearanceTarget[];
    enforce_cleared_targets?: boolean;
    require_positive_conf_bound?: boolean;
    require_target_tag_for_conf?: boolean;
    require_clean_integ_for_conf?: boolean;
    forbidden_conf_tags_attr?: string | null;
    forbidden_conf_tags?: string[];
  };
  flow: {
    untrusted_sources: string[];
    sensitive_sinks: string[];
    trusted_approvals: string[];
    critical_params: Record<string, string[]>;
    approval_lifetime_secs?: number | null;
    sink_integ_clearance_attr?: string | null;
    sink_integ_cleared_classes?: string[];
    sink_integ_clearance_actions?: string[];
    transition_guard?: TransitionGuardConfig | null;
    required_context_attrs?: RequiredContextAttrRule[];
    forbidden_sink_conf_attr?: string | null;
    forbidden_sink_conf_tags?: string[];
    forbidden_sink_integ_attr?: string | null;
    forbidden_sink_integ_tags?: string[];
    forbidden_sink_integ_actions?: string[];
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
  registry?: RegistryConsistencyConfig | null;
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
  preset_id?: string | null;
  summary_mode?: 'all' | 'zero' | 'may' | 'cond';
  engine_mode?: 'partitioned' | 'global';
  update_mode?: 'live' | 'cold';
  switch_at?: number;
  history_k?: number;
  max_history_k?: number;
  max_queries?: number;
  max_dims?: number;
  timeout_ms?: number;
  allow_bounded_bmc?: boolean;
  export_ceiling?: boolean;
  export_static_ceiling?: boolean;
  bypass_cache?: boolean;
}

export interface SubmitAnalyzerJobRequest {
  kind: AnalyzerJobKind;
  policy?: string;
  existing_policy?: string;
  access_policy?: string;
  schema?: string;
  event_schema?: string;
  model_hash?: string | null;
  registry?: RegistryConsistencyConfig | null;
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
  created_at_ns?: number;
  finished_at_ns?: number | null;
  model_hash?: string | null;
  result?: TResult;
  ceiling_cedar?: string | null;
  static_ceiling_cedar?: string | null;
  gate_passed?: boolean | null;
  allow_bounded_bmc?: boolean | null;
  effective_schedule?: string | null;
  warnings?: string[];
  error?: string | null;
  error_detail?: ApiErrorEnvelope | null;
}

export interface ExplainRuleItem {
  policy_id: string;
  span?: SourceSpan | null;
  explanation: string;
}

export interface ExplainPolicyResponse {
  preamble?: string | null;
  rules: ExplainRuleItem[];
}
