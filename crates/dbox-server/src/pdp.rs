use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_OPERATION_REVIEW_STATUS, ACTION_TAINT_DECLASSIFY,
    ACTION_TAINT_ENDORSE,
    AdvanceEpochRequest, AdvanceEpochResponse, AgentRegistryEntry, AgentRestriction,
    AgentRestrictionSource, AgentRolesResponse, AgentSummary, AgentsQuery, AgentsResponse,
    ApiError, AuditDecisionsQuery, AuditDecisionsResponse, AuditDelegationInfo, AuditTaintInfo,
    CloseTaskResponse, CompletionsQuery, CompletionsResponse, CreateKeyRequest, CreateKeyResponse,
    CreateTokenRequest, CreateTokenResponse, DEFAULT_GROUP_ID, DEFAULT_TASK_ID, DecideRequest,
    DecideResponse, DecisionAuditRecord, DecisionKind, DeclassifyRequest, DeclassifyResponse,
    DeletePolicyDocumentResponse, DeleteRegistryItemResponse, DeleteResourceGroupResponse,
    DeleteRoleResponse, DocumentSpan, EndorseRequest, EndorseResponse, EventRecordItem,
    EventsQuery, EventsResponse,
    FileCompletionRecord, FileReviewStatus, GetPoliciesResponse, GetRegistryResponse, GroupSummary,
    GroupsResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse, IssueApprovalRequest,
    IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse, KIND_ERROR,
    KIND_REQUEST, KIND_RESPONSE, LegacyIfcMigration, ListKeysResponse, ListPolicyDocumentsResponse,
    ListResourceGroupsResponse, ListRolesResponse, ListTokensResponse, MetricsResponse,
    NodeIdentity, OperationLifecycleState, OperationTraceResponse, PatchCompletionStatusRequest,
    PolicyDocumentDetail, PolicyHistoryResponse, PolicyHistoryVersionResponse, PolicyReplayDiff,
    PolicyReplayDiffSample, PolicyRuleInfo, PutPoliciesRequest, PutPoliciesResponse,
    PutPolicyDocumentResponse, PutRegistryRequest, PutRegistryResponse, QuarantineAgentResponse,
    RecordRequest, RecordResponse, RegistryConfig, RegistryDeleteQuery, RequestEnvelope,
    ResetAgentRiskResponse, ResourceGroup, ResourceRegistryEntry, RevokeKeyResponse, RevokeTokenResponse, RoleSummary,
    RollbackPolicyRequest, RollbackPolicyResponse, RuntimeControlsConfig, SchemaResponse,
    SetAgentRolesRequest, SourceRule, TaintLabel, TaintStateResponse, TogglePolicyDocumentRequest,
    UpsertPolicyDocumentRequest, UpsertRegistryAgentRequest, UpsertRegistryResourceRequest,
    UpsertRegistryRoleRequest, UpsertResourceGroupRequest, UpsertRoleRequest,
    ValidatePolicyDocumentRequest, ValidatePolicyRequest, ValidatePolicyResponse,
    VerificationBundleResponse, WorldClassifier, build_event, error_code, event_from_json,
    event_to_json, extract_entity_id, extract_request_id, parse_legacy_ifc_toml,
    project_label_classes,
};
use dogwood_language::cedar::Effect;
use dogwood_language::temporal_ast::{AggExprKind, Condition, ConditionKind, Term, WithinSpec};
use dogwood_language::{
    Authorizer, Decision, Error as DogwoodError, Event, IdSource, LoweredPolicySet, MirrorRule,
    ParsedPolicySet, PolicyIdErrorKind, Rejection, Response as AuthorizerResponse, TemporalEngine,
    Validator, Value,
};
use dogwood_local_engine::{DurableLog, LocalTemporalEngine, TickRate};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::NANOS_PER_SEC;
use crate::completions::{FileCompletionStore, NewCompletionParams};
use crate::deleg::{
    DelegationConfig, DelegationEvalOutcome, DelegationManager, PendingFanout, QUARANTINED_RISK,
};
use crate::engine::{
    AUDIT_HEALTH_PRUNE_INTERVAL_NS, AuditStore, BatchLog, BundleCommitError, CommitModeSlot,
    DeferredEvent, EventPage, GroupHistory, GroupReject, GroupTemporalEngine,
    META_ADMITTED_DELETES, META_COMPLETIONS, META_QUARANTINED_AGENTS, PersistedReservation,
    RetainedEntry, RetentionConfig,
    commit_deferred_event, commit_deferred_events, lock, recover_from_log_at, reservation_key,
};
use crate::layered::{
    InitialPolicyDocument, LayeredBootstrapConfig, PersistedPolicyDocument, PolicyDocumentStore,
    ResolvedRoles, assemble_policy_documents, assemble_policy_documents_with_spans,
    check_policy_bindings_drift, sort_policy_documents, validate_doc_id,
};
use crate::registry::{
    AgentRegistry, DynamicTokenAuth, DynamicTokenStore, PolicyHistoryEntry, PolicyHistoryStore,
    QuarantineStore,
};
use crate::schema::{
    BoxSchemas, DboxContextInput, DboxDelegationCtx, DboxTransitionCtx, GRIMSEL_SCHEMA_VERSION,
    build_dbox_context_value, load_box_schemas,
};
use crate::taint::{
    PreparedTransition, TaintInspectOutcome, TaintManager, canonicalize_fs_event_paths,
    normalize_fs_path,
};
use crate::world::{RegistryStore, StagedRegistryCommit, compute_model_hash};

const MAX_TEMPORAL_AST_DEPTH: usize = 128;
const MAX_ADMITTED_REQUESTS: usize = 16_384;
const ADMITTED_DELETES_VERSION: u8 = 1;
const AUDIT_BROADCAST_CAPACITY: usize = 1024;
const DEFAULT_REPLAY_DIFF_MAX_SAMPLES: usize = 50;
const MAX_REPLAY_DIFF_MAX_SAMPLES: usize = 500;
const SECS_PER_DAY: u64 = 86_400;

/// Default decision audit retention in days (`--audit-retention-days`).
pub const DEFAULT_AUDIT_RETENTION_DAYS: u64 = 30;
/// Default agent heartbeat liveness TTL in seconds (`--heartbeat-ttl-secs`).
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 60;
/// Default maximum archived policy versions retained in `META`.
pub const DEFAULT_POLICY_HISTORY_LIMIT: usize = 50;

/// Control-plane operational settings for audit retention, agent liveness, and policy history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlPlaneConfig {
    /// Retention window for independent decision audit records, in days (default: `30`).
    pub audit_retention_days: u64,
    /// Liveness TTL for marking registered agents `online` vs `offline`, in seconds (default: `60`).
    pub heartbeat_ttl_secs: u64,
    /// Maximum number of policy versions archived in `META` (default: `50`).
    pub policy_history_limit: usize,
    /// Broadcast channel capacity for live SSE decision audit streaming (default: `1024`).
    pub audit_stream_capacity: usize,
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
            heartbeat_ttl_secs: DEFAULT_HEARTBEAT_TTL_SECS,
            policy_history_limit: DEFAULT_POLICY_HISTORY_LIMIT,
            audit_stream_capacity: AUDIT_BROADCAST_CAPACITY,
        }
    }
}

/// Default immutable read-only OS runtime path prefixes eligible for server-issued
/// [`DecideResponse::ro_runtime_cacheable`]. Entries ending in `/` match strictly below the
/// directory; other entries match one exact file.
pub const DEFAULT_RO_RUNTIME_PREFIXES: [&str; 6] = [
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/share/",
    "/etc/ld.so.cache",
];

/// Sensitive roots that a read-only runtime prefix must never equal or contain.
const RO_RUNTIME_FORBIDDEN_ROOTS: [&str; 14] = [
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/workspace",
    "/tmp",
    "/home",
    "/root",
    "/proc",
    "/dev",
    "/run",
    "/var",
    "/sys",
];

/// Server-side eligibility settings for [`DecideResponse::ro_runtime_cacheable`].
///
/// [`Default`] yields [`DEFAULT_RO_RUNTIME_PREFIXES`]; an empty prefix list disables issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoRuntimeCacheConfig {
    /// Immutable read-only OS runtime path prefixes (`/dir/`) or exact files.
    pub prefixes: Vec<String>,
}

impl Default for RoRuntimeCacheConfig {
    fn default() -> Self {
        Self {
            prefixes: DEFAULT_RO_RUNTIME_PREFIXES
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
        }
    }
}

impl RoRuntimeCacheConfig {
    /// Configuration that never issues `ro_runtime_cacheable = true`.
    pub fn disabled() -> Self {
        Self {
            prefixes: Vec::new(),
        }
    }

    /// Rejects relative, non-canonical, traversal-bearing, or overly broad prefixes that could
    /// cover `/`, `/etc/`, workspace, home, temporary, credential, or pseudo-filesystem roots.
    pub fn validate(&self) -> Result<(), String> {
        for prefix in &self.prefixes {
            let invalid = |reason: &str| format!("invalid ro-runtime prefix `{prefix}`: {reason}");
            if !prefix.starts_with('/') {
                return Err(invalid("must be an absolute path"));
            }
            if prefix
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '*')
            {
                return Err(invalid(
                    "must not contain control, whitespace, or glob characters",
                ));
            }
            let trimmed = prefix.trim_end_matches('/');
            if trimmed.is_empty() {
                return Err(invalid("must not cover the filesystem root"));
            }
            if !is_canonical_absolute_path(trimmed) {
                return Err(invalid(
                    "must be canonical without `.`/`..` segments or repeated `/`",
                ));
            }
            if prefix.ends_with("//") {
                return Err(invalid("must end with at most one `/`"));
            }
            if matches!(
                trimmed,
                "/etc" | "/usr" | "/opt" | "/srv" | "/mnt" | "/media"
            ) {
                return Err(invalid("is too broad for immutable runtime caching"));
            }
            let dir_prefix = prefix.ends_with('/');
            for root in RO_RUNTIME_FORBIDDEN_ROOTS {
                let covers_root = trimmed == root
                    || (dir_prefix
                        && root.starts_with(trimmed)
                        && root.as_bytes().get(trimmed.len()) == Some(&b'/'))
                    || (trimmed.starts_with(root)
                        && trimmed.as_bytes().get(root.len()) == Some(&b'/'));
                if covers_root {
                    return Err(invalid(&format!("overlaps sensitive path `{root}`")));
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when canonical absolute `path` lies strictly below a `/dir/` prefix or
    /// equals an exact-file entry.
    pub fn covers(&self, path: &str) -> bool {
        if !is_canonical_absolute_path(path) {
            return false;
        }
        self.prefixes.iter().any(|prefix| {
            if prefix.ends_with('/') {
                path.len() > prefix.len() && path.starts_with(prefix.as_str())
            } else {
                path == prefix
            }
        })
    }
}

/// Returns `true` for `/`-rooted paths without empty, `.` or `..` segments, NUL, or a
/// trailing `/`.
fn is_canonical_absolute_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && !path.contains('\0')
        && rest
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

impl ControlPlaneConfig {
    fn audit_retention_ns(&self) -> i64 {
        let secs = self.audit_retention_days.saturating_mul(SECS_PER_DAY);
        i64::try_from(secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(NANOS_PER_SEC)
    }

    fn heartbeat_ttl_ns(&self) -> i64 {
        i64::try_from(self.heartbeat_ttl_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(NANOS_PER_SEC)
    }
}

/// Rolling HTTP egress limit shared by all agents in one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressBudgetConfig {
    /// Maximum allowed outbound bytes (completed + in-flight reservations) per group within `window_ns`.
    pub max_bytes: u64,
    /// Rolling budget window in nanoseconds.
    pub window_ns: i64,
    /// Maximum lifetime of an uncompleted in-flight reservation before expiry, in nanoseconds.
    pub reservation_ttl_ns: i64,
    /// Additional bytes reserved per HTTP request until settlement or expiry.
    pub header_overhead_bytes: u64,
}

impl EgressBudgetConfig {
    /// Creates an [`EgressBudgetConfig`] with a rolling window in seconds and default reservation TTL (60s, capped to window when shorter).
    pub fn new(max_bytes: u64, window_secs: u64) -> Self {
        let window_ns = i64::try_from(window_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(NANOS_PER_SEC);
        Self {
            max_bytes,
            window_ns,
            reservation_ttl_ns: window_ns.min(60 * NANOS_PER_SEC),
            header_overhead_bytes: 0,
        }
    }

    /// Sets the estimated header overhead reserved even for requests with an empty body.
    pub fn with_header_overhead(mut self, bytes: u64) -> Self {
        self.header_overhead_bytes = bytes;
        self
    }
}

/// Startup configuration for [`PdpService`].
#[derive(Debug, Clone, Default)]
pub struct PdpConfig {
    /// Path to the persistent `redb` durable log file, or `None` for an in-memory log.
    pub db_path: Option<PathBuf>,
    /// Optional Dogwood policy source used when initializing an empty database or overriding.
    pub initial_policy: Option<String>,
    /// When `true`, replaces any previously persisted policy with [`Self::initial_policy`].
    pub override_policy: bool,
    /// Event retention and durable log compaction limits.
    pub retention: RetentionConfig,
    /// Optional per-group HTTP byte budget.
    pub egress_budget: Option<EgressBudgetConfig>,
}

/// Optional multi-hop delegation, unified World Registry, and runtime controls configuration.
#[derive(Debug, Clone, Default)]
pub struct SecurityConfig {
    /// Optional multi-hop chained-HMAC delegation configuration.
    pub delegation: Option<DelegationConfig>,
    /// Optional unified 2-block World Registry (`registry.toml`).
    pub registry: Option<RegistryConfig>,
    /// Optional legacy `[[sources]]` preserved from deprecated `--ifc-config` migration.
    pub legacy_sources: Vec<SourceRule>,
    /// Optional explicit runtime control bounds (`max_objects`, `max_task_ttl_secs`, etc.).
    pub runtime_controls: Option<RuntimeControlsConfig>,
    /// Explicitly activates IFC context projection and taint tracking even before any labeled
    /// resources exist in the Registry.
    pub ifc_enabled: bool,
    /// Optional HMAC-SHA256 signing key for single-use admin declassification/endorsement approvals.
    /// When `None`, falls back to the active signing key in [`Self::delegation`] if configured.
    pub approval_key: Option<Vec<u8>>,
}

/// Parses and validates a unified 2-block `registry.toml` document.
pub fn parse_registry_config_toml(raw: &str) -> Result<RegistryConfig, String> {
    RegistryConfig::from_toml_str(raw)
}

/// Parses a deprecated legacy `ifc_config.toml` document and converts it into a
/// [`RegistryConfig`], [`RuntimeControlsConfig`], and deprecation warnings.
pub fn parse_legacy_ifc_config_toml(raw: &str) -> Result<LegacyIfcMigration, String> {
    parse_legacy_ifc_toml(raw)
}

/// Optional benchmark-only ablation and persistence-mode switches for [`PdpService`].
///
/// Every flag defaults to `false`, leaving production security semantics completely unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecurityBenchOptions {
    /// When `true`, skips initial/handoff/cross-edge obligation registration and tokenless
    /// obligation lookup, enforcing delegation only when an explicit token is presented
    /// (`B2a: No-Obligation` ablation).
    pub disable_obligations: bool,
    /// When `true`, skips stateless non-temporal `Cedar_nt` upstream policy re-evaluation
    /// (`B2b: No-Cedar_nt` ablation).
    pub disable_cedar_nt: bool,
    /// When `true`, skips `decide(Allow)` taint pre-propagation, performs propagation only inside
    /// `/v1/record`, omits durable `redb` taint persistence, and clears in-memory taint on
    /// time-based log pruning (`B2c: Post-Record / Ephemeral` ablation; semantically identical to
    /// `defer_taint_to_record_only && ephemeral_taint_only`).
    pub post_record_propagation: bool,
    /// When `true`, disables boundary controls: metadata reads propagate full content taint,
    /// `typed_channels` downgrading is disabled, all outbound sinks evaluate against a strict
    /// public sink (`clear = []`, `tol = []`), and `advance_epoch` / `declassify` are rejected
    /// (`B2d: Naive-Taint` ablation).
    pub disable_boundary_controls: bool,
    /// When `true`, persists taint state as a single monolithic `dbox.taint.state` JSON blob
    /// instead of 64-bucket dirty-shard incremental persistence (E2 storage ablation).
    pub monolithic_taint_meta: bool,
    /// When `true`, skips `decide(Allow)` taint pre-propagation and defers propagation to
    /// `/v1/record`, while keeping prune-exempt durable taint persistence across log pruning
    /// and cold restarts (`B2c-1: Post-Allow-Only` ablation).
    pub defer_taint_to_record_only: bool,
    /// When `true`, retains `decide(Allow)` taint pre-propagation, but disables prune-exempt
    /// durable persistence: skips writing taint metadata to `redb` (losing taint across cold
    /// restarts) and clears in-memory taint on time-based retention pruning
    /// (`B2c-2: Ephemeral-Taint` ablation). Live in-process hot policy reload preserves in-memory
    /// taint, matching `post_record_propagation`.
    pub ephemeral_taint_only: bool,
    /// When `true`, rejects explicit `declassify` requests while retaining cleared sinks,
    /// metadata-only reads, typed channels, and `advance_epoch` (`B2d-T4` ablation).
    pub disable_declassify_only: bool,
    /// When `true`, retains explicit `declassify` (`T4-D`), while disabling metadata-only reads,
    /// typed channels, `advance_epoch`, and cleared sinks (evaluating all outbound actions against
    /// a strict public sink `clear = []`, `tol = []`) (`B2d-prec` ablation).
    pub disable_precision_escapes_only: bool,
    /// When `true`, unmatched external outbound actions (`http:request`, `net:connect`,
    /// `websocket:connect`, `mcp:call`) fail closed on both confidentiality and integrity
    /// (`combined.conf.is_empty() && combined.integ.is_empty()`), while unmatched internal A2A
    /// actions (`agent:handoff`, `agent:message`) fail closed on integrity only
    /// (`combined.integ.is_empty()`).
    pub fail_closed_unmatched_integ: bool,
}

impl SecurityBenchOptions {
    /// Returns `true` when `decide(Allow)` taint pre-propagation is deferred to `/v1/record`.
    pub fn skip_pre_allow_taint(&self) -> bool {
        self.post_record_propagation || self.defer_taint_to_record_only
    }

    /// Returns `true` when prune-exempt durable taint persistence is disabled.
    pub fn omit_durable_taint(&self) -> bool {
        self.post_record_propagation || self.ephemeral_taint_only
    }

    /// Returns `true` when explicit data-object declassification (`T4-D`) is disabled.
    pub fn disable_declassify(&self) -> bool {
        self.disable_boundary_controls || self.disable_declassify_only
    }

    /// Returns `true` when precision escape controls (metadata-only reads, typed channels,
    /// `advance_epoch`, and cleared sinks) are disabled.
    pub fn disable_precision_escapes(&self) -> bool {
        self.disable_boundary_controls || self.disable_precision_escapes_only
    }
}

/// Optional runtime execution knobs used by performance benchmarks and ablation studies.
///
/// Production callers should use [`PdpService::open`], which applies [`RuntimeOptions::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeOptions {
    /// Maximum number of log appends coalesced into a single `DurableLog::commit` transaction.
    /// Defaults to `256`. Set to `1` for unbatched per-event fsync baselines (O1 ablation).
    pub max_commit_batch: usize,
    /// When `true`, serializes all `decide` and `record` calls across groups behind a single
    /// coarse lock to emulate the pre-sharded global-lock baseline (O1 ablation).
    pub global_serialize: bool,
    /// When `true`, holds the `policy_swap` write lock during full history replay inside
    /// `put_policies` to emulate the pre-O2 blocking hot-update baseline (O2 ablation).
    pub blocking_policy_replay: bool,
    /// Benchmark-only security ablation and taint persistence-mode switches (all `false` by default).
    pub bench_options: SecurityBenchOptions,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            max_commit_batch: 256,
            global_serialize: false,
            blocking_policy_replay: false,
            bench_options: SecurityBenchOptions::default(),
        }
    }
}

/// Snapshot of runtime batching, replay, and security metadata counters exposed by
/// [`PdpService::metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PdpMetrics {
    /// Total `DurableLog::commit` transactions executed for event appends.
    pub commit_txns: u64,
    /// Total event records appended across all commit transactions.
    pub committed_events: u64,
    /// Largest number of event appends coalesced into a single commit transaction.
    pub max_batch_size: u64,
    /// Cumulative number of retained events replayed across `put_policies` calls.
    pub replayed_events_total: u64,
    /// Total successful standalone `set_meta` and `set_meta_batch` transactions.
    pub meta_commit_txns: u64,
    /// Latest total persisted IFC taint metadata size in bytes across all persisted taint keys.
    pub taint_state_bytes: u64,
    /// Cumulative serialized IFC taint metadata bytes written to durable storage.
    pub taint_meta_written_bytes: u64,
    /// Latest persisted delegation metadata size in bytes.
    pub deleg_state_bytes: u64,
    /// Cumulative count of `TaintManager` state/bucket clones performed.
    pub taint_clone_count: u64,
    /// Total `decide` calls completed on the read-lock security fast path.
    pub security_fastpath_decisions: u64,
    /// Total `decide` calls completed on the write-lock mutating security path.
    pub security_mutating_decisions: u64,
    /// Total `redb` immediate-durability commit transactions executed for decision audit appends.
    pub audit_commit_txns: u64,
    /// Total decision audit records persisted across all audit commit transactions.
    pub audit_committed_records: u64,
}

/// Read-only normalized snapshot of one active delegation obligation bound to an agent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObligationSnapshot {
    /// Delegation task identifier.
    pub task_id: String,
    /// Root delegation nonce associated with the task.
    pub root_nonce: String,
    /// Original delegating subject (user or root agent).
    pub origin_agent: String,
    /// Optional origin group identifier (empty string when unset).
    pub origin_group: String,
    /// Sorted, deduplicated confidentiality clearance patterns granted to the origin.
    pub clearance_patterns: Vec<String>,
    /// Remaining delegation hops permitted by the obligation token (`max_hops - caveats.len()`).
    pub max_remaining_hops: u8,
    /// Maximum persisted delegation risk score across origin, chain members, and bound agent.
    pub risk_score: u32,
    /// Effective obligation expiration timestamp in Unix nanoseconds.
    pub expires_at_ns: i64,
}

/// Read-only normalized snapshot of security state for differential verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecuritySnapshot {
    /// Tracked IFC objects keyed by normalized object key
    /// (`"inode:dev:ino:gen"`, `"path:..."`, `"msg:..."`, `"ext:host:path"`, `"mount:..."`).
    pub objects: BTreeMap<String, ObjectSnapshot>,
    /// Normalized filesystem path index mapping canonical paths to normalized object keys.
    pub path_index: BTreeMap<String, String>,
    /// Digest-bound declassification/endorsement overrides keyed by normalized object key,
    /// storing `(content_sha256, sorted_conf_tags, sorted_integ_tags)`.
    pub declassified_hashes: BTreeMap<String, (String, Vec<String>, Vec<String>)>,
    /// Cumulative typed-channel bit usage keyed by `"{agent_id}:{epoch}:{channel}"`, encoded in
    /// micro-bits (`(bits.max(0.0) * 1_000_000.0).round() as u64`).
    pub typed_channel_bits: BTreeMap<String, u64>,
    /// Sorted, deduplicated task IDs permanently closed in IFC taint state.
    pub taint_closed_tasks: Vec<String>,
    /// Sorted, deduplicated open, unexpired, unrevoked delegation task IDs.
    pub open_tasks: Vec<String>,
    /// Sorted, deduplicated closed, expired, or revoked delegation task IDs retained in
    /// delegation metadata.
    pub closed_tasks: Vec<String>,
    /// Active, unexpired, unrevoked delegation obligations grouped by `agent_id` (agents with
    /// zero active obligations omitted), sorted in ascending [`ObligationSnapshot`] order.
    pub active_obligations: BTreeMap<String, Vec<ObligationSnapshot>>,
    /// Sorted, deduplicated revoked delegation root nonces currently retained.
    pub revoked_nonces: Vec<String>,
}

/// Read-only normalized snapshot of one tracked IFC data object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSnapshot {
    /// Confidentiality tags on the object.
    pub conf: BTreeSet<String>,
    /// Integrity defect tags on the object.
    pub integ: BTreeSet<String>,
    /// Monotonic object version counter.
    pub version: u64,
}

/// Fatal initialization errors returned by [`PdpService::open`].
#[derive(Debug, thiserror::Error)]
pub enum PdpError {
    /// Embedded Box action/event schemas failed to load.
    #[error("schema error: {0}")]
    Schema(String),
    /// Durable log open, recovery, metadata commit, or pruning failed.
    #[error("storage error: {0}")]
    Storage(String),
    /// Initial or persisted policy failed compilation or shadow validation.
    #[error("policy error: {0}")]
    Policy(String),
    /// Dogwood authorizer initialization failed.
    #[error("engine error: {0}")]
    Engine(String),
}

#[derive(Debug)]
struct CompiledPolicy {
    lowered: LoweredPolicySet,
    stable_ids: bool,
    rules: Vec<PolicyRuleInfo>,
    risk_rules: HashSet<String>,
}

struct ActivePolicy {
    source: String,
    compiled: CompiledPolicy,
    generation: u64,
    policy_hash: String,
    registry_hash: String,
    model_hash: String,
    /// Whether any temporal leaf may apply to, or observe, `fs:read` (fail-closed).
    ro_runtime_temporal_sensitive: bool,
    /// Whether any rule across ANY action references dynamic context fields (`Box::Role`,
    /// `direct_roles`, `conf*`, `integ*`, `payload_*`, `res_*`, `transition`, `delegation`, etc.).
    references_dynamic_context: bool,
    /// Whether any rule whose action constraint can match `fs:read` references dynamic context
    /// fields (used to gate `ro_runtime_cacheable`).
    ro_runtime_dynamic_sensitive: bool,
    created_at_ns: i64,
    author: Option<String>,
    comment: Option<String>,
    restored_from: Option<u64>,
    poisoned: Option<String>,
}

impl ActivePolicy {
    #[allow(clippy::too_many_arguments)]
    fn new(
        source: String,
        compiled: CompiledPolicy,
        generation: u64,
        registry_hash: String,
        schema_hash: &str,
        runtime_controls_hash: &str,
    ) -> Self {
        Self::new_with_meta(
            source,
            compiled,
            generation,
            registry_hash,
            schema_hash,
            runtime_controls_hash,
            now_ns(),
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_meta(
        source: String,
        compiled: CompiledPolicy,
        generation: u64,
        registry_hash: String,
        schema_hash: &str,
        runtime_controls_hash: &str,
        created_at_ns: i64,
        author: Option<String>,
        comment: Option<String>,
        restored_from: Option<u64>,
    ) -> Self {
        let policy_hash = compiled.lowered.version_hash().to_owned();
        let model_hash = compute_model_hash(
            &registry_hash,
            &policy_hash,
            schema_hash,
            runtime_controls_hash,
        );
        Self {
            ro_runtime_temporal_sensitive: policy_temporal_affects_fs_read(
                &compiled.lowered,
                &source,
            ),
            references_dynamic_context: policy_references_dynamic_context(&compiled.lowered),
            ro_runtime_dynamic_sensitive: policy_fs_read_references_dynamic_context(
                &compiled.lowered,
            ),
            source,
            policy_hash,
            registry_hash,
            model_hash,
            compiled,
            generation,
            created_at_ns,
            author,
            comment,
            restored_from,
            poisoned: None,
        }
    }

    fn to_history_entry(
        &self,
        documents: Option<Vec<PersistedPolicyDocument>>,
        registry: Option<RegistryConfig>,
    ) -> PolicyHistoryEntry {
        PolicyHistoryEntry {
            generation: self.generation,
            policy_hash: self.policy_hash.clone(),
            registry_hash: self.registry_hash.clone(),
            model_hash: self.model_hash.clone(),
            rule_count: self.compiled.rules.len(),
            stable_ids: self.compiled.stable_ids,
            created_at_ns: self.created_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            restored_from: self.restored_from,
            source: self.source.clone(),
            documents,
            registry,
        }
    }
}

type ReservationKey = (String, String);

#[derive(Debug, Clone)]
struct InFlightReservation {
    ts_ns: i64,
    bytes: u64,
    task_ids: Vec<String>,
}

struct ClosedTaskSettlement {
    closed_task_ids: Vec<String>,
    err: ApiError,
}

#[derive(Default)]
struct GroupEgressBudget {
    completed: VecDeque<(i64, u64)>,
    // Actual responses can exceed their estimates, including the entire u64 budget.
    completed_bytes: u128,
    in_flight: HashMap<ReservationKey, InFlightReservation>,
    in_flight_order: VecDeque<(ReservationKey, i64)>,
    reserved_bytes: u64,
}

impl GroupEgressBudget {
    fn restore(
        &mut self,
        mut reservations: Vec<PersistedReservation>,
        history: &GroupHistory,
        now: i64,
        config: EgressBudgetConfig,
    ) -> Result<(), String> {
        let cutoff = now.saturating_sub(config.reservation_ttl_ns);
        reservations.sort_unstable_by_key(|r| r.ts_ns);
        for r in reservations {
            if r.ts_ns >= cutoff {
                self.reserve((r.agent_id, r.request_id), r.ts_ns, r.bytes, r.task_ids)?;
            }
        }
        let cutoff = now.saturating_sub(config.window_ns);
        for entry in &history.retained {
            let event = &entry.event;
            if event.action() != ACTION_HTTP_REQUEST
                || !matches!(event.kind(), KIND_RESPONSE | KIND_ERROR)
            {
                continue;
            }
            if let (Some(agent), Some(request)) = (
                extract_entity_id(event, "principal"),
                extract_request_id(event),
            ) {
                self.settle((agent, request), entry.ts_ns);
            }
            if event.kind() == KIND_RESPONSE
                && entry.ts_ns >= cutoff
                && let Some(bytes) = body_bytes(event)
            {
                self.complete(entry.ts_ns, bytes);
            }
        }
        Ok(())
    }

    fn expire(&mut self, now: i64, config: EgressBudgetConfig) {
        let cutoff = now.saturating_sub(config.window_ns);
        while self.completed.front().is_some_and(|&(ts, _)| ts < cutoff) {
            let (_, bytes) = self.completed.pop_front().unwrap();
            self.completed_bytes -= u128::from(bytes);
        }
        let cutoff = now.saturating_sub(config.reservation_ttl_ns);
        while self
            .in_flight_order
            .front()
            .is_some_and(|&(_, ts)| ts < cutoff)
        {
            let (key, ts) = self.in_flight_order.pop_front().unwrap();
            if self.in_flight.get(&key).is_some_and(|rec| rec.ts_ns == ts) {
                self.settle(key, ts);
            }
        }
    }

    fn settle(&mut self, key: ReservationKey, ts: i64) {
        if let Entry::Occupied(entry) = self.in_flight.entry(key)
            && entry.get().ts_ns <= ts
        {
            self.reserved_bytes -= entry.remove().bytes;
        }
    }

    fn rollback_reservation(&mut self, key: &ReservationKey, ts: i64) {
        if let Entry::Occupied(entry) = self.in_flight.entry(key.clone())
            && entry.get().ts_ns == ts
        {
            self.reserved_bytes -= entry.remove().bytes;
        }
        self.in_flight_order
            .retain(|(k, t)| !(k == key && *t == ts));
    }

    fn reserve(
        &mut self,
        key: ReservationKey,
        ts: i64,
        bytes: u64,
        task_ids: Vec<String>,
    ) -> Result<(), String> {
        let Entry::Vacant(entry) = self.in_flight.entry(key) else {
            return Err("duplicate persisted reservation".into());
        };
        self.reserved_bytes = self
            .reserved_bytes
            .checked_add(bytes)
            .ok_or("reservation overflow")?;
        self.in_flight_order.push_back((entry.key().clone(), ts));
        entry.insert(InFlightReservation {
            ts_ns: ts,
            bytes,
            task_ids,
        });
        Ok(())
    }

    fn encode_in_flight(&self) -> Result<Vec<u8>, String> {
        let reservations: Vec<_> = self
            .in_flight
            .iter()
            .map(|((agent, request), rec)| PersistedReservation {
                agent_id: agent.clone(),
                request_id: request.clone(),
                ts_ns: rec.ts_ns,
                bytes: rec.bytes,
                task_ids: rec.task_ids.clone(),
            })
            .collect();
        serde_json::to_vec(&reservations).map_err(|err| err.to_string())
    }

    /// Computes the serialized post-settlement `in_flight` snapshot without mutating `self`,
    /// returning `Ok(Some(bytes))` only when expiring/settling removes at least one entry.
    fn stage_settled_in_flight(
        &self,
        key: &ReservationKey,
        ts: i64,
        config: EgressBudgetConfig,
    ) -> Result<Option<Vec<u8>>, String> {
        let ttl_cutoff = ts.saturating_sub(config.reservation_ttl_ns);
        let mut removed_any = false;
        let mut remaining = Vec::with_capacity(self.in_flight.len());
        for (k, rec) in &self.in_flight {
            let expired = rec.ts_ns < ttl_cutoff;
            let settled = k == key && rec.ts_ns <= ts;
            if expired || settled {
                removed_any = true;
            } else {
                remaining.push(PersistedReservation {
                    agent_id: k.0.clone(),
                    request_id: k.1.clone(),
                    ts_ns: rec.ts_ns,
                    bytes: rec.bytes,
                    task_ids: rec.task_ids.clone(),
                });
            }
        }
        if !removed_any {
            return Ok(None);
        }
        serde_json::to_vec(&remaining)
            .map(Some)
            .map_err(|err| err.to_string())
    }

    fn complete(&mut self, ts: i64, bytes: u64) {
        self.completed.push_back((ts, bytes));
        self.completed_bytes = self
            .completed_bytes
            .checked_add(u128::from(bytes))
            .expect("a deque of u64 charges fits in u128");
    }
}

fn body_bytes(event: &Event) -> Option<u64> {
    match event.field("input", "body_bytes") {
        Some(Value::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
}

struct GroupShard {
    authorizer: Authorizer,
    history: Arc<Mutex<GroupHistory>>,
    commit_mode: CommitModeSlot,
    egress_budget: GroupEgressBudget,
}

impl GroupShard {
    fn submit(&mut self, event: &Event) -> Result<Option<AuthorizerResponse>, ApiError> {
        let result = self.authorizer.submit(event);
        if let Some(reject) = lock(&self.history).last_reject.take() {
            return Err(match reject {
                GroupReject::CapacityExceeded => ApiError::new(
                    error_code::GROUP_CAPACITY_EXCEEDED,
                    "group retention capacity exceeded",
                ),
                GroupReject::Storage(reason) => {
                    ApiError::new(error_code::STORAGE_UNAVAILABLE, reason)
                }
            });
        }
        result.map_err(|err| match err {
            Rejection::Unavailable { reason } => {
                ApiError::new(error_code::STORAGE_UNAVAILABLE, reason)
            }
            Rejection::Nonconforming { reason } => ApiError::with_details(
                error_code::EVENT_NONCONFORMING,
                format!("nonconforming event: {reason}"),
                vec![reason],
            ),
            other => ApiError::new(error_code::INTERNAL_ERROR, other.to_string()),
        })
    }

    fn submit_with_meta(
        &mut self,
        event: &Event,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<Option<AuthorizerResponse>, ApiError> {
        {
            let mut mode = lock(&self.commit_mode);
            mode.defer_commit = false;
            mode.deferred = None;
            mode.pending_meta = meta_entries;
        }
        let result = self.submit(event);
        // Always clear staged metadata in case conformance validation rejected before `try_observe`.
        lock(&self.commit_mode).pending_meta.clear();
        result
    }

    fn submit_deferred(
        &mut self,
        event: &Event,
    ) -> Result<(Option<AuthorizerResponse>, Option<DeferredEvent>), ApiError> {
        {
            let mut mode = lock(&self.commit_mode);
            mode.defer_commit = true;
            mode.deferred = None;
            mode.pending_meta.clear();
        }
        let result = self.submit(event);
        let deferred = {
            let mut mode = lock(&self.commit_mode);
            mode.defer_commit = false;
            mode.deferred.take()
        };
        result.map(|resp| (resp, deferred))
    }

    fn commit_deferred_with_meta(
        &mut self,
        log: &BatchLog,
        retention: RetentionConfig,
        deferred: DeferredEvent,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<u64, ApiError> {
        commit_deferred_event(log, &self.history, retention, deferred, meta_entries).map_err(
            |reject| match reject {
                GroupReject::CapacityExceeded => ApiError::new(
                    error_code::GROUP_CAPACITY_EXCEEDED,
                    "group retention capacity exceeded",
                ),
                GroupReject::Storage(reason) => {
                    ApiError::new(error_code::STORAGE_UNAVAILABLE, reason)
                }
            },
        )
    }

    fn commit_deferred_many_with_meta(
        &mut self,
        log: &BatchLog,
        retention: RetentionConfig,
        deferred_events: Vec<DeferredEvent>,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<u64>, ApiError> {
        commit_deferred_events(log, &self.history, retention, deferred_events, meta_entries)
            .map_err(|reject| match reject {
                GroupReject::CapacityExceeded => ApiError::new(
                    error_code::GROUP_CAPACITY_EXCEEDED,
                    "group retention capacity exceeded",
                ),
                GroupReject::Storage(reason) => {
                    ApiError::new(error_code::STORAGE_UNAVAILABLE, reason)
                }
            })
    }

    fn rollback_authorizer(
        &mut self,
        policy: &ActivePolicy,
        log: &Arc<BatchLog>,
        retention: RetentionConfig,
    ) -> Result<(), String> {
        let mut shadow = PdpService::shadow(policy, self.history.clone(), log, retention)?;
        shadow.replay(&lock(&self.history).retained);
        self.authorizer = shadow.authorizer;
        self.commit_mode = shadow.commit_mode;
        Ok(())
    }
}

struct Shadow {
    authorizer: Authorizer,
    monitor: Arc<Mutex<LocalTemporalEngine>>,
    commit_mode: CommitModeSlot,
    last_offset: Option<u64>,
}

impl Shadow {
    fn replay(&mut self, entries: &VecDeque<RetainedEntry>) -> usize {
        let start = entries.partition_point(|e| Some(e.offset) <= self.last_offset);
        let mut monitor = lock(&self.monitor);
        for entry in entries.range(start..) {
            monitor.observe(&entry.event);
            self.last_offset = Some(entry.offset);
        }
        entries.len() - start
    }
}

type Shard = Arc<Mutex<GroupShard>>;
type AdmittedDeleteKey = (String, String, String);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmittedDeletePermit {
    agent_id: String,
    group_id: String,
    request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    normalized_path: Option<String>,
    ts_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_object_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_object_version: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAdmittedDeletes {
    v: u8,
    permits: Vec<AdmittedDeletePermit>,
}

#[derive(Default, Clone)]
struct AdmittedDeleteStore {
    entries: BTreeMap<AdmittedDeleteKey, AdmittedDeletePermit>,
    order: VecDeque<(i64, AdmittedDeleteKey)>,
}

impl AdmittedDeleteStore {
    fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Self, String> {
        let Some(raw) = bytes else {
            return Ok(Self::default());
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_ADMITTED_DELETES}` metadata: empty payload"
            ));
        }
        let persisted: PersistedAdmittedDeletes = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_ADMITTED_DELETES}` metadata: {err}"))?;
        if persisted.v != ADMITTED_DELETES_VERSION {
            return Err(format!(
                "unsupported `{META_ADMITTED_DELETES}` metadata version {} (expected {ADMITTED_DELETES_VERSION})",
                persisted.v
            ));
        }
        let mut store = Self::default();
        let mut permits = persisted.permits;
        permits.sort_by_key(|p| p.ts_ns);
        for permit in permits {
            if permit.agent_id.trim().is_empty()
                || permit.group_id.trim().is_empty()
                || permit.request_id.trim().is_empty()
            {
                return Err(format!(
                    "corrupt `{META_ADMITTED_DELETES}` metadata: empty permit identity field"
                ));
            }
            store.insert_in_place(permit);
        }
        Ok(store)
    }

    fn reconcile_recorded_deletes(&mut self, entries: &VecDeque<RetainedEntry>) -> bool {
        let mut removed_any = false;
        for entry in entries {
            let ev = &entry.event;
            if ev.action() != ACTION_FS_DELETE || !matches!(ev.kind(), KIND_RESPONSE | KIND_ERROR) {
                continue;
            }
            if let (Some(agent), Some(group), Some(req_id)) = (
                extract_entity_id(ev, "principal"),
                extract_entity_id(ev, "resource"),
                extract_request_id(ev),
            ) && self.entries.remove(&(agent, group, req_id)).is_some()
            {
                removed_any = true;
            }
        }
        if removed_any {
            self.order
                .retain(|(ts, k)| self.entries.get(k).is_some_and(|rec| rec.ts_ns == *ts));
        }
        removed_any
    }

    fn insert_in_place(&mut self, permit: AdmittedDeletePermit) {
        let key = (
            permit.agent_id.clone(),
            permit.group_id.clone(),
            permit.request_id.clone(),
        );
        let ts_ns = permit.ts_ns;
        self.entries.insert(key.clone(), permit);
        self.order.push_back((ts_ns, key));
        while self.entries.len() > MAX_ADMITTED_REQUESTS {
            let Some((ord_ts, ord_key)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&ord_key)
                .is_some_and(|rec| rec.ts_ns == ord_ts)
            {
                self.entries.remove(&ord_key);
            }
        }
        if self.order.len() > MAX_ADMITTED_REQUESTS.saturating_mul(2) {
            self.order
                .retain(|(ts, k)| self.entries.get(k).is_some_and(|rec| rec.ts_ns == *ts));
        }
    }

    fn serialize_bytes(&self) -> Result<Vec<u8>, String> {
        let permits: Vec<AdmittedDeletePermit> = self.entries.values().cloned().collect();
        serde_json::to_vec(&PersistedAdmittedDeletes {
            v: ADMITTED_DELETES_VERSION,
            permits,
        })
        .map_err(|err| format!("failed to serialize `{META_ADMITTED_DELETES}`: {err}"))
    }

    fn stage_insert(&self, permit: AdmittedDeletePermit) -> Result<(Self, Vec<u8>), String> {
        let mut next = self.clone();
        next.insert_in_place(permit);
        let bytes = next.serialize_bytes()?;
        Ok((next, bytes))
    }

    fn stage_remove(&self, key: &AdmittedDeleteKey) -> Result<Option<(Self, Vec<u8>)>, String> {
        if !self.entries.contains_key(key) {
            return Ok(None);
        }
        let mut next = self.clone();
        next.entries.remove(key);
        next.order
            .retain(|(ts, k)| next.entries.get(k).is_some_and(|rec| rec.ts_ns == *ts));
        let bytes = next.serialize_bytes()?;
        Ok(Some((next, bytes)))
    }

    fn get_matching(
        &self,
        key: &AdmittedDeleteKey,
        expected_path: Option<&str>,
    ) -> Option<AdmittedDeletePermit> {
        let rec = self.entries.get(key)?;
        let matches_path = match expected_path {
            Some(path) => rec.normalized_path.as_deref() == Some(path),
            None => rec.normalized_path.is_none(),
        };
        matches_path.then(|| rec.clone())
    }
}

fn read<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

fn storage_error(reason: String) -> ApiError {
    ApiError::new(error_code::STORAGE_ERROR, reason)
}

struct LockWaiterGuard<'a>(&'a AtomicUsize);

impl<'a> LockWaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for LockWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

type SyncHook = Arc<dyn Fn() + Send + Sync>;

/// Centralized stateful Dogwood policy decision point backed by a durable log.
pub struct PdpService {
    schemas: BoxSchemas,
    // Declared before `batch_log` so the independent audit `redb` handle closes before
    // `BatchLogInner::drop` signals `debug_storage_close_waiter` on restart.
    audit: Arc<AuditStore>,
    audit_bg_prune: Arc<(Mutex<usize>, Condvar)>,
    audit_tx: broadcast::Sender<Arc<DecisionAuditRecord>>,
    batch_log: Arc<BatchLog>,
    retention: RetentionConfig,
    egress_budget: Option<EgressBudgetConfig>,
    options: RuntimeOptions,
    ro_runtime: RoRuntimeCacheConfig,
    runtime_controls: RuntimeControlsConfig,
    runtime_controls_hash: String,
    ifc_explicit: bool,
    heartbeat_ttl_ns: i64,
    last_ts_ns: AtomicI64,
    replayed_events_total: AtomicU64,
    security_fastpath_decisions: AtomicU64,
    security_mutating_decisions: AtomicU64,
    poisoned_flag: AtomicBool,
    policy_lock_waiters: AtomicUsize,
    policy_lock_contentions: AtomicUsize,
    fail_next_policy_swap_partial: AtomicBool,
    // Leaf lock: only locked briefly to clone/replace the optional hook; never held across hook().
    pre_poison_sync_hook: Mutex<Option<SyncHook>>,
    // Strict acyclic lock order:
    // global_gate -> update_lock -> policy_swap -> security_eval_lock -> delegation -> taint -> shards -> GroupShard -> GroupHistory -> BatchLog writer.
    // `admitted_requests`, `audit`, `registry`, `quarantine`, `dynamic_tokens`, `policy_history`,
    // `policy_documents`, `world`, and `completions` are leaf locks (never hold any of them
    // while acquiring another `PdpService` lock; only `BatchLog` writes may occur under leaf write locks).
    // Never acquire `delegation` or `taint` locks while holding `shards`, `GroupShard`, or `GroupHistory`.
    global_gate: Option<Mutex<()>>,
    update_lock: Mutex<()>,
    policy_swap: RwLock<ActivePolicy>,
    security_eval_lock: RwLock<()>,
    delegation: Option<DelegationManager>,
    taint: TaintManager,
    shards: RwLock<HashMap<String, Shard>>,
    admitted_requests: Mutex<AdmittedDeleteStore>,
    registry: AgentRegistry,
    quarantine: QuarantineStore,
    dynamic_tokens: DynamicTokenStore,
    policy_history: PolicyHistoryStore,
    policy_documents: PolicyDocumentStore,
    world: Arc<RegistryStore>,
    completions: FileCompletionStore,
    #[cfg(test)]
    before_replay: Option<Box<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    fail_next_authorizer_rollback: AtomicBool,
    #[cfg(test)]
    before_authorizer_rollback: Mutex<Option<SyncHook>>,
}

impl PdpService {
    /// Opens a persistent or ephemeral PDP and replays all unexpired events by group.
    pub fn open(config: PdpConfig) -> Result<Self, PdpError> {
        Self::open_with_options(config, RuntimeOptions::default())
    }

    /// Opens a persistent or ephemeral PDP with custom [`RuntimeOptions`] and replays all unexpired
    /// events by group.
    pub fn open_with_options(config: PdpConfig, options: RuntimeOptions) -> Result<Self, PdpError> {
        Self::open_with_security(config, options, SecurityConfig::default())
    }

    /// Opens a persistent or ephemeral PDP with custom [`RuntimeOptions`] and optional
    /// delegation/IFC [`SecurityConfig`], failing closed on corrupt persisted security metadata.
    pub fn open_with_security(
        config: PdpConfig,
        options: RuntimeOptions,
        security: SecurityConfig,
    ) -> Result<Self, PdpError> {
        Self::open_with_control_plane(config, options, security, ControlPlaneConfig::default())
    }

    /// Opens a persistent or ephemeral PDP with full runtime, security, and control-plane settings
    /// and the default [`RoRuntimeCacheConfig`].
    pub fn open_with_control_plane(
        config: PdpConfig,
        options: RuntimeOptions,
        security: SecurityConfig,
        control_plane: ControlPlaneConfig,
    ) -> Result<Self, PdpError> {
        Self::open_with_ro_runtime_cache(
            config,
            options,
            security,
            control_plane,
            RoRuntimeCacheConfig::default(),
        )
    }

    /// Opens a persistent or ephemeral PDP with full runtime, security, control-plane, and
    /// read-only runtime cache eligibility settings.
    pub fn open_with_ro_runtime_cache(
        config: PdpConfig,
        options: RuntimeOptions,
        security: SecurityConfig,
        control_plane: ControlPlaneConfig,
        ro_runtime: RoRuntimeCacheConfig,
    ) -> Result<Self, PdpError> {
        Self::open_with_layered_config(
            config,
            options,
            security,
            control_plane,
            ro_runtime,
            LayeredBootstrapConfig::default(),
        )
    }

    /// Opens a persistent or ephemeral PDP with full runtime, security, control-plane,
    /// read-only runtime cache eligibility, and optional three-layer policy/role/resource-group
    /// bootstrap configuration.
    pub fn open_with_layered_config(
        config: PdpConfig,
        options: RuntimeOptions,
        security: SecurityConfig,
        control_plane: ControlPlaneConfig,
        ro_runtime: RoRuntimeCacheConfig,
        layered: LayeredBootstrapConfig,
    ) -> Result<Self, PdpError> {
        ro_runtime.validate().map_err(PdpError::Policy)?;
        if config.initial_policy.is_some() && layered.initial_documents.is_some() {
            return Err(PdpError::Policy(
                "initial_policy and initial_documents are mutually exclusive".to_string(),
            ));
        }
        if config.override_policy
            && config.initial_policy.is_none()
            && layered.initial_documents.is_none()
            && layered.roles_config.is_none()
            && security.registry.is_none()
        {
            return Err(PdpError::Policy(
                "override_policy requires initial_policy, initial_documents, registry, or roles_config to be provided".to_string(),
            ));
        }
        if let Some(budget) = config.egress_budget {
            if budget.window_ns <= 0 || budget.reservation_ttl_ns <= 0 {
                return Err(PdpError::Policy(
                    "egress budget window and reservation TTL must be positive".into(),
                ));
            }
            if config.retention.retention_ns < budget.window_ns.max(budget.reservation_ttl_ns) {
                return Err(PdpError::Policy(
                    "retention must cover the egress budget window and reservation TTL".into(),
                ));
            }
        }
        let mut runtime_controls = security.runtime_controls.unwrap_or_default();
        runtime_controls.retention_secs = if config.retention.retention_ns > 0 {
            u64::try_from(config.retention.retention_ns)
                .unwrap_or(0)
                .div_ceil(u64::try_from(NANOS_PER_SEC).unwrap_or(1))
        } else {
            0
        };
        runtime_controls.max_retained_events = config.retention.max_retained_events;
        runtime_controls.max_retained_bytes = config.retention.max_retained_bytes;
        runtime_controls.audit_retention_days = control_plane.audit_retention_days;
        runtime_controls.heartbeat_ttl_secs = control_plane.heartbeat_ttl_secs;
        runtime_controls.policy_history_limit = control_plane.policy_history_limit;
        runtime_controls.ro_runtime_prefixes = ro_runtime.prefixes.clone();
        if let Some(budget) = config.egress_budget {
            runtime_controls.egress_budget_max_bytes = Some(budget.max_bytes);
            runtime_controls.egress_budget_window_secs =
                Some(retention_secs(budget.window_ns));
        }
        if let Some(ref deleg_cfg) = security.delegation {
            runtime_controls.risk_threshold = deleg_cfg.risk_threshold;
            runtime_controls.risk_window_secs = if deleg_cfg.risk_window_ns <= 0 {
                0
            } else {
                retention_secs(deleg_cfg.risk_window_ns)
            };
        }
        runtime_controls.validate().map_err(PdpError::Policy)?;
        let runtime_controls_hash = runtime_controls.canonical_hash();
        let schemas = load_box_schemas().map_err(PdpError::Schema)?;
        let log = match &config.db_path {
            Some(path) => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|err| PdpError::Storage(format!("create db parent dir: {err}")))?;
                }
                DurableLog::open(path).map_err(|err| PdpError::Storage(err.to_string()))?
            }
            None => DurableLog::ephemeral().map_err(|err| PdpError::Storage(err.to_string()))?,
        };
        let now = now_ns();
        let mut recovered =
            recover_from_log_at(&log, config.db_path.as_deref(), now, config.retention)
                .map_err(PdpError::Storage)?;
        let last_ts_ns = recovered.max_ts_ns;
        let boot_ts_ns = now.max(last_ts_ns);
        let batch_log = Arc::new(
            BatchLog::start(Arc::new(log), &recovered, options.max_commit_batch)
                .map_err(PdpError::Storage)?,
        );

        let recovered_docs = PolicyDocumentStore::from_persisted(recovered.policy_documents)
            .map_err(PdpError::Storage)?;
        let completions = FileCompletionStore::from_persisted(recovered.completions)
            .map_err(PdpError::Storage)?;

        let policy_history = PolicyHistoryStore::from_persisted(
            recovered.policy_history,
            control_plane.policy_history_limit,
        )
        .map_err(PdpError::Storage)?;

        let recovered_had_policy = recovered.policy_source.is_some();
        let has_policy_override_source =
            config.initial_policy.is_some() || layered.initial_documents.is_some();
        let (
            policy_source,
            mut initial_generation,
            mut should_persist,
            mut override_prev,
            initial_docs,
        ) = match recovered.policy_source {
            Some(persisted) if !config.override_policy || !has_policy_override_source => {
                let docs = match recovered_docs {
                    Some(store) => store.snapshot(),
                    None => synthesize_legacy_docs(
                        &persisted,
                        &schemas,
                        config.retention.retention_ns,
                        policy_history
                            .find_entry(recovered.policy_generation)
                            .map_or(last_ts_ns, |e| e.created_at_ns),
                    ),
                };
                (persisted, recovered.policy_generation, false, None, docs)
            }
            Some(persisted) => {
                let prev_docs = match recovered_docs {
                    Some(store) => store.snapshot(),
                    None => synthesize_legacy_docs(
                        &persisted,
                        &schemas,
                        config.retention.retention_ns,
                        policy_history
                            .find_entry(recovered.policy_generation)
                            .map_or(last_ts_ns, |e| e.created_at_ns),
                    ),
                };
                if let Some(init_docs) = layered.initial_documents {
                    let (desired_docs, desired_src) = build_initial_policy_documents(
                        init_docs,
                        &schemas,
                        config.retention.retention_ns,
                        boot_ts_ns,
                    )?;
                    let same_docs = prev_docs.len() == desired_docs.len()
                        && prev_docs.iter().zip(&desired_docs).all(|(a, b)| {
                            a.id == b.id
                                && a.layer == b.layer
                                && a.enabled == b.enabled
                                && a.priority == b.priority
                                && a.source == b.source
                        });
                    if desired_src == persisted && same_docs {
                        (persisted, recovered.policy_generation, false, None, prev_docs)
                    } else {
                        (
                            desired_src,
                            recovered.policy_generation.saturating_add(1),
                            true,
                            Some((persisted, recovered.policy_generation, prev_docs)),
                            desired_docs,
                        )
                    }
                } else {
                    let desired = config.initial_policy.unwrap_or_default();
                    if desired == persisted {
                        (persisted, recovered.policy_generation, false, None, prev_docs)
                    } else {
                        let desired_compiled = compile_and_shadow_validate(
                            &desired,
                            &schemas,
                            config.retention.retention_ns,
                        )
                        .map_err(|err| PdpError::Policy(err.to_string()))?;
                        let desired_docs = if desired.is_empty() {
                            Vec::new()
                        } else {
                            vec![PersistedPolicyDocument::from_legacy_single(
                                desired.clone(),
                                desired_compiled.rules,
                                boot_ts_ns,
                                None,
                                Some("startup --override-policy".to_string()),
                            )]
                        };
                        (
                            desired,
                            recovered.policy_generation.saturating_add(1),
                            true,
                            Some((persisted, recovered.policy_generation, prev_docs)),
                            desired_docs,
                        )
                    }
                }
            }
            None => {
                if let Some(init_docs) = layered.initial_documents {
                    let (desired_docs, desired_src) = build_initial_policy_documents(
                        init_docs,
                        &schemas,
                        config.retention.retention_ns,
                        boot_ts_ns,
                    )?;
                    (desired_src, 0, true, None, desired_docs)
                } else {
                    let desired = config.initial_policy.unwrap_or_default();
                    let desired_compiled = compile_and_shadow_validate(
                        &desired,
                        &schemas,
                        config.retention.retention_ns,
                    )
                    .map_err(|err| PdpError::Policy(err.to_string()))?;
                    let desired_docs = if desired.is_empty() {
                        Vec::new()
                    } else {
                        vec![PersistedPolicyDocument::from_legacy_single(
                            desired.clone(),
                            desired_compiled.rules,
                            boot_ts_ns,
                            None,
                            None,
                        )]
                    };
                    (desired, 0, true, None, desired_docs)
                }
            }
        };

        let compiled =
            compile_and_shadow_validate(&policy_source, &schemas, config.retention.retention_ns)
                .map_err(|err| PdpError::Policy(err.to_string()))?;
        let policy_documents = PolicyDocumentStore::from_docs(initial_docs);

        let non_ambient_agents = security
            .delegation
            .as_ref()
            .map(|cfg| cfg.non_ambient_agents.clone())
            .unwrap_or_default();
        let ifc_explicit = security.ifc_enabled
            || security.registry.is_some()
            || !security.legacy_sources.is_empty();

        let override_registry_requested = config.override_policy
            && (security.registry.is_some() || layered.roles_config.is_some());
        let prev_persisted_registry = if override_registry_requested {
            recovered
                .registry
                .as_deref()
                .map(RegistryStore::decode_persisted_snapshot)
                .transpose()
                .map_err(PdpError::Storage)?
        } else {
            None
        };
        let (persisted_registry_input, persisted_roles_input, persisted_groups_input) =
            if override_registry_requested {
                (None, None, None)
            } else {
                (
                    recovered.registry,
                    recovered.roles,
                    recovered.resource_groups,
                )
            };
        let (world_store, registry_needs_persist) = RegistryStore::recover_or_bootstrap(
            persisted_registry_input,
            persisted_roles_input,
            persisted_groups_input,
            security.registry,
            security.legacy_sources,
            layered.roles_config.as_ref(),
            &non_ambient_agents,
            boot_ts_ns,
        )
        .map_err(classify_security_open_error)?;
        let world = Arc::new(world_store);
        let mut staged_bootstrap_meta: Vec<(String, Vec<u8>)> = Vec::new();
        let initial_registry_hash = world.registry_hash();
        let registry_override_changed = override_registry_requested
            && recovered_had_policy
            && registry_needs_persist
            && prev_persisted_registry
                .as_ref()
                .is_none_or(|(_, prev_hash)| prev_hash != &initial_registry_hash);
        if registry_override_changed && !should_persist {
            initial_generation = recovered.policy_generation.saturating_add(1);
            should_persist = true;
            override_prev = Some((
                policy_source.clone(),
                recovered.policy_generation,
                policy_documents.snapshot(),
            ));
        }

        let approval_key = security
            .approval_key
            .or_else(|| {
                security
                    .delegation
                    .as_ref()
                    .and_then(|cfg| cfg.keys.get(&cfg.active_kid).cloned())
            })
            .unwrap_or_default();

        let delegation = match security.delegation {
            Some(deleg_cfg) => Some(
                DelegationManager::open_recovered(
                    deleg_cfg,
                    recovered.delegation_state,
                    Arc::clone(&batch_log),
                    schemas.clone(),
                    &policy_source,
                    config.retention.retention_ns,
                    options.bench_options,
                )
                .map_err(classify_security_open_error)?,
            ),
            None => {
                if !recovered.delegation_state.is_empty() {
                    let _ = DelegationManager::open_recovered(
                        DelegationConfig::default(),
                        recovered.delegation_state,
                        Arc::clone(&batch_log),
                        schemas.clone(),
                        "",
                        config.retention.retention_ns,
                        options.bench_options,
                    )
                    .map_err(PdpError::Storage)?;
                }
                None
            }
        };

        let taint = TaintManager::open_recovered(
            runtime_controls.clone(),
            Arc::clone(&world),
            recovered.taint_state,
            Arc::clone(&batch_log),
            approval_key,
            options.bench_options,
        )
        .map_err(classify_security_open_error)?;

        let mut admitted_deletes = AdmittedDeleteStore::from_persisted(recovered.admitted_deletes)
            .map_err(PdpError::Storage)?;
        let dynamic_tokens = DynamicTokenStore::from_persisted(recovered.dynamic_tokens)
            .map_err(PdpError::Storage)?;
        let quarantine = QuarantineStore::from_persisted(recovered.quarantined_agents)
            .map_err(PdpError::Storage)?;
        if let Some(ref dm) = delegation {
            dm.sync_quarantined_agents(&quarantine.quarantined_agents())
                .map_err(|err| PdpError::Storage(err.to_string()))?;
        }
        let audit = AuditStore::open_with_max_batch(
            config.db_path.as_deref(),
            control_plane.audit_retention_ns(),
            now,
            options.max_commit_batch,
        )
        .map_err(PdpError::Storage)?;
        let (audit_tx, _) = broadcast::channel(control_plane.audit_stream_capacity.max(1));
        let registry = AgentRegistry::default();
        let seed_window = config
            .retention
            .retention_ns
            .max(control_plane.heartbeat_ttl_ns())
            .max(0);
        for (agent_id, group_id, ts_ns, generation) in
            audit.recent_agent_observations(now.saturating_sub(seed_window))
        {
            registry.touch_passive(&agent_id, &group_id, ts_ns, generation);
        }
        if admitted_deletes.reconcile_recorded_deletes(&recovered.entries) {
            let bytes = admitted_deletes
                .serialize_bytes()
                .map_err(PdpError::Storage)?;
            staged_bootstrap_meta.push((META_ADMITTED_DELETES.to_string(), bytes));
        }

        let policy = if should_persist {
            let comment = override_prev
                .as_ref()
                .map(|_| "startup --override-policy".to_string());
            ActivePolicy::new_with_meta(
                policy_source,
                compiled,
                initial_generation,
                initial_registry_hash.clone(),
                &schemas.schema_hash,
                &runtime_controls_hash,
                boot_ts_ns,
                None,
                comment,
                None,
            )
        } else if let Some(archived) = policy_history.find_entry(initial_generation) {
            ActivePolicy::new_with_meta(
                policy_source,
                compiled,
                initial_generation,
                initial_registry_hash.clone(),
                &schemas.schema_hash,
                &runtime_controls_hash,
                archived.created_at_ns,
                archived.author,
                archived.comment,
                archived.restored_from,
            )
        } else {
            ActivePolicy::new(
                policy_source,
                compiled,
                initial_generation,
                initial_registry_hash.clone(),
                &schemas.schema_hash,
                &runtime_controls_hash,
            )
        };

        if should_persist {
            let active_docs_snap = policy_documents.snapshot();
            let active_reg_snap = world.config();
            let (prev_reg_snap, prev_reg_hash) = match prev_persisted_registry {
                Some((reg, hash)) => (reg, hash),
                None => (active_reg_snap.clone(), initial_registry_hash.clone()),
            };
            let (next_history, history_bytes) =
                if let Some((prev_src, prev_gen, prev_docs)) = override_prev {
                    let prev_entry = match policy_history.find_entry(prev_gen) {
                        Some(existing) => existing,
                        None => match compile_and_shadow_validate(
                            &prev_src,
                            &schemas,
                            config.retention.retention_ns,
                        ) {
                            Ok(prev_compiled) => {
                                let ph = prev_compiled.lowered.version_hash().to_owned();
                                let mh = compute_model_hash(
                                    &prev_reg_hash,
                                    &ph,
                                    &schemas.schema_hash,
                                    &runtime_controls_hash,
                                );
                                PolicyHistoryEntry {
                                    generation: prev_gen,
                                    policy_hash: ph,
                                    registry_hash: prev_reg_hash.clone(),
                                    model_hash: mh,
                                    rule_count: prev_compiled.rules.len(),
                                    stable_ids: prev_compiled.stable_ids,
                                    created_at_ns: last_ts_ns,
                                    author: None,
                                    comment: None,
                                    restored_from: None,
                                    source: prev_src,
                                    documents: Some(prev_docs),
                                    registry: Some(prev_reg_snap.clone()),
                                }
                            }
                            Err(_) => {
                                let ph = dbox_proto::sha256_hex(prev_src.as_bytes());
                                let mh = compute_model_hash(
                                    &prev_reg_hash,
                                    &ph,
                                    &schemas.schema_hash,
                                    &runtime_controls_hash,
                                );
                                PolicyHistoryEntry {
                                    generation: prev_gen,
                                    policy_hash: ph,
                                    registry_hash: prev_reg_hash.clone(),
                                    model_hash: mh,
                                    rule_count: 0,
                                    stable_ids: false,
                                    created_at_ns: last_ts_ns,
                                    author: None,
                                    comment: None,
                                    restored_from: None,
                                    source: prev_src,
                                    documents: Some(prev_docs),
                                    registry: Some(prev_reg_snap.clone()),
                                }
                            }
                        },
                    };
                    policy_history
                        .stage_transition(
                            prev_entry,
                            policy.to_history_entry(Some(active_docs_snap), Some(active_reg_snap)),
                        )
                        .map_err(PdpError::Storage)?
                } else {
                    policy_history
                        .stage_initial(
                            policy.to_history_entry(Some(active_docs_snap), Some(active_reg_snap)),
                        )
                        .map_err(PdpError::Storage)?
                };
            let docs_bytes = policy_documents
                .serialize_current()
                .map_err(PdpError::Storage)?;
            let reg_bytes = if registry_needs_persist {
                Some(world.serialize_current().map_err(PdpError::Storage)?)
            } else {
                None
            };
            batch_log
                .set_bundle(
                    &policy.source,
                    initial_generation,
                    last_ts_ns,
                    Some(history_bytes),
                    Some(docs_bytes),
                    reg_bytes,
                )
                .map_err(PdpError::Storage)?;
            policy_history.commit(next_history);
        } else if registry_needs_persist {
            let reg_bytes = world.serialize_current().map_err(PdpError::Storage)?;
            staged_bootstrap_meta.push((crate::engine::META_REGISTRY.to_string(), reg_bytes));
        }
        if !staged_bootstrap_meta.is_empty() {
            batch_log
                .set_meta_batch(staged_bootstrap_meta)
                .map_err(PdpError::Storage)?;
        }
        if recovered.skipped_records > 0 {
            let cutoff = now.saturating_sub(config.retention.retention_ns.max(0));
            while batch_log
                .prune_expired(cutoff, last_ts_ns, config.retention.prune_batch, true)
                .map_err(PdpError::Storage)?
                > 0
            {}
            if options.bench_options.omit_durable_taint() {
                taint.clear_all_state().map_err(PdpError::Storage)?;
            }
        }

        let mut groups = HashMap::<String, GroupHistory>::new();
        for entry in recovered.entries {
            let group = extract_entity_id(&entry.event, "resource").ok_or_else(|| {
                PdpError::Storage(format!("missing group at offset {}", entry.offset))
            })?;
            if let Some(agent_id) = extract_entity_id(&entry.event, "principal") {
                registry.touch_passive(&agent_id, &group, entry.ts_ns, initial_generation);
            }
            groups.entry(group).or_default().push_back(entry);
        }
        let mut shards = HashMap::new();
        for (group, history) in groups {
            let shard = Self::build_shard(
                &policy,
                history,
                &batch_log,
                config.retention,
                config.egress_budget,
                recovered.reservations.remove(&group).unwrap_or_default(),
                now.max(last_ts_ns),
            )
            .map_err(PdpError::Engine)?;
            shards.insert(group, Arc::new(Mutex::new(shard)));
        }
        Ok(Self {
            schemas,
            audit: Arc::new(audit),
            audit_bg_prune: Arc::new((Mutex::new(0), Condvar::new())),
            audit_tx,
            batch_log,
            retention: config.retention,
            egress_budget: config.egress_budget,
            options,
            ro_runtime,
            runtime_controls,
            runtime_controls_hash,
            ifc_explicit,
            heartbeat_ttl_ns: control_plane.heartbeat_ttl_ns(),
            last_ts_ns: AtomicI64::new(last_ts_ns),
            replayed_events_total: AtomicU64::new(0),
            security_fastpath_decisions: AtomicU64::new(0),
            security_mutating_decisions: AtomicU64::new(0),
            poisoned_flag: AtomicBool::new(false),
            policy_lock_waiters: AtomicUsize::new(0),
            policy_lock_contentions: AtomicUsize::new(0),
            fail_next_policy_swap_partial: AtomicBool::new(false),
            pre_poison_sync_hook: Mutex::new(None),
            global_gate: options.global_serialize.then(|| Mutex::new(())),
            update_lock: Mutex::new(()),
            policy_swap: RwLock::new(policy),
            security_eval_lock: RwLock::new(()),
            delegation,
            taint,
            shards: RwLock::new(shards),
            admitted_requests: Mutex::new(admitted_deletes),
            registry,
            quarantine,
            dynamic_tokens,
            policy_history,
            policy_documents,
            world,
            completions,
            #[cfg(test)]
            before_replay: None,
            #[cfg(test)]
            fail_next_authorizer_rollback: AtomicBool::new(false),
            #[cfg(test)]
            before_authorizer_rollback: Mutex::new(None),
        })
    }

    fn ifc_active(&self) -> bool {
        self.ifc_explicit
            || self.world.classifier().has_ifc_rules()
            || self.taint.has_any_state()
    }

    /// Returns a snapshot of runtime log-batching, policy-replay, and security metadata counters.
    pub fn metrics(&self) -> PdpMetrics {
        let (commit_txns, committed_events, max_batch_size, meta_commit_txns) =
            self.batch_log.metrics();
        let (audit_commit_txns, audit_committed_records) = self.audit.commit_metrics();
        PdpMetrics {
            commit_txns,
            committed_events,
            max_batch_size,
            replayed_events_total: self.replayed_events_total.load(Ordering::Relaxed),
            meta_commit_txns,
            taint_state_bytes: self.taint.persisted_bytes(),
            taint_meta_written_bytes: self.taint.written_bytes_total(),
            deleg_state_bytes: self
                .delegation
                .as_ref()
                .map_or(0, DelegationManager::persisted_bytes),
            taint_clone_count: self.taint.clone_count(),
            security_fastpath_decisions: self.security_fastpath_decisions.load(Ordering::Relaxed),
            security_mutating_decisions: self.security_mutating_decisions.load(Ordering::Relaxed),
            audit_commit_txns,
            audit_committed_records,
        }
    }

    /// Returns a read-only normalized snapshot of delegation and IFC taint state for
    /// differential verification.
    ///
    /// Reads `delegation` and `taint` locks separately in acyclic lock order without
    /// acquiring `security_eval_lock` or affecting production hot paths.
    pub fn debug_security_snapshot(&self) -> SecuritySnapshot {
        let mut snap = SecuritySnapshot::default();
        let ts = now_ns().max(self.high_water());
        if let Some(dm) = &self.delegation {
            dm.populate_security_snapshot(ts, &mut snap);
        }
        self.taint.populate_security_snapshot(&mut snap);
        snap
    }

    /// Injects a single metadata persistence failure on the next `set_meta`, `set_meta_batch`,
    /// or `append_with_meta` write.
    ///
    /// Intended exclusively for benchmark fault-injection tests (e.g., E5 and `diff-verify`).
    pub fn inject_next_meta_failure(&self) {
        self.batch_log.fail_next_meta.store(true, Ordering::Relaxed);
    }

    /// Injects a single metadata persistence failure on the `nth` subsequent metadata write
    /// (1-indexed; passing `0` clears any armed countdown).
    ///
    /// Intended exclusively for benchmark fault-injection tests (e.g., E5 double-fault tests).
    pub fn inject_meta_failure_on_nth(&self, nth: usize) {
        self.batch_log
            .fail_meta_on_nth
            .store(nth, Ordering::Relaxed);
    }

    /// Injects a single event-log append failure on the next `append` or `append_with_meta` write.
    ///
    /// Intended exclusively for benchmark fault-injection tests (e.g., E5 and `diff-verify`).
    pub fn inject_next_append_failure(&self) {
        self.batch_log
            .fail_next_append
            .store(true, Ordering::Relaxed);
    }

    /// Injects a single write failure on the next decision audit record append (fail-closed test hook).
    pub fn inject_next_audit_failure(&self) {
        self.audit.inject_next_write_failure();
    }

    /// Injects a partial shard-swap failure inside the next [`Self::put_policies`] call after the
    /// first shard has been swapped, driving the real `rollback_policy(..., partial = true)` path.
    #[doc(hidden)]
    pub fn inject_next_policy_swap_partial_failure(&self) {
        self.fail_next_policy_swap_partial
            .store(true, Ordering::Release);
    }

    /// Installs or clears an optional synchronization hook invoked inside `rollback_policy` right
    /// before poisoning `ActivePolicy` and `poisoned_flag` while `policy_swap.write()` is held.
    #[doc(hidden)]
    pub fn set_pre_poison_sync_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.pre_poison_sync_hook) = hook;
    }

    /// Returns the number of `decide`/`record` calls currently awaiting `policy_swap.read()` after
    /// observing `TryLockError::WouldBlock` following the pre-lock poison check.
    #[doc(hidden)]
    pub fn debug_policy_lock_waiters(&self) -> usize {
        self.policy_lock_waiters.load(Ordering::Acquire)
    }

    /// Returns the cumulative number of `decide`/`record` calls that observed
    /// `TryLockError::WouldBlock` on `policy_swap.try_read()` after passing the pre-lock poison
    /// check and entered the blocking `policy_swap.read()` path.
    #[doc(hidden)]
    pub fn debug_policy_lock_contentions(&self) -> usize {
        self.policy_lock_contentions.load(Ordering::Acquire)
    }

    /// Returns a detached waiter callback that blocks until this service's `dbox-log-writer`
    /// thread, `dbox-audit-writer` thread, and any in-flight throttled audit prune task have
    /// exited and released their underlying `redb` file locks.
    #[doc(hidden)]
    pub fn debug_storage_close_waiter(&self) -> Arc<dyn Fn() + Send + Sync> {
        let closed = self.batch_log.closed_signal();
        let audit_closed = self.audit.closed_signal();
        let audit_bg = Arc::clone(&self.audit_bg_prune);
        Arc::new(move || {
            let (mu, cvar) = &*closed;
            let mut done = lock(mu);
            while !*done {
                done = cvar.wait(done).unwrap_or_else(|err| err.into_inner());
            }
            let (bg_mu, bg_cvar) = &*audit_bg;
            let mut active = lock(bg_mu);
            while *active > 0 {
                active = bg_cvar.wait(active).unwrap_or_else(|err| err.into_inner());
            }
            let (audit_mu, audit_cvar) = &*audit_closed;
            let mut audit_done = lock(audit_mu);
            while !*audit_done {
                audit_done = audit_cvar
                    .wait(audit_done)
                    .unwrap_or_else(|err| err.into_inner());
            }
        })
    }

    /// Returns a read-only snapshot of a group shard's raw `(retained_events, retained_bytes,
    /// completed_egress_bytes, reserved_egress_bytes)` without mutating or pruning live state.
    #[doc(hidden)]
    pub fn debug_shard_retention_snapshot(
        &self,
        group_id: &str,
    ) -> Option<(usize, usize, u128, u64)> {
        let shard_arc = read(&self.shards).get(group_id).cloned()?;
        let shard = lock(&shard_arc);
        let (ev_cnt, ev_bytes) = {
            let history = lock(&shard.history);
            (history.retained.len(), history.retained_bytes())
        };
        Some((
            ev_cnt,
            ev_bytes,
            shard.egress_budget.completed_bytes,
            shard.egress_budget.reserved_bytes,
        ))
    }

    /// Test-only count of 80% retention capacity warnings emitted for `group_id`.
    #[cfg(test)]
    pub(crate) fn debug_group_capacity_warnings(&self, group_id: &str) -> Option<u64> {
        let shard_arc = read(&self.shards).get(group_id).cloned()?;
        let shard = lock(&shard_arc);
        let history = lock(&shard.history);
        Some(history.capacity_warnings_emitted)
    }

    /// Test-only stable rule ids of the active policy.
    #[cfg(test)]
    pub(crate) fn debug_policy_rule_ids(&self) -> Vec<String> {
        read(&self.policy_swap)
            .compiled
            .rules
            .iter()
            .map(|rule| rule.id.clone())
            .collect()
    }

    fn read_policy_tracked(&self) -> RwLockReadGuard<'_, ActivePolicy> {
        match self.policy_swap.try_read() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => {
                let _waiter = LockWaiterGuard::enter(&self.policy_lock_waiters);
                self.policy_lock_contentions.fetch_add(1, Ordering::AcqRel);
                read(&self.policy_swap)
            }
            Err(TryLockError::Poisoned(err)) => err.into_inner(),
        }
    }

    fn shadow(
        policy: &ActivePolicy,
        history: Arc<Mutex<GroupHistory>>,
        log: &Arc<BatchLog>,
        retention: RetentionConfig,
    ) -> Result<Shadow, String> {
        let (engine, monitor, commit_mode) =
            GroupTemporalEngine::with_replay_and_meta(log.clone(), history, retention);
        let authorizer = Authorizer::builder(policy.compiled.lowered.clone())
            .temporal_engine(engine)
            .partition_temporal()
            .mirror_rule(MirrorRule::Strict)
            .generation(policy.generation)
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Shadow {
            authorizer,
            monitor,
            commit_mode,
            last_offset: None,
        })
    }

    fn build_shard(
        policy: &ActivePolicy,
        history: GroupHistory,
        log: &Arc<BatchLog>,
        retention: RetentionConfig,
        budget: Option<EgressBudgetConfig>,
        reservations: Vec<PersistedReservation>,
        now: i64,
    ) -> Result<GroupShard, String> {
        let mut egress_budget = GroupEgressBudget::default();
        if let Some(config) = budget {
            egress_budget.restore(reservations, &history, now, config)?;
        }
        let history = Arc::new(Mutex::new(history));
        let mut shadow = Self::shadow(policy, history.clone(), log, retention)?;
        shadow.replay(&lock(&history).retained);
        Ok(GroupShard {
            authorizer: shadow.authorizer,
            history,
            commit_mode: shadow.commit_mode,
            egress_budget,
        })
    }

    fn shard(&self, group: &str, policy: &ActivePolicy) -> Result<Shard, ApiError> {
        if let Some(shard) = read(&self.shards).get(group) {
            return Ok(shard.clone());
        }
        let shard = Self::build_shard(
            policy,
            GroupHistory::default(),
            &self.batch_log,
            self.retention,
            None,
            Vec::new(),
            self.high_water(),
        )
        .map_err(|err| ApiError::new(error_code::INTERNAL_ERROR, err))?;
        let mut shards = self.shards.write().unwrap_or_else(|err| err.into_inner());
        Ok(shards
            .entry(group.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(shard)))
            .clone())
    }

    fn selected(&self, group: Option<&str>) -> Vec<Shard> {
        let shards = read(&self.shards);
        match group {
            Some(id) => shards.get(id).cloned().into_iter().collect(),
            None => shards.values().cloned().collect(),
        }
    }

    fn high_water(&self) -> i64 {
        self.last_ts_ns.load(Ordering::Relaxed)
    }

    fn next_ts_ns(&self) -> i64 {
        let mut prev = self.high_water();
        loop {
            let ts = now_ns().max(prev.saturating_add(1));
            match self.last_ts_ns.compare_exchange_weak(
                prev,
                ts,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return ts,
                Err(actual) => prev = actual,
            }
        }
    }

    fn cutoff(&self) -> i64 {
        now_ns()
            .max(self.high_water())
            .saturating_sub(self.retention.retention_ns.max(0))
    }

    fn maybe_clear_ephemeral_taint(
        &self,
        removed: usize,
        holding_sec_eval: bool,
    ) -> Result<(), String> {
        if removed > 0 && self.options.bench_options.omit_durable_taint() {
            let _sec = (!holding_sec_eval).then(|| write(&self.security_eval_lock));
            self.taint.clear_all_state()?;
        }
        Ok(())
    }

    fn compact(&self, cutoff: i64) -> Result<usize, String> {
        let removed = self.batch_log.prune_expired(
            cutoff,
            self.high_water(),
            self.retention.prune_batch,
            true,
        )?;
        self.maybe_clear_ephemeral_taint(removed, false)?;
        Ok(removed)
    }

    fn reap_idle_shards(&self, cutoff_ns: i64) {
        // A policy shadow can still reference the old history after releasing its shard.
        let Ok(_update) = self.update_lock.try_lock() else {
            return;
        };
        let mut shards = self.shards.write().unwrap_or_else(|err| err.into_inner());
        shards.retain(|_, shard| {
            if Arc::strong_count(shard) != 1 {
                return true;
            }
            let shard = lock(shard);
            let budget = &shard.egress_budget;
            let mut history = lock(&shard.history);
            history.prune_expired(cutoff_ns);
            !history.retained.is_empty()
                || !budget.in_flight.is_empty()
                || !budget.completed.is_empty()
        });
    }

    /// Returns a lock-free / lightweight health snapshot for unauthenticated `GET /v1/health`.
    ///
    /// Reads only atomic storage/poisoned state, cached log offsets, and `policy_swap.read()`
    /// without acquiring `GroupShard`, `GroupHistory`, `shards.write()`, or triggering `LogCmd::Prune`.
    /// When the audit retention prune throttle interval (60s) has elapsed and expired audit records
    /// exist, dispatches a single non-blocking background prune to handle low-traffic idle periods.
    pub fn health_fast(&self) -> (bool, HealthResponse) {
        self.maybe_trigger_throttled_audit_prune(now_ns().max(self.high_water()));
        let storage_ok = self.batch_log.is_storage_ok();
        let retained_events = self.batch_log.approx_live_events();
        let policy = read(&self.policy_swap);
        let poisoned = self.poisoned_flag.load(Ordering::Acquire) || policy.poisoned.is_some();
        let status = if poisoned {
            "poisoned"
        } else if storage_ok {
            "ok"
        } else {
            "storage_error"
        };
        (
            !poisoned && storage_ok,
            HealthResponse {
                status: status.into(),
                generation: policy.generation,
                policy_hash: policy.policy_hash.clone(),
                model_hash: policy.model_hash.clone(),
                retained_events,
                retention_secs: retention_secs(self.retention.retention_ns),
                poisoned,
            },
        )
    }

    fn maybe_trigger_throttled_audit_prune(&self, now: i64) {
        if !self
            .audit
            .try_claim_throttled_prune(now, AUDIT_HEALTH_PRUNE_INTERVAL_NS)
        {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let audit = Arc::clone(&self.audit);
            let bg_state = Arc::clone(&self.audit_bg_prune);
            {
                let (mu, _) = &*bg_state;
                *lock(mu) += 1;
            }
            handle.spawn_blocking(move || {
                if let Err(err) = audit.prune_expired_all(now) {
                    eprintln!("dbox-server: throttled audit retention prune failed: {err}");
                }
                audit.release_throttled_prune();
                // Drop Arc<AuditStore> before signaling idle so restart closes the redb lock cleanly.
                drop(audit);
                let (mu, cvar) = &*bg_state;
                let mut active = lock(mu);
                *active = active.saturating_sub(1);
                cvar.notify_all();
            });
        } else {
            if let Err(err) = self.audit.prune_expired_all(now) {
                eprintln!("dbox-server: throttled audit retention prune failed: {err}");
            }
            self.audit.release_throttled_prune();
        }
    }

    /// Returns service health, policy version, and the count of live events.
    pub fn health(&self) -> (bool, HealthResponse) {
        let cutoff = self.cutoff();
        let mut retained_events = 0;
        let mut has_empty_history = false;
        for shard in self.selected(None) {
            let mut shard = lock(&shard);
            let mut history = lock(&shard.history);
            history.prune_expired(cutoff);
            retained_events += history.retained.len();
            has_empty_history |= history.retained.is_empty();
            drop(history);
            if let Some(config) = self.egress_budget {
                shard
                    .egress_budget
                    .expire(now_ns().max(self.high_water()), config);
            }
        }
        if has_empty_history {
            self.reap_idle_shards(cutoff);
        }
        let audit_prune_ok = match self
            .audit
            .prune_expired_all(now_ns().max(self.high_water()))
        {
            Ok(_) => true,
            Err(err) => {
                eprintln!("dbox-server: audit retention prune failed during health check: {err}");
                false
            }
        };
        let storage_ok = self.compact(cutoff).is_ok() && audit_prune_ok;
        let policy = read(&self.policy_swap);
        let poisoned = self.poisoned_flag.load(Ordering::Acquire) || policy.poisoned.is_some();
        let status = if poisoned {
            "poisoned"
        } else if storage_ok {
            "ok"
        } else {
            "storage_error"
        };
        (
            !poisoned && storage_ok,
            HealthResponse {
                status: status.into(),
                generation: policy.generation,
                policy_hash: policy.policy_hash.clone(),
                model_hash: policy.model_hash.clone(),
                retained_events,
                retention_secs: retention_secs(self.retention.retention_ns),
                poisoned,
            },
        )
    }

    /// Returns the active policy source, version, compiled rules, document spans, and multi-document summaries.
    pub fn get_policies(&self) -> GetPoliciesResponse {
        let policy = read(&self.policy_swap);
        let documents = self.policy_documents.list_summaries();
        let (assembled_source, document_spans) = self.policy_documents.assembled_with_spans();
        GetPoliciesResponse {
            source: policy.source.clone(),
            assembled_source,
            document_spans,
            generation: policy.generation,
            policy_hash: policy.policy_hash.clone(),
            model_hash: policy.model_hash.clone(),
            rule_count: policy.compiled.rules.len(),
            stable_ids: policy.compiled.stable_ids,
            rules: policy.compiled.rules.clone(),
            documents,
        }
    }

    /// Returns the unified Security Model Bundle (`GET /v1/verification/bundle`) aligning
    /// runtime serving state, audit digests, and external verification tools.
    pub fn verification_bundle(&self) -> VerificationBundleResponse {
        let policy = read(&self.policy_swap);
        let (assembled_source, document_spans) = self.policy_documents.assembled_with_spans();
        let documents = self.policy_documents.list_details();
        let registry = self.world.config();
        let effective_roles = self.world.effective_roles_map();
        let effective_resources = self.world.effective_resources();
        VerificationBundleResponse {
            generation: policy.generation,
            schema_version: GRIMSEL_SCHEMA_VERSION.to_string(),
            model_hash: policy.model_hash.clone(),
            registry_hash: policy.registry_hash.clone(),
            policy_hash: policy.policy_hash.clone(),
            schema_hash: self.schemas.schema_hash.clone(),
            assembled_source,
            documents,
            document_spans,
            schema_cedar: self.schemas.action_schema.clone(),
            event_schema: self.schemas.event_schema.clone(),
            registry,
            effective_roles,
            effective_resources,
            runtime_controls: self.runtime_controls.clone(),
        }
    }

    /// Lists all named policy documents alongside the active assembled generation and hash.
    pub fn list_policy_documents(&self) -> ListPolicyDocumentsResponse {
        let policy = read(&self.policy_swap);
        let documents = self.policy_documents.list_summaries();
        let (assembled_source, document_spans) = self.policy_documents.assembled_with_spans();
        ListPolicyDocumentsResponse {
            generation: policy.generation,
            policy_hash: policy.policy_hash.clone(),
            model_hash: policy.model_hash.clone(),
            assembled_source,
            document_spans,
            documents,
        }
    }

    /// Returns the full detail and `.dw` source for a single named policy document.
    pub fn get_policy_document(&self, doc_id: &str) -> Result<PolicyDocumentDetail, ApiError> {
        let doc_id = validate_doc_id(doc_id)?;
        self.policy_documents.get_detail(&doc_id).ok_or_else(|| {
            ApiError::new(
                error_code::NOT_FOUND,
                format!("policy document `{doc_id}` not found"),
            )
        })
    }

    /// Creates or updates a single named policy document, compiles and validates the full
    /// assembled bundle, replays snapshots off the serving path, and atomically swaps all groups.
    pub fn upsert_policy_document(
        &self,
        doc_id: &str,
        req: UpsertPolicyDocumentRequest,
    ) -> Result<PutPolicyDocumentResponse, ApiError> {
        let doc_id = validate_doc_id(doc_id)?;
        let doc_compiled =
            compile_and_shadow_validate(&req.source, &self.schemas, self.retention.retention_ns)?;
        let _update = lock(&self.update_lock);
        self.check_expected_generation(req.expected_generation)?;
        let created_at_ns = now_ns().max(self.high_water());
        let author = req
            .author
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let comment = req
            .comment
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let (next_docs, detail) = self.policy_documents.stage_upsert(
            doc_id,
            req.layer,
            req.description,
            req.enabled,
            req.priority,
            req.source,
            doc_compiled.rules,
            req.bindings,
            created_at_ns,
            author.clone(),
            comment.clone(),
        );
        let assembled = assemble_policy_documents(&next_docs);
        let bundle_compiled =
            compile_and_shadow_validate(&assembled, &self.schemas, self.retention.retention_ns)?;
        let resp = self.apply_bundle_update_locked(
            &_update,
            Some((assembled, bundle_compiled, next_docs)),
            None,
            req.expected_generation,
            created_at_ns,
            author,
            comment,
            None,
        )?;
        Ok(PutPolicyDocumentResponse {
            document: detail,
            generation: resp.generation,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            total_rule_count: resp.rule_count,
            stable_ids: resp.stable_ids,
            replayed_events: resp.replayed_events,
            warnings: resp.warnings,
        })
    }

    /// Enables or disables a single named policy document and atomically recompiles and swaps
    /// the active policy bundle.
    pub fn toggle_policy_document(
        &self,
        doc_id: &str,
        req: TogglePolicyDocumentRequest,
    ) -> Result<PutPolicyDocumentResponse, ApiError> {
        let doc_id = validate_doc_id(doc_id)?;
        let _update = lock(&self.update_lock);
        self.check_expected_generation(req.expected_generation)?;
        let created_at_ns = now_ns().max(self.high_water());
        let author = req
            .author
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let comment = req
            .comment
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let (next_docs, detail) = self.policy_documents.stage_toggle(
            &doc_id,
            req.enabled,
            created_at_ns,
            author.clone(),
            comment.clone(),
        )?;
        let assembled = assemble_policy_documents(&next_docs);
        let bundle_compiled =
            compile_and_shadow_validate(&assembled, &self.schemas, self.retention.retention_ns)?;
        let resp = self.apply_bundle_update_locked(
            &_update,
            Some((assembled, bundle_compiled, next_docs)),
            None,
            req.expected_generation,
            created_at_ns,
            author,
            comment,
            None,
        )?;
        Ok(PutPolicyDocumentResponse {
            document: detail,
            generation: resp.generation,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            total_rule_count: resp.rule_count,
            stable_ids: resp.stable_ids,
            replayed_events: resp.replayed_events,
            warnings: resp.warnings,
        })
    }

    /// Deletes a single named policy document and atomically recompiles and swaps the remaining
    /// active bundle.
    pub fn delete_policy_document(
        &self,
        doc_id: &str,
        expected_generation: Option<u64>,
        author: Option<String>,
        comment: Option<String>,
    ) -> Result<DeletePolicyDocumentResponse, ApiError> {
        let doc_id = validate_doc_id(doc_id)?;
        let _update = lock(&self.update_lock);
        self.check_expected_generation(expected_generation)?;
        let created_at_ns = now_ns().max(self.high_water());
        let author = author
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let comment = comment
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let next_docs = self.policy_documents.stage_delete(&doc_id)?;
        let assembled = assemble_policy_documents(&next_docs);
        let bundle_compiled =
            compile_and_shadow_validate(&assembled, &self.schemas, self.retention.retention_ns)?;
        let resp = self.apply_bundle_update_locked(
            &_update,
            Some((assembled, bundle_compiled, next_docs)),
            None,
            expected_generation,
            created_at_ns,
            author,
            comment,
            None,
        )?;
        Ok(DeletePolicyDocumentResponse {
            deleted_id: doc_id,
            generation: resp.generation,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            total_rule_count: resp.rule_count,
            stable_ids: resp.stable_ids,
            replayed_events: resp.replayed_events,
            warnings: resp.warnings,
        })
    }

    /// Dry-run validates creating, updating, toggling, or deleting a policy document against the
    /// full assembled candidate bundle and optional retained-event replay diff.
    pub fn validate_policy_document(
        &self,
        req: ValidatePolicyDocumentRequest,
    ) -> Result<ValidatePolicyResponse, ApiError> {
        let candidate_docs = self.policy_documents.stage_validate_candidate(&req)?;
        let (assembled, document_spans) = assemble_policy_documents_with_spans(&candidate_docs);
        if !req.delete
            && let Err(api_err) =
                compile_and_shadow_validate(&req.source, &self.schemas, self.retention.retention_ns)
        {
            let errors = if api_err.error.details.is_empty() {
                vec![api_err.error.message]
            } else {
                api_err.error.details
            };
            return Ok(ValidatePolicyResponse {
                valid: false,
                errors,
                warnings: Vec::new(),
                rule_count: 0,
                stable_ids: false,
                rules: Vec::new(),
                replay_diff: None,
                assembled_source: assembled,
                document_spans,
                model_hash: String::new(),
            });
        }
        let mut resp = self.validate_policies(ValidatePolicyRequest {
            source: assembled.clone(),
            replay_diff: req.replay_diff,
            group_id: req.group_id,
            max_samples: req.max_samples,
        })?;
        resp.assembled_source = assembled;
        resp.document_spans = document_spans;
        for doc in &candidate_docs {
            if doc.enabled {
                resp.warnings.extend(check_policy_bindings_drift(
                    &doc.id,
                    &doc.bindings,
                    &doc.source,
                ));
            }
        }
        Ok(resp)
    }

    fn check_expected_generation(&self, expected_generation: Option<u64>) -> Result<(), ApiError> {
        if let Some(expected) = expected_generation {
            let current = read(&self.policy_swap).generation;
            if current != expected {
                return Err(ApiError::new(
                    error_code::POLICY_GENERATION_CONFLICT,
                    format!(
                        "policy generation conflict: expected {expected}, current is {current}"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Replays snapshots off the serving path, then catches up and swaps all groups atomically.
    pub fn put_policies(&self, source: String) -> Result<PutPoliciesResponse, ApiError> {
        self.put_policies_with_options(PutPoliciesRequest::new(source))
    }

    /// Replays snapshots off the serving path with optional CAS precondition and history metadata,
    /// archives the previous version, syncs the single `"default"` policy document, and swaps all
    /// groups atomically.
    pub fn put_policies_with_options(
        &self,
        req: PutPoliciesRequest,
    ) -> Result<PutPoliciesResponse, ApiError> {
        let compiled =
            compile_and_shadow_validate(&req.source, &self.schemas, self.retention.retention_ns)?;
        let _update = lock(&self.update_lock);
        let created_at_ns = now_ns().max(self.high_water());
        let author = req
            .author
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let comment = req
            .comment
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let next_documents = vec![PersistedPolicyDocument::from_legacy_single(
            req.source.clone(),
            compiled.rules.clone(),
            created_at_ns,
            author.clone(),
            comment.clone(),
        )];
        self.apply_bundle_update_locked(
            &_update,
            Some((req.source, compiled, next_documents)),
            None,
            req.expected_generation,
            created_at_ns,
            author,
            comment,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_bundle_update_locked(
        &self,
        _update_guard: &std::sync::MutexGuard<'_, ()>,
        policy_update: Option<(String, CompiledPolicy, Vec<PersistedPolicyDocument>)>,
        staged_registry: Option<StagedRegistryCommit>,
        expected_generation: Option<u64>,
        created_at_ns: i64,
        author: Option<String>,
        comment: Option<String>,
        restored_from: Option<u64>,
    ) -> Result<PutPoliciesResponse, ApiError> {
        let policy_changed = policy_update.is_some();
        let mut blocking_active = (policy_changed && self.options.blocking_policy_replay).then(
            || {
                self.policy_swap
                    .write()
                    .unwrap_or_else(|err| err.into_inner())
            },
        );
        let prev_docs = self.policy_documents.snapshot();
        let prev_reg = self.world.config();
        let (current_generation, prev_history_entry, prev_source, prev_compiled_clone) =
            match &blocking_active {
                Some(active) => {
                    if let Some(reason) = &active.poisoned {
                        return Err(ApiError::new(
                            error_code::AUTHORIZER_POISONED,
                            reason.clone(),
                        ));
                    }
                    let src = active.source.clone();
                    let comp = (!policy_changed).then(|| CompiledPolicy {
                        lowered: active.compiled.lowered.clone(),
                        stable_ids: active.compiled.stable_ids,
                        rules: active.compiled.rules.clone(),
                        risk_rules: active.compiled.risk_rules.clone(),
                    });
                    (
                        active.generation,
                        active.to_history_entry(Some(prev_docs.clone()), Some(prev_reg)),
                        src,
                        comp,
                    )
                }
                None => {
                    let active = read(&self.policy_swap);
                    if let Some(reason) = &active.poisoned {
                        return Err(ApiError::new(
                            error_code::AUTHORIZER_POISONED,
                            reason.clone(),
                        ));
                    }
                    let src = active.source.clone();
                    let comp = (!policy_changed).then(|| CompiledPolicy {
                        lowered: active.compiled.lowered.clone(),
                        stable_ids: active.compiled.stable_ids,
                        rules: active.compiled.rules.clone(),
                        risk_rules: active.compiled.risk_rules.clone(),
                    });
                    (
                        active.generation,
                        active.to_history_entry(Some(prev_docs.clone()), Some(prev_reg)),
                        src,
                        comp,
                    )
                }
            };
        if let Some(expected) = expected_generation
            && current_generation != expected
        {
            return Err(ApiError::new(
                error_code::POLICY_GENERATION_CONFLICT,
                format!(
                    "policy generation conflict: expected {expected}, current is {current_generation}"
                ),
            ));
        }

        let (source, compiled, next_documents) = match policy_update {
            Some(upd) => upd,
            None => (
                prev_source,
                prev_compiled_clone.expect("compiled policy cloned when policy unchanged"),
                prev_docs,
            ),
        };
        let mut warnings = Vec::new();
        for doc in &next_documents {
            if doc.enabled {
                warnings.extend(check_policy_bindings_drift(
                    &doc.id,
                    &doc.bindings,
                    &doc.source,
                ));
            }
        }
        if let Some(ref staged_reg) = staged_registry {
            warnings.extend(staged_reg.warning_messages());
        }

        let generation = current_generation.saturating_add(1);
        let next_registry_hash = staged_registry
            .as_ref()
            .map(|r| r.registry_hash().to_string())
            .unwrap_or_else(|| self.world.registry_hash());
        let next_registry_cfg = staged_registry
            .as_ref()
            .map(|r| r.config().clone())
            .unwrap_or_else(|| self.world.config());
        let candidate = ActivePolicy::new_with_meta(
            source,
            compiled,
            generation,
            next_registry_hash,
            &self.schemas.schema_hash,
            &self.runtime_controls_hash,
            created_at_ns,
            author,
            comment,
            restored_from,
        );

        let mut shadows = HashMap::new();
        let mut replayed_events = 0;

        if policy_changed {
            let groups = read(&self.shards).clone();
            for (group, shard) in groups {
                let (history, snapshot, last_offset) = {
                    let shard = lock(&shard);
                    let mut history = lock(&shard.history);
                    history.prune_expired(self.cutoff());
                    (
                        shard.history.clone(),
                        history.retained.clone(),
                        history.last_offset,
                    )
                };
                #[cfg(test)]
                if let Some(hook) = &self.before_replay {
                    hook();
                }
                let mut shadow =
                    Self::shadow(&candidate, history, &self.batch_log, self.retention)
                        .map_err(|err| ApiError::new(error_code::POLICY_ENGINE_REJECTED, err))?;
                replayed_events += shadow.replay(&snapshot);
                shadow.last_offset = last_offset;
                shadows.insert(group, shadow);
            }
        }

        let (next_history, history_bytes) = self
            .policy_history
            .stage_transition(
                prev_history_entry,
                candidate.to_history_entry(
                    Some(next_documents.clone()),
                    Some(next_registry_cfg),
                ),
            )
            .map_err(storage_error)?;
        let docs_bytes = if policy_changed {
            Some(PolicyDocumentStore::serialize_docs(&next_documents).map_err(storage_error)?)
        } else {
            None
        };
        let registry_bytes = staged_registry.as_ref().map(|r| r.meta_bytes.clone());

        self.batch_log
            .set_bundle_cas(
                &candidate.source,
                generation,
                expected_generation,
                self.high_water(),
                Some(history_bytes),
                docs_bytes,
                registry_bytes,
            )
            .map_err(|err| match err {
                BundleCommitError::GenerationConflict { expected, actual } => ApiError::new(
                    error_code::POLICY_GENERATION_CONFLICT,
                    format!(
                        "policy generation conflict: expected {expected}, current is {actual}"
                    ),
                ),
                BundleCommitError::Storage(msg) => storage_error(msg),
            })?;

        let mut active = blocking_active.take().unwrap_or_else(|| {
            self.policy_swap
                .write()
                .unwrap_or_else(|err| err.into_inner())
        });
        let mut retired = Vec::new();
        if policy_changed {
            // Update stateless Cedar_nt under policy_swap(write) -> delegation lock order before
            // touching shards; never clear or reset TaintManager across hot policy updates.
            if let Some(dm) = &self.delegation
                && let Err(reason) = dm.update_policy(&candidate.source)
            {
                return Err(self.rollback_policy(&mut active, reason, false));
            }
            let groups = read(&self.shards).clone();
            retired.reserve(groups.len());
            let cutoff = self.cutoff();
            for (group, shard) in groups {
                if !retired.is_empty()
                    && self.fail_next_policy_swap_partial.load(Ordering::Relaxed)
                    && self
                        .fail_next_policy_swap_partial
                        .swap(false, Ordering::AcqRel)
                {
                    if let Some(dm) = &self.delegation {
                        let _ = dm.update_policy(&active.source);
                    }
                    return Err(self.rollback_policy(
                        &mut active,
                        "injected partial shard swap failure".into(),
                        true,
                    ));
                }
                let mut shard = lock(&shard);
                let mut shadow = match shadows.remove(&group) {
                    Some(shadow) => shadow,
                    None => match Self::shadow(
                        &candidate,
                        shard.history.clone(),
                        &self.batch_log,
                        self.retention,
                    ) {
                        Ok(shadow) => shadow,
                        Err(reason) => {
                            drop(shard);
                            if let Some(dm) = &self.delegation {
                                let _ = dm.update_policy(&active.source);
                            }
                            return Err(self.rollback_policy(
                                &mut active,
                                reason,
                                !retired.is_empty(),
                            ));
                        }
                    },
                };
                {
                    let mut history = lock(&shard.history);
                    history.prune_expired(cutoff);
                    replayed_events += shadow.replay(&history.retained);
                }
                retired.push(std::mem::replace(&mut shard.authorizer, shadow.authorizer));
                shard.commit_mode = shadow.commit_mode;
            }
            if !retired.is_empty()
                && self.fail_next_policy_swap_partial.load(Ordering::Relaxed)
                && self
                    .fail_next_policy_swap_partial
                    .swap(false, Ordering::AcqRel)
            {
                if let Some(dm) = &self.delegation {
                    let _ = dm.update_policy(&active.source);
                }
                return Err(self.rollback_policy(
                    &mut active,
                    "injected partial shard swap failure".into(),
                    true,
                ));
            }
        }
        let response = PutPoliciesResponse {
            generation,
            policy_hash: candidate.policy_hash.clone(),
            model_hash: candidate.model_hash.clone(),
            rule_count: candidate.compiled.rules.len(),
            stable_ids: candidate.compiled.stable_ids,
            replayed_events,
            warnings,
        };
        let previous = std::mem::replace(&mut *active, candidate);
        if let Some(staged_reg) = staged_registry {
            self.world.commit(staged_reg);
        }
        self.policy_history.commit(next_history);
        if policy_changed {
            self.policy_documents.commit(next_documents);
        }
        drop(active);
        drop(retired);
        drop(previous);
        if replayed_events > 0 {
            self.replayed_events_total
                .fetch_add(replayed_events as u64, Ordering::Relaxed);
        }
        Ok(response)
    }

    /// Returns archived policy version summaries newest-first under a consistent `policy_swap`
    /// read snapshot.
    pub fn policy_history(&self) -> PolicyHistoryResponse {
        let active = read(&self.policy_swap);
        let active_entry = active.to_history_entry(
            Some(self.policy_documents.snapshot()),
            Some(self.world.config()),
        );
        self.policy_history.list(&active_entry)
    }

    /// Returns the full Dogwood `.dw` source and metadata for a specific policy `generation`
    /// under a consistent `policy_swap` read snapshot.
    pub fn policy_history_version(
        &self,
        generation: u64,
    ) -> Result<PolicyHistoryVersionResponse, ApiError> {
        let active = read(&self.policy_swap);
        let active_entry = active.to_history_entry(
            Some(self.policy_documents.snapshot()),
            Some(self.world.config()),
        );
        self.policy_history
            .get(generation, &active_entry)
            .ok_or_else(|| {
                ApiError::new(
                    error_code::NOT_FOUND,
                    format!("policy generation {generation} not found in history"),
                )
            })
    }

    /// Restores a previously archived bundle generation (historical Registry + Policies ONLY —
    /// runtime taint, consumed approval nonces, revoked keys, and channel budgets are NEVER
    /// erased), assigning a new monotonic generation number.
    pub fn rollback_policies(
        &self,
        req: RollbackPolicyRequest,
    ) -> Result<RollbackPolicyResponse, ApiError> {
        let target_entry = {
            let active = read(&self.policy_swap);
            if let Some(found) = self.policy_history.find_entry(req.target_generation) {
                found
            } else if active.generation == req.target_generation {
                active.to_history_entry(
                    Some(self.policy_documents.snapshot()),
                    Some(self.world.config()),
                )
            } else {
                return Err(ApiError::new(
                    error_code::NOT_FOUND,
                    format!(
                        "policy generation {} not found in history",
                        req.target_generation
                    ),
                ));
            }
        };
        let compiled = compile_and_shadow_validate(
            &target_entry.source,
            &self.schemas,
            self.retention.retention_ns,
        )?;
        let _update = lock(&self.update_lock);
        let created_at_ns = now_ns().max(self.high_water());
        let author = req
            .author
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty());
        let comment = req
            .comment
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let next_documents = match target_entry.documents {
            Some(docs) => docs,
            None => {
                if target_entry.source.is_empty() {
                    Vec::new()
                } else {
                    vec![PersistedPolicyDocument::from_legacy_single(
                        target_entry.source.clone(),
                        compiled.rules.clone(),
                        created_at_ns,
                        author.clone(),
                        comment.clone(),
                    )]
                }
            }
        };
        let staged_reg = match target_entry.registry {
            Some(reg_cfg) => Some(self.world.stage_replace(reg_cfg, created_at_ns, false)?),
            None => None,
        };
        let resp = self.apply_bundle_update_locked(
            &_update,
            Some((target_entry.source, compiled, next_documents)),
            staged_reg,
            req.expected_generation,
            created_at_ns,
            author,
            comment,
            Some(req.target_generation),
        )?;
        Ok(RollbackPolicyResponse {
            generation: resp.generation,
            restored_from: req.target_generation,
            policy_hash: resp.policy_hash,
            registry_hash: self.world.registry_hash(),
            model_hash: resp.model_hash,
            rule_count: resp.rule_count,
            stable_ids: resp.stable_ids,
            replayed_events: resp.replayed_events,
            warnings: resp.warnings,
        })
    }

    // -----------------------------------------------------------------------
    // Unified World Registry API (`/v1/registry*`)
    // -----------------------------------------------------------------------

    /// Returns the active unified 2-block World Registry with generation and digest metadata.
    pub fn get_registry(&self) -> GetRegistryResponse {
        let active = read(&self.policy_swap);
        let registry = self.world.config();
        let toml = toml::to_string_pretty(&registry).unwrap_or_default();
        GetRegistryResponse {
            generation: active.generation,
            registry_hash: active.registry_hash.clone(),
            model_hash: active.model_hash.clone(),
            registry,
            toml,
            effective_roles: self.world.effective_roles_map(),
            effective_resources: self.world.effective_resources(),
        }
    }

    /// Replaces the entire World Registry (via JSON or TOML) and atomically bumps `generation`.
    pub fn put_registry(&self, req: PutRegistryRequest) -> Result<PutRegistryResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let next_cfg = match (req.registry, req.toml) {
            (Some(cfg), None) => cfg,
            (None, Some(raw)) => RegistryConfig::from_toml_str(&raw)
                .map_err(|err| ApiError::new(error_code::REGISTRY_VALIDATION_ERROR, err))?,
            (Some(_), Some(_)) => {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    "specify either `registry` or `toml`, not both",
                ));
            }
            (None, None) => {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    "missing `registry` or `toml` payload",
                ));
            }
        };
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let staged = self.world.stage_replace(next_cfg, now, true)?;
        let registry_hash = staged.registry_hash().to_string();
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            req.expected_generation,
            now,
            req.author,
            req.comment,
            None,
        )?;
        Ok(PutRegistryResponse {
            generation: resp.generation,
            registry_hash,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            registry: self.world.config(),
            warnings: resp.warnings,
        })
    }

    /// Lists all `[[agents]]` entries in the active World Registry.
    pub fn list_registry_agents(&self) -> Vec<AgentRegistryEntry> {
        self.world.config().agents
    }

    /// Creates or updates a single `[[agents]]` entry in the unified Registry and bumps `generation`.
    pub fn upsert_registry_agent(
        &self,
        agent_id_override: Option<&str>,
        mut req: UpsertRegistryAgentRequest,
    ) -> Result<PutRegistryResponse, ApiError> {
        self.ensure_not_poisoned()?;
        if let Some(id) = agent_id_override {
            req.agent.id = id.to_string();
        }
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let staged = self.world.stage_upsert_agent(req.agent, now)?;
        let registry_hash = staged.registry_hash().to_string();
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            req.expected_generation,
            now,
            req.author,
            req.comment,
            None,
        )?;
        Ok(PutRegistryResponse {
            generation: resp.generation,
            registry_hash,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            registry: self.world.config(),
            warnings: resp.warnings,
        })
    }

    /// Deletes a single `[[agents]]` entry from the unified Registry and bumps `generation`.
    pub fn delete_registry_agent(
        &self,
        agent_id: &str,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.delete_registry_agent_with_options(agent_id, RegistryDeleteQuery::default())
    }

    /// Deletes a single `[[agents]]` entry with optional generation CAS precondition and history
    /// metadata (`updated_by`/`note`, or legacy `author`/`comment`).
    pub fn delete_registry_agent_with_options(
        &self,
        agent_id: &str,
        opts: RegistryDeleteQuery,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        if let Some(expected) = opts.expected_generation {
            let current = read(&self.policy_swap).generation;
            if current != expected {
                return Err(ApiError::new(
                    error_code::POLICY_GENERATION_CONFLICT,
                    format!(
                        "policy generation conflict: expected {expected}, current is {current}"
                    ),
                ));
            }
        }
        let now = now_ns().max(self.high_water());
        let staged = self.world.stage_delete_agent(agent_id)?;
        let registry_hash = staged.registry_hash().to_string();
        let author = opts
            .updated_by
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let comment = opts
            .note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            opts.expected_generation,
            now,
            author,
            comment,
            None,
        )?;
        Ok(DeleteRegistryItemResponse {
            id: agent_id.trim().to_string(),
            deleted: true,
            generation: resp.generation,
            registry_hash,
            model_hash: resp.model_hash,
        })
    }

    /// Lists all `[[resources]]` entries in the active World Registry.
    pub fn list_registry_resources(&self) -> Vec<ResourceRegistryEntry> {
        self.world.config().resources
    }

    /// Creates or updates a single `[[resources]]` entry in the unified Registry and bumps `generation`.
    pub fn upsert_registry_resource(
        &self,
        resource_id_override: Option<&str>,
        mut req: UpsertRegistryResourceRequest,
    ) -> Result<PutRegistryResponse, ApiError> {
        self.ensure_not_poisoned()?;
        if let Some(id) = resource_id_override {
            req.resource.id = id.to_string();
        }
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let staged = self.world.stage_upsert_resource(req.resource, now)?;
        let registry_hash = staged.registry_hash().to_string();
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            req.expected_generation,
            now,
            req.author,
            req.comment,
            None,
        )?;
        Ok(PutRegistryResponse {
            generation: resp.generation,
            registry_hash,
            policy_hash: resp.policy_hash,
            model_hash: resp.model_hash,
            registry: self.world.config(),
            warnings: resp.warnings,
        })
    }

    /// Deletes a single `[[resources]]` entry from the unified Registry and bumps `generation`.
    pub fn delete_registry_resource(
        &self,
        resource_id: &str,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.delete_registry_resource_with_options(resource_id, RegistryDeleteQuery::default())
    }

    /// Deletes a single `[[resources]]` entry with optional generation CAS precondition and history
    /// metadata (`updated_by`/`note`, or legacy `author`/`comment`).
    pub fn delete_registry_resource_with_options(
        &self,
        resource_id: &str,
        opts: RegistryDeleteQuery,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        if let Some(expected) = opts.expected_generation {
            let current = read(&self.policy_swap).generation;
            if current != expected {
                return Err(ApiError::new(
                    error_code::POLICY_GENERATION_CONFLICT,
                    format!(
                        "policy generation conflict: expected {expected}, current is {current}"
                    ),
                ));
            }
        }
        let now = now_ns().max(self.high_water());
        let staged = self.world.stage_delete_resource(resource_id)?;
        let registry_hash = staged.registry_hash().to_string();
        let author = opts
            .updated_by
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let comment = opts
            .note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            opts.expected_generation,
            now,
            author,
            comment,
            None,
        )?;
        Ok(DeleteRegistryItemResponse {
            id: resource_id.trim().to_string(),
            deleted: true,
            generation: resp.generation,
            registry_hash,
            model_hash: resp.model_hash,
        })
    }

    /// Creates or updates a role entry in `[roles]` via `/v1/registry/roles/{role_id}`.
    pub fn upsert_registry_role(
        &self,
        role_id: &str,
        req: UpsertRegistryRoleRequest,
    ) -> Result<(RoleSummary, PutRegistryResponse), ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, summary) = self.world.stage_upsert_role(
            role_id,
            UpsertRoleRequest {
                description: req.description,
                parent_roles: req.parent_roles,
            },
            false,
            now,
        )?;
        let registry_hash = staged.registry_hash().to_string();
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            req.expected_generation,
            now,
            req.author,
            req.comment,
            None,
        )?;
        Ok((
            summary,
            PutRegistryResponse {
                generation: resp.generation,
                registry_hash,
                policy_hash: resp.policy_hash,
                model_hash: resp.model_hash,
                registry: self.world.config(),
                warnings: resp.warnings,
            },
        ))
    }

    /// Deletes a role entry from `[roles]` via `/v1/registry/roles/{role_id}`.
    pub fn delete_registry_role(
        &self,
        role_id: &str,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.delete_registry_role_with_options(role_id, RegistryDeleteQuery::default())
    }

    /// Deletes a role entry from `[roles]` with optional generation CAS precondition and history
    /// metadata (`updated_by`/`note`, or legacy `author`/`comment`).
    pub fn delete_registry_role_with_options(
        &self,
        role_id: &str,
        opts: RegistryDeleteQuery,
    ) -> Result<DeleteRegistryItemResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        if let Some(expected) = opts.expected_generation {
            let current = read(&self.policy_swap).generation;
            if current != expected {
                return Err(ApiError::new(
                    error_code::POLICY_GENERATION_CONFLICT,
                    format!(
                        "policy generation conflict: expected {expected}, current is {current}"
                    ),
                ));
            }
        }
        let now = now_ns().max(self.high_water());
        let (staged, _) = self.world.stage_delete_role(role_id, now)?;
        let registry_hash = staged.registry_hash().to_string();
        let author = opts
            .updated_by
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let comment = opts
            .note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let resp = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            opts.expected_generation,
            now,
            author,
            comment,
            None,
        )?;
        Ok(DeleteRegistryItemResponse {
            id: role_id.trim().to_string(),
            deleted: true,
            generation: resp.generation,
            registry_hash,
            model_hash: resp.model_hash,
        })
    }

    /// Restores a historical `(Registry, Policies)` bundle generation via `/v1/registry/rollback`.
    pub fn rollback_registry(
        &self,
        req: RollbackPolicyRequest,
    ) -> Result<RollbackPolicyResponse, ApiError> {
        self.rollback_policies(req)
    }

    // -----------------------------------------------------------------------
    // Legacy Role & Resource Group Compatibility Endpoints (backed by World Registry)
    // -----------------------------------------------------------------------

    /// Lists all `Box::Role` definitions and global/workspace-scoped agent role bindings.
    pub fn list_roles(&self) -> ListRolesResponse {
        self.world.list_roles()
    }

    /// Creates or updates a `Box::Role` definition after verifying parent existence and acyclicity.
    pub fn upsert_role(
        &self,
        role_id: &str,
        req: UpsertRoleRequest,
    ) -> Result<RoleSummary, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, summary) = self.world.stage_upsert_role(role_id, req, true, now)?;
        let _ = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            None,
            now,
            None,
            None,
            None,
        )?;
        Ok(summary)
    }

    /// Deletes a `Box::Role` definition and detaches it from child roles and agent bindings.
    pub fn delete_role(&self, role_id: &str) -> Result<DeleteRoleResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, resp) = self.world.stage_delete_role(role_id, now)?;
        let _ = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            None,
            now,
            None,
            None,
            None,
        )?;
        Ok(resp)
    }

    /// Returns global and per-workspace role bindings for `agent_id`.
    pub fn get_agent_roles(&self, agent_id: &str) -> Result<AgentRolesResponse, ApiError> {
        self.world.get_agent_roles(agent_id)
    }

    /// Replaces the global or workspace-scoped role binding for `agent_id`.
    pub fn set_agent_roles(
        &self,
        agent_id: &str,
        req: SetAgentRolesRequest,
    ) -> Result<AgentRolesResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, resp) = self.world.stage_set_agent_roles(agent_id, req, now)?;
        let _ = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            None,
            now,
            None,
            None,
            None,
        )?;
        Ok(resp)
    }

    /// Lists all dynamic resource groups (mapped from unified `[[resources]]`).
    pub fn list_resource_groups(&self) -> ListResourceGroupsResponse {
        self.world.list_resource_groups()
    }

    /// Returns a single dynamic resource group by ID.
    pub fn get_resource_group(&self, group_id: &str) -> Result<ResourceGroup, ApiError> {
        self.world.get_resource_group(group_id)
    }

    /// Creates or updates a dynamic resource group and atomically bumps `generation`.
    pub fn upsert_resource_group(
        &self,
        group_id: &str,
        req: UpsertResourceGroupRequest,
    ) -> Result<ResourceGroup, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, group) = self
            .world
            .stage_upsert_resource_group(group_id, req, now)?;
        let _ = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            None,
            now,
            None,
            None,
            None,
        )?;
        Ok(group)
    }

    /// Deletes a dynamic resource group by ID and atomically bumps `generation`.
    pub fn delete_resource_group(
        &self,
        group_id: &str,
    ) -> Result<DeleteResourceGroupResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let _update = lock(&self.update_lock);
        let now = now_ns().max(self.high_water());
        let (staged, resp) = self.world.stage_delete_resource_group(group_id)?;
        let _ = self.apply_bundle_update_locked(
            &_update,
            None,
            Some(staged),
            None,
            now,
            None,
            None,
            None,
        )?;
        Ok(resp)
    }

    fn prepare_replay_diff_event(
        &self,
        event: &Event,
        ts_ns: i64,
        group_id: &str,
        dynamic_sensitive: bool,
    ) -> Event {
        let mut raw = event_to_json(event);
        if let Some(obj) = raw.as_object_mut() {
            obj.insert("entities".to_string(), serde_json::json!({}));
            obj.insert("parents".to_string(), serde_json::json!({}));
        }
        let mut clean = event_from_json(&raw, ts_ns).unwrap_or_else(|_| event.clone());
        let classifier = self.world.classifier();
        let mut direct_roles = BTreeSet::new();
        if let Some(agent_id) = extract_entity_id(&clean, "principal") {
            let resolved = resolved_roles_from_classifier(&classifier, &agent_id, group_id, None);
            direct_roles = resolved.direct_roles.iter().cloned().collect();
            clean = attach_role_parents_for_effective(clean, &agent_id, &resolved);
        }
        let classification = classifier.classify_event(clean.action(), &clean, None);
        let res_tags = classification.res_tags;
        let existing_dbox = match clean.request_context_path(&["dbox".to_string()]) {
            Some(Value::Object(map)) => Some(map.clone()),
            _ => None,
        };
        let attach_dbox = existing_dbox.is_some()
            || !res_tags.is_empty()
            || !direct_roles.is_empty()
            || dynamic_sensitive;
        if attach_dbox {
            let extract_set = |map: &BTreeMap<String, Value>, key: &str| -> BTreeSet<String> {
                match map.get(key) {
                    Some(Value::Array(items)) => items
                        .iter()
                        .filter_map(|v| match v {
                            Value::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => BTreeSet::new(),
                }
            };
            let extract_opt_set =
                |map: &BTreeMap<String, Value>, key: &str| -> Option<BTreeSet<String>> {
                    map.contains_key(key).then(|| extract_set(map, key))
                };
            let extract_vec = |map: &BTreeMap<String, Value>, key: &str| -> Vec<String> {
                match map.get(key) {
                    Some(Value::Array(items)) => items
                        .iter()
                        .filter_map(|v| match v {
                            Value::String(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            };
            let extract_str = |map: &BTreeMap<String, Value>, key: &str| -> String {
                match map.get(key) {
                    Some(Value::String(s)) => s.clone(),
                    _ => String::new(),
                }
            };
            let extract_int = |map: &BTreeMap<String, Value>, key: &str| -> i64 {
                match map.get(key) {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                }
            };
            let extract_bool = |map: &BTreeMap<String, Value>, key: &str| -> bool {
                match map.get(key) {
                    Some(Value::Bool(b)) => *b,
                    _ => false,
                }
            };

            let (
                delegation,
                conf,
                integ,
                payload_conf,
                payload_integ,
                res_conf,
                res_integ,
                transition,
                risk,
            ) = if let Some(ref map) = existing_dbox {
                let deleg = match map.get("delegation") {
                    Some(Value::Object(dm)) => Some(DboxDelegationCtx {
                        origin: extract_str(dm, "origin"),
                        chain: extract_vec(dm, "chain"),
                        hop_count: extract_int(dm, "hop_count"),
                        scopes: extract_vec(dm, "scopes"),
                        clearance: extract_vec(dm, "clearance"),
                        task_id: extract_str(dm, "task_id"),
                        in_scope: extract_bool(dm, "in_scope"),
                    }),
                    _ => None,
                };
                let tx = match map.get("transition") {
                    Some(Value::Object(tm)) => Some(DboxTransitionCtx {
                        object_version: extract_int(tm, "object_version"),
                        from_conf: extract_set(tm, "from_conf"),
                        to_conf: extract_set(tm, "to_conf"),
                        removed_conf: extract_set(tm, "removed_conf"),
                        from_integ: extract_set(tm, "from_integ"),
                        to_integ: extract_set(tm, "to_integ"),
                        removed_integ: extract_set(tm, "removed_integ"),
                        provenance_clean: extract_bool(tm, "provenance_clean"),
                        approval_verified: extract_bool(tm, "approval_verified"),
                        submitter: extract_str(tm, "submitter"),
                        requester: extract_str(tm, "requester"),
                        approver: extract_str(tm, "approver"),
                    }),
                    _ => None,
                };
                (
                    deleg,
                    extract_set(map, "conf"),
                    extract_set(map, "integ"),
                    extract_set(map, "payload_conf"),
                    extract_set(map, "payload_integ"),
                    extract_opt_set(map, "res_conf"),
                    extract_opt_set(map, "res_integ"),
                    tx,
                    extract_int(map, "risk"),
                )
            } else {
                (
                    None,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                    None,
                    None,
                    None,
                    0,
                )
            };

            let dbox_val = build_dbox_context_value(&DboxContextInput {
                delegation: delegation.as_ref(),
                direct_roles: &direct_roles,
                conf: &conf,
                integ: &integ,
                payload_conf: &payload_conf,
                payload_integ: &payload_integ,
                res_conf: res_conf.as_ref(),
                res_integ: res_integ.as_ref(),
                res_tags: Some(&res_tags),
                transition: transition.as_ref(),
                risk,
            });
            clean = clean
                .into_builder()
                .request_context_field("dbox", dbox_val)
                .build();
        }
        clean
    }

    /// Dry-run validates a candidate policy through all 5 compilation stages without touching live
    /// serving state, and optionally replays retained events on off-lock shadow authorizers to
    /// compute `newly_denied` / `newly_allowed` impact diffs.
    pub fn validate_policies(
        &self,
        req: ValidatePolicyRequest,
    ) -> Result<ValidatePolicyResponse, ApiError> {
        let single_spans = if req.source.is_empty() {
            Vec::new()
        } else {
            vec![DocumentSpan {
                id: "default".to_string(),
                name: "default".to_string(),
                start_line: 1,
                end_line: req.source.lines().count().max(1),
            }]
        };
        let compiled = match compile_and_shadow_validate(
            &req.source,
            &self.schemas,
            self.retention.retention_ns,
        ) {
            Ok(c) => c,
            Err(api_err) => {
                let errors = if api_err.error.details.is_empty() {
                    vec![api_err.error.message]
                } else {
                    api_err.error.details
                };
                return Ok(ValidatePolicyResponse {
                    valid: false,
                    errors,
                    warnings: Vec::new(),
                    rule_count: 0,
                    stable_ids: false,
                    rules: Vec::new(),
                    replay_diff: None,
                    assembled_source: req.source,
                    document_spans: single_spans,
                    model_hash: String::new(),
                });
            }
        };

        let mut warnings = Vec::new();
        if !compiled.stable_ids {
            warnings.push(
                "some policy rules omit explicit @id annotations; positional IDs will be assigned"
                    .to_string(),
            );
        }

        let candidate_model_hash = compute_model_hash(
            &self.world.registry_hash(),
            compiled.lowered.version_hash(),
            &self.schemas.schema_hash,
            &self.runtime_controls_hash,
        );

        let replay_diff = if req.replay_diff {
            let max_samples = req
                .max_samples
                .unwrap_or(DEFAULT_REPLAY_DIFF_MAX_SAMPLES)
                .min(MAX_REPLAY_DIFF_MAX_SAMPLES);
            // Hold `policy_swap.read()` while capturing BOTH `active_lowered` and read-only shard
            // event snapshots (strictly obeying `policy_swap -> shards -> GroupShard -> GroupHistory`)
            // so concurrent hot updates cannot skew old policy vs. captured events, and NEVER mutate
            // live shard history (`prune_expired` is prohibited on dry-run).
            let (active_lowered, active_dynamic_sensitive, mut snapshots) = {
                let active = read(&self.policy_swap);
                let active_lowered = active.compiled.lowered.clone();
                let active_dynamic_sensitive = active.references_dynamic_context;
                let cutoff = self.cutoff();
                let group_shards: Vec<(String, Shard)> = {
                    let shards = read(&self.shards);
                    match req.group_id.as_deref() {
                        Some(g) => shards
                            .get(g)
                            .map(|s| vec![(g.to_string(), Arc::clone(s))])
                            .unwrap_or_default(),
                        None => shards
                            .iter()
                            .map(|(g, s)| (g.clone(), Arc::clone(s)))
                            .collect(),
                    }
                };
                let mut snaps: Vec<(String, VecDeque<RetainedEntry>)> =
                    Vec::with_capacity(group_shards.len());
                for (group_id, shard) in group_shards {
                    let shard = lock(&shard);
                    let history = lock(&shard.history);
                    let live: VecDeque<RetainedEntry> = history
                        .retained
                        .iter()
                        .filter(|entry| entry.ts_ns >= cutoff)
                        .cloned()
                        .collect();
                    snaps.push((group_id, live));
                }
                (active_lowered, active_dynamic_sensitive, snaps)
            };
            let candidate_dynamic_sensitive = policy_references_dynamic_context(&compiled.lowered);
            snapshots.sort_by(|a, b| a.0.cmp(&b.0));

            let mut evaluated_requests = 0usize;
            let mut newly_denied = 0usize;
            let mut newly_allowed = 0usize;
            let mut samples = Vec::new();

            for (group_id, entries) in snapshots {
                let mut old_auth = Authorizer::builder(active_lowered.clone())
                    .temporal_engine(LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS))
                    .partition_temporal()
                    .mirror_rule(MirrorRule::Strict)
                    .build()
                    .map_err(|err| ApiError::new(error_code::INTERNAL_ERROR, err.to_string()))?;
                let mut new_auth = Authorizer::builder(compiled.lowered.clone())
                    .temporal_engine(LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS))
                    .partition_temporal()
                    .mirror_rule(MirrorRule::Strict)
                    .build()
                    .map_err(|err| {
                        ApiError::new(error_code::POLICY_ENGINE_REJECTED, err.to_string())
                    })?;

                for entry in entries {
                    if entry.event.kind() != KIND_REQUEST {
                        let _ = old_auth.submit(&entry.event);
                        let _ = new_auth.submit(&entry.event);
                        continue;
                    }
                    let old_replay_event = self.prepare_replay_diff_event(
                        &entry.event,
                        entry.ts_ns,
                        &group_id,
                        active_dynamic_sensitive,
                    );
                    let new_replay_event = self.prepare_replay_diff_event(
                        &entry.event,
                        entry.ts_ns,
                        &group_id,
                        candidate_dynamic_sensitive,
                    );
                    let old_res = old_auth.submit(&old_replay_event);
                    let new_res = new_auth.submit(&new_replay_event);
                    let (Ok(Some(old_resp)), Ok(Some(new_resp))) = (old_res, new_res) else {
                        warnings.push(format!(
                            "skipped non-comparable request at offset {} in group `{group_id}`",
                            entry.offset
                        ));
                        continue;
                    };
                    evaluated_requests += 1;
                    let old_dec = if old_resp.decision() == Decision::Allow {
                        DecisionKind::Allow
                    } else {
                        DecisionKind::Deny
                    };
                    let new_dec = if new_resp.decision() == Decision::Allow {
                        DecisionKind::Allow
                    } else {
                        DecisionKind::Deny
                    };
                    if old_dec != new_dec {
                        match (old_dec, new_dec) {
                            (DecisionKind::Allow, DecisionKind::Deny) => newly_denied += 1,
                            (DecisionKind::Deny, DecisionKind::Allow) => newly_allowed += 1,
                            _ => {}
                        }
                        if samples.len() < max_samples {
                            samples.push(PolicyReplayDiffSample {
                                offset: entry.offset,
                                ts_ns: entry.ts_ns,
                                group_id: group_id.clone(),
                                agent_id: extract_entity_id(&entry.event, "principal")
                                    .unwrap_or_default(),
                                action: entry.event.action().to_string(),
                                request_id: extract_request_id(&entry.event).unwrap_or_default(),
                                input: extract_event_input_json(&entry.event),
                                old_decision: old_dec,
                                new_decision: new_dec,
                                old_policies: old_resp
                                    .diagnostics()
                                    .determining()
                                    .map(|r| r.id().to_string())
                                    .collect(),
                                new_policies: new_resp
                                    .diagnostics()
                                    .determining()
                                    .map(|r| r.id().to_string())
                                    .collect(),
                            });
                        }
                    }
                }
            }

            Some(PolicyReplayDiff {
                evaluated_requests,
                newly_denied,
                newly_allowed,
                samples,
            })
        } else {
            None
        };

        Ok(ValidatePolicyResponse {
            valid: true,
            errors: Vec::new(),
            warnings,
            rule_count: compiled.rules.len(),
            stable_ids: compiled.stable_ids,
            rules: compiled.rules,
            replay_diff,
            assembled_source: req.source,
            document_spans: single_spans,
            model_hash: candidate_model_hash,
        })
    }

    fn rollback_policy(
        &self,
        active: &mut ActivePolicy,
        mut reason: String,
        partial: bool,
    ) -> ApiError {
        let prev_history = self.policy_history.serialize_current().ok();
        let prev_docs = self.policy_documents.serialize_current().ok();
        let prev_reg = self.world.serialize_current().ok();
        let rollback = self.batch_log.set_bundle(
            &active.source,
            active.generation,
            self.high_water(),
            prev_history,
            prev_docs,
            prev_reg,
        );
        if let Err(err) = rollback {
            reason.push_str(&format!("; metadata rollback failed: {err}"));
        } else if !partial {
            return ApiError::new(error_code::POLICY_ENGINE_REJECTED, reason);
        }
        let hook = lock(&self.pre_poison_sync_hook).clone();
        if let Some(hook) = hook {
            hook();
        }
        active.poisoned = Some(reason.clone());
        self.poisoned_flag.store(true, Ordering::Release);
        ApiError::new(error_code::AUTHORIZER_POISONED, reason)
    }

    fn ensure_not_poisoned(&self) -> Result<(), ApiError> {
        if self.poisoned_flag.load(Ordering::Acquire) {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                "service is poisoned due to unrecoverable state rollback failure",
            ));
        }
        Ok(())
    }

    fn rollback_shard_or_poison(
        &self,
        shard: &mut GroupShard,
        policy: &ActivePolicy,
        cause: Option<&ApiError>,
    ) -> Result<(), ApiError> {
        #[cfg(test)]
        {
            let hook = lock(&self.before_authorizer_rollback).clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(test)]
        let injected_err = self
            .fail_next_authorizer_rollback
            .swap(false, Ordering::AcqRel)
            .then(|| "injected authorizer rollback failure".to_string());
        #[cfg(not(test))]
        let injected_err: Option<String> = None;

        let rollback_res = match injected_err {
            Some(err) => Err(err),
            None => shard.rollback_authorizer(policy, &self.batch_log, self.retention),
        };
        if let Err(rb_err) = rollback_res {
            self.poisoned_flag.store(true, Ordering::Release);
            let msg = match cause {
                Some(err) => format!(
                    "{}; authorizer rollback failed: {rb_err}",
                    err.error.message
                ),
                None => format!("authorizer rollback failed: {rb_err}"),
            };
            return Err(ApiError::new(error_code::AUTHORIZER_POISONED, msg));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_taint_with_atomic_quarantine(
        &self,
        tm: &TaintManager,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: &[&str],
        now_ns: i64,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Result<TaintInspectOutcome, ApiError> {
        let (newly_quarantined_agents, mut staged_taint) =
            tm.stage_quarantine_tasks(agent_id, Some(group_id), task_ids, now_ns)?;
        if let Some(ref mut t_commit) = staged_taint {
            let mut staged_deleg = if let Some(dm) = &self.delegation {
                dm.stage_task_ttl_quarantine_agents(&newly_quarantined_agents)?
            } else {
                None
            };
            let mut meta_entries = Vec::new();
            if let Some(ref mut d_commit) = staged_deleg {
                meta_entries.extend(d_commit.take_meta_entries());
            }
            meta_entries.extend(t_commit.take_meta_entries());
            self.batch_log
                .set_meta_batch(meta_entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
                dm.commit_staged_deleg(d_commit);
            }
            tm.commit_staged_taint(staged_taint.expect("staged taint commit present"));
        }
        let mut outcome = tm.inspect_decide_readonly(
            agent_id,
            group_id,
            action,
            event,
            envelope,
            task_ids,
            now_ns,
            allow_message_declass_override,
            extra_source,
        )?;
        outcome.newly_quarantined_agents = newly_quarantined_agents;
        Ok(outcome)
    }

    /// Evaluates a request without a token-bound identity.
    pub fn decide(&self, req: DecideRequest) -> Result<DecideResponse, ApiError> {
        self.decide_as(req, None)
    }

    /// Checks the caller binding, evaluates a request (carrying any optional envelope),
    /// and reserves allowed HTTP bytes.
    pub fn decide_as(
        &self,
        req: DecideRequest,
        bound: Option<&NodeIdentity>,
    ) -> Result<DecideResponse, ApiError> {
        self.decide_as_with_options(req, bound, true)
    }

    pub(crate) fn decide_as_with_options(
        &self,
        req: DecideRequest,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
    ) -> Result<DecideResponse, ApiError> {
        self.decide_as_with_caller_options(req, bound, allow_message_declass_override, false, None)
    }

    pub(crate) fn decide_as_with_caller_options(
        &self,
        req: DecideRequest,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
        token_roles: Option<&[String]>,
    ) -> Result<DecideResponse, ApiError> {
        let kind = req.event.get("kind").and_then(|value| value.as_str());
        if kind != Some(KIND_REQUEST) {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_KIND,
                format!(
                    "decide requires event kind `{KIND_REQUEST}`, got {}",
                    kind.unwrap_or("<missing>")
                ),
            ));
        }
        let event = event_from_json(&req.event, 0).map_err(|err| {
            ApiError::with_details(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid event payload: {err}"),
                vec![err],
            )
        })?;
        self.decide_with_envelope_with_options(
            event,
            req.envelope.as_ref(),
            bound,
            allow_message_declass_override,
            force_non_ambient,
            token_roles,
        )
    }

    /// Evaluates a parsed Dogwood request [`Event`] with optional delegation/IFC
    /// [`RequestEnvelope`] and token-bound [`NodeIdentity`].
    pub fn decide_with_envelope(
        &self,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        bound: Option<&NodeIdentity>,
    ) -> Result<DecideResponse, ApiError> {
        self.decide_with_envelope_with_options(event, envelope, bound, true, false, None)
    }

    fn decide_with_envelope_with_options(
        &self,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
        token_roles: Option<&[String]>,
    ) -> Result<DecideResponse, ApiError> {
        if event.kind() != KIND_REQUEST {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_KIND,
                format!(
                    "decide requires event kind `{KIND_REQUEST}`, got {}",
                    event.kind()
                ),
            ));
        }
        let (group, key) = validate_event_identity(&event, bound)?;
        let agent_id = key.0.clone();
        if has_self_reported_dbox(&event) {
            return Err(ApiError::new(
                error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
                "client-supplied events must not include server-owned `context.dbox`",
            ));
        }
        if event.entity_uids().next().is_some() {
            return Err(ApiError::new(
                error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
                "client-supplied events must not include server-owned `entities` or `parents`",
            ));
        }
        if force_non_ambient
            && envelope
                .and_then(|e| e.delegation_permit.as_deref())
                .is_none()
        {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "key with require_delegation requires a valid delegation permit",
            ));
        }
        let action = event.action().to_string();
        if matches!(
            action.as_str(),
            ACTION_TAINT_DECLASSIFY | ACTION_TAINT_ENDORSE
        ) {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "action `{action}` is server-managed and cannot be submitted via /v1/decide"
                ),
            ));
        }
        validate_a2a_sender(&event, &action, &agent_id)?;
        let ro_candidate = ro_runtime_request_candidate(&self.ro_runtime, &action, &event);
        let event = canonicalize_fs_event_paths(&action, event, envelope)?;

        let budget = self.egress_budget.filter(|_| action == ACTION_HTTP_REQUEST);
        let bytes = if budget.is_some() {
            Some(body_bytes(&event).ok_or_else(|| {
                ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    "input.body_bytes must be a non-negative integer",
                )
            })?)
        } else {
            None
        };

        let input_json = extract_event_input_json(&event);
        let audit_group = group.clone();
        let audit_agent = agent_id.clone();
        let audit_action = action.clone();

        let _gate = self.global_gate.as_ref().map(lock);
        self.ensure_not_poisoned()?;
        let result = self.decide_under_policy(
            group,
            key,
            agent_id,
            action,
            event,
            envelope,
            budget,
            bytes,
            allow_message_declass_override,
            force_non_ambient,
            ro_candidate,
            token_roles,
        );
        if let Err(ref err) = result
            && err.error.code == error_code::AUTHORIZER_POISONED
            && self.poisoned_flag.load(Ordering::Acquire)
        {
            let mut active = write(&self.policy_swap);
            if active.poisoned.is_none() {
                active.poisoned = Some(err.error.message.clone());
            }
        }
        let (resp, audit_ctx) = result?;
        let audit_record = DecisionAuditRecord {
            audit_id: 0,
            ts_ns: resp.ts_ns,
            request_id: resp.request_id.clone(),
            group_id: audit_group.clone(),
            agent_id: audit_agent.clone(),
            action: audit_action,
            input: input_json,
            decision: resp.decision,
            determining_policies: resp
                .determining_policies
                .iter()
                .map(|p| p.id.clone())
                .collect(),
            errors: resp.errors.clone(),
            generation: resp.generation,
            policy_hash: resp.policy_hash.clone(),
            model_hash: resp.model_hash.clone(),
            delegation: audit_ctx.delegation,
            taints: audit_ctx.taints,
            roles: audit_ctx.roles,
            resource_tags: audit_ctx.resource_tags,
        };
        // Fail-closed: audit persistence failure returns 503 and never returns Allow.
        // Broadcast happens inside the ordered `AuditStore` writer right after commit
        // so SSE emission order strictly matches persisted `audit_id` order under concurrency.
        let _persisted = self
            .audit
            .append(audit_record, Some(&self.audit_tx))
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.registry
            .touch_passive(&audit_agent, &audit_group, resp.ts_ns, resp.generation);
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_under_policy(
        &self,
        group: String,
        key: ReservationKey,
        agent_id: String,
        action: String,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        budget: Option<EgressBudgetConfig>,
        bytes: Option<u64>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
        ro_candidate: bool,
        token_roles: Option<&[String]>,
    ) -> Result<(DecideResponse, AuditDecisionContext), ApiError> {
        let policy = self.read_policy_tracked();
        if let Some(reason) = &policy.poisoned {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                reason.clone(),
            ));
        }
        self.ensure_not_poisoned()?;

        let classifier = self.world.classifier();
        let resolved_roles =
            resolved_roles_from_classifier(&classifier, &agent_id, &group, token_roles);
        let direct_roles_set: BTreeSet<String> =
            resolved_roles.direct_roles.iter().cloned().collect();
        let classification = classifier.classify_event(&action, &event, envelope);
        let mut res_tags = classification.res_tags;
        if self.options.bench_options.disable_precision_escapes()
            && matches!(
                action.as_str(),
                ACTION_HTTP_REQUEST
                    | dbox_proto::ACTION_NET_CONNECT
                    | dbox_proto::ACTION_WEBSOCKET_CONNECT
                    | dbox_proto::ACTION_MCP_CALL
            )
        {
            res_tags.clear();
        }
        let has_dynamic_resource_tags = !res_tags.is_empty()
            || !classification.content_label.is_empty()
            || !classification.metadata_label.is_empty();
        let agent_requires_delegation = classifier.agent_requires_delegation(&agent_id);
        let require_delegation_effective = force_non_ambient
            || agent_requires_delegation
            || self
                .delegation
                .as_ref()
                .is_some_and(|dm| dm.is_non_ambient(&agent_id));
        if self.delegation.is_none()
            && (require_delegation_effective
                || envelope
                    .and_then(|e| e.delegation_permit.as_deref())
                    .is_some())
        {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation verification is not enabled on this server",
            ));
        }

        let admin_quarantined = self.quarantine.is_quarantined(&agent_id);
        let admin_quarantine_reason = admin_quarantined.then(|| self.quarantine.reason(&agent_id));

        let ifc_active = self.ifc_active();
        let has_pending_delete_permits =
            action == ACTION_FS_DELETE && !lock(&self.admitted_requests).entries.is_empty();
        let sec_needed =
            self.delegation.is_some() || ifc_active || has_pending_delete_permits;

        // Pure Dogwood path (no delegation, IFC, or delete permits): lock-free across groups,
        // with single-transaction commit when HTTP egress budgeting is active.
        if !sec_needed {
            return self.decide_pure_dogwood(
                &policy,
                &classifier,
                &group,
                key,
                &action,
                event,
                budget,
                bytes,
                admin_quarantined,
                admin_quarantine_reason.as_ref().and_then(|r| r.as_deref()),
                ro_candidate,
                &resolved_roles,
                &direct_roles_set,
                &res_tags,
                has_dynamic_resource_tags,
            );
        }

        // Concurrent read-lock fast path: requests that require no security or budget
        // metadata writes hold `security_eval_lock.read()` and submit directly via `LogCmd::Append`,
        // unlocking `BatchLog` group commit across concurrent callers.
        let try_read_fast = !self.options.bench_options.omit_durable_taint()
            && budget.is_none()
            && !matches!(
                action.as_str(),
                ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE | ACTION_FS_DELETE | ACTION_FS_MOVE
            );
        if try_read_fast
            && let Some(res) = self.try_decide_security_readonly(
                &policy,
                &classifier,
                &group,
                &key,
                &action,
                &event,
                envelope,
                allow_message_declass_override,
                agent_requires_delegation,
                ifc_active,
                admin_quarantined,
                admin_quarantine_reason.as_ref().and_then(|r| r.as_deref()),
                ro_candidate,
                &resolved_roles,
                &direct_roles_set,
                token_roles,
                &res_tags,
                has_dynamic_resource_tags,
            )?
        {
            self.security_fastpath_decisions
                .fetch_add(1, Ordering::Relaxed);
            return Ok(res);
        }

        // Security write path: acquire `security_eval_lock.write()` (after dropping any read guard)
        // and merge the event append + all post-decision security/budget metadata into one atomic
        // `append_bytes_with_meta` redb transaction.
        let sec_eval = write(&self.security_eval_lock);
        // Re-check poisoned flag AFTER acquiring `security_eval_lock` so threads queued
        // behind a double-faulting transaction fail closed immediately.
        self.ensure_not_poisoned()?;

        if self.options.bench_options.omit_durable_taint() {
            let removed = self
                .batch_log
                .prune_expired(
                    self.cutoff(),
                    self.high_water(),
                    self.retention.prune_batch,
                    true,
                )
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.maybe_clear_ephemeral_taint(removed, true)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        }

        let inspect_now_ns = now_ns().max(self.high_water());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());
        let (mut effective_task_id, verified_envelope_tok) =
            self.resolve_decide_task_id(&event, envelope, inspect_now_ns)?;

        // Read pass 1: inspect taint state across caller's global active epoch union and atomically
        // mirror newly expired task quarantines into delegation via `set_meta_batch`.
        let mut taint_outcome: Option<TaintInspectOutcome> = if ifc_active {
            Some(self.inspect_taint_with_atomic_quarantine(
                &self.taint,
                &agent_id,
                &group,
                &action,
                &event,
                envelope,
                &[effective_task_id.as_str()],
                inspect_now_ns,
                allow_message_declass_override,
                None,
            )?)
        } else {
            None
        };

        // Read pass 2: evaluate delegation (may read taint via callbacks under delegation -> taint).
        let mut handoff_child_token: Option<(String, String, String)> = None;
        let deleg_outcome: Option<DelegationEvalOutcome> = if let Some(dm) = &self.delegation {
            let res_conf = taint_outcome
                .as_ref()
                .and_then(|o| o.resource_conf.as_ref());
            let has_integ = |subject: &str| {
                ifc_active && self.taint.has_any_active_integrity_defect(subject)
            };
            let res_tags_opt = (!res_tags.is_empty()).then_some(&res_tags);
            let build_upstream_dbox = |up_agent: &str,
                                       up_group: &str,
                                       deleg_ctx: &DboxDelegationCtx,
                                       up_risk: u32|
             -> Value {
                let effective_token_roles = if up_agent == agent_id && up_group == group {
                    token_roles
                } else {
                    None
                };
                self.build_upstream_dbox_value(
                    &classifier,
                    up_agent,
                    up_group,
                    effective_token_roles,
                    &action,
                    &event,
                    envelope,
                    deleg_ctx,
                    up_risk,
                    inspect_now_ns,
                    allow_message_declass_override,
                    ifc_active,
                    res_tags_opt,
                )
            };
            let attach_upstream_roles = |ev: Event, up_agent: &str, up_group: &str| -> Event {
                let effective_token_roles = if up_agent == agent_id && up_group == group {
                    token_roles
                } else {
                    None
                };
                let up_roles = resolved_roles_from_classifier(
                    &classifier,
                    up_agent,
                    up_group,
                    effective_token_roles,
                );
                attach_role_parents_for_effective(ev, up_agent, &up_roles)
            };
            let handoff_target = if action == ACTION_AGENT_HANDOFF {
                match (
                    event_input_str(&event, "to_agent")
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    event_input_str(&event, "to_group")
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(to_a), Some(to_g)) => Some((to_a, to_g)),
                    _ => None,
                }
            } else {
                None
            };
            let is_child_handoff = match (verified_envelope_tok.as_ref(), handoff_target) {
                (Some(verified), Some((to_a, to_g))) => {
                    verified.tail_agent == to_a
                        && verified.tail_group == to_g
                        && (to_a != agent_id || to_g != group)
                }
                _ => false,
            };
            if action == ACTION_AGENT_HANDOFF {
                if raw_token.is_none()
                    && (dm.is_non_ambient(&agent_id)
                        || agent_requires_delegation
                        || dm.has_active_obligations(&agent_id, inspect_now_ns))
                {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        "non-ambient or obligated principal cannot perform unauthenticated handoff",
                    ));
                }
                if raw_token.is_some() && !is_child_handoff {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        "agent:handoff with delegation permit must bind the child permit to the handoff target",
                    ));
                }
            }
            if is_child_handoff {
                let (to_a, to_g) = handoff_target.expect("handoff target present");
                let raw = raw_token.expect("delegation permit present");
                let outcome = dm.evaluate_handoff_child_token_staged_with_roles(
                    &agent_id,
                    &group,
                    to_a,
                    to_g,
                    &event,
                    raw,
                    &has_integ,
                    &build_upstream_dbox,
                    &attach_upstream_roles,
                    inspect_now_ns,
                )?;
                handoff_child_token = Some((to_a.to_string(), to_g.to_string(), raw.to_string()));
                Some(outcome)
            } else {
                if raw_token.is_none() && agent_requires_delegation {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        "agent with require_delegation must present a valid delegation permit",
                    ));
                }
                Some(dm.evaluate_request_staged_with_roles(
                    &agent_id,
                    &group,
                    &action,
                    &event,
                    raw_token,
                    res_conf,
                    &has_integ,
                    &build_upstream_dbox,
                    &attach_upstream_roles,
                    inspect_now_ns,
                )?)
            }
        } else {
            None
        };

        // Merge taint across ALL tasks surfaced by active delegation obligations
        // without overwriting prior outcomes, committing any newly triggered quarantines atomically.
        if let Some(ref outcome) = deleg_outcome {
            let extra_tasks: Vec<&str> = outcome
                .task_ids
                .iter()
                .map(String::as_str)
                .filter(|tid| *tid != effective_task_id.as_str())
                .collect();
            if !extra_tasks.is_empty() && ifc_active {
                let mut all_tasks: Vec<&str> = Vec::with_capacity(extra_tasks.len() + 1);
                all_tasks.push(effective_task_id.as_str());
                all_tasks.extend(extra_tasks);
                let extra_out = self.inspect_taint_with_atomic_quarantine(
                    &self.taint,
                    &agent_id,
                    &group,
                    &action,
                    &event,
                    envelope,
                    &all_tasks,
                    inspect_now_ns,
                    allow_message_declass_override,
                    None,
                )?;
                taint_outcome = Some(match taint_outcome {
                    Some(prev) => merge_taint_outcomes(prev, extra_out),
                    None => extra_out,
                });
            }
            if effective_task_id == DEFAULT_TASK_ID
                && let Some(resolved_tid) = outcome.task_id.as_deref()
            {
                effective_task_id = resolved_tid.to_string();
            }
        }
        // Build the complete deduplicated set of effective active task IDs.
        let effective_task_ids = collect_effective_task_ids(
            &effective_task_id,
            deleg_outcome
                .as_ref()
                .map_or(&[], |o| o.task_ids.as_slice()),
        );

        let deleg_hard_deny = deleg_outcome.as_ref().is_some_and(|o| {
            !o.in_scope || !o.chain_policies_ok || !o.clearance_ok || o.deny_reason.is_some()
        });
        let taint_hard_deny = taint_outcome.as_ref().is_some_and(|o| o.quarantined);
        let security_hard_deny = deleg_hard_deny || taint_hard_deny || admin_quarantined;

        let res_tags_opt = (!res_tags.is_empty()).then_some(&res_tags);
        let event = build_security_event(
            event,
            self.delegation.is_some()
                || ifc_active
                || res_tags_opt.is_some()
                || !direct_roles_set.is_empty()
                || admin_quarantined,
            &direct_roles_set,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            res_tags_opt,
            admin_quarantined,
        );
        let event = attach_role_parents_for_effective(event, &agent_id, &resolved_roles);

        let shard_arc = self.shard(&group, &policy)?;
        let generation = policy.generation;
        let policy_hash = policy.policy_hash.clone();
        let model_hash = policy.model_hash.clone();

        // Step 1 (under GroupShard lock): evaluate Dogwood rules in deferred mode without
        // flushing to redb or mutating `egress_budget` yet.
        let (
            decision,
            ts_ns,
            determining_policies,
            errors,
            event,
            reservation,
            hit_risk_rule,
            deferred,
        ) = {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let event = event.into_builder().timestamp(self.next_ts_ns()).build();
            let ts_ns = event.timestamp();
            let mut reservation = None;
            if let (Some(config), Some(offered)) = (budget, bytes) {
                let cutoff = ts_ns.saturating_sub(self.retention.retention_ns.max(0));
                {
                    let mut history = lock(&shard.history);
                    history.prune_expired(cutoff);
                    if history.has_terminal_record(&key.0, ACTION_HTTP_REQUEST, &key.1) {
                        return Err(ApiError::new(
                            error_code::INVALID_EVENT_PAYLOAD,
                            "request_id already completed within retention window",
                        ));
                    }
                }
                let b = &mut shard.egress_budget;
                b.expire(ts_ns, config);
                if b.in_flight.contains_key(&key) {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        "duplicate active request_id for in-flight egress budget reservation",
                    ));
                }
                if !security_hard_deny {
                    let used = b.completed_bytes + u128::from(b.reserved_bytes);
                    let charge = u128::from(offered) + u128::from(config.header_overhead_bytes);
                    let max = u128::from(config.max_bytes);
                    if used < max && used + charge <= max {
                        reservation = offered.checked_add(config.header_overhead_bytes);
                    }
                }
            }

            let (resp_opt, deferred) = shard.submit_deferred(&event)?;
            let Some(resp) = resp_opt else {
                let err = ApiError::new(
                    error_code::INVALID_EVENT_KIND,
                    "event was treated as non-decision kind by authorizer",
                );
                self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                return Err(err);
            };
            let (mut decision, mut determining_policies, mut errors, hit_risk_rule) =
                resolve_authorizer_decision(
                    &resp,
                    &policy.compiled.risk_rules,
                    deleg_hard_deny,
                    taint_hard_deny,
                    deleg_outcome.as_ref(),
                    taint_outcome.as_ref(),
                    budget.is_some(),
                    reservation.is_some(),
                );
            if admin_quarantined {
                apply_admin_quarantine(
                    &mut decision,
                    &mut determining_policies,
                    &mut errors,
                    admin_quarantine_reason.as_ref().and_then(|r| r.as_deref()),
                );
            }
            (
                decision,
                ts_ns,
                determining_policies,
                errors,
                event,
                reservation,
                hit_risk_rule,
                deferred,
            )
        };

        // Step 2 (GroupShard unlocked, `security_eval_lock.write()` held): stage all delegation,
        // IFC taint, risk-hit, and `fs:delete` admission-permit metadata WITHOUT writing to disk
        // or publishing to memory. On any error (e.g. 429 TAINT_CAPACITY_EXCEEDED), roll back the
        // deferred Authorizer state cleanly.
        struct StagedDecidePostCommit {
            deleg: Option<crate::deleg::StagedDelegCommit>,
            taint: Option<crate::taint::StagedTaintCommit>,
            admitted: Option<AdmittedDeleteStore>,
            updated_ver: Option<u64>,
            meta_entries: Vec<(String, Vec<u8>)>,
        }
        let mut final_taint_version = taint_outcome.as_ref().map(|o| o.taint_version);
        let stage_result: Result<StagedDecidePostCommit, ApiError> = (|| {
            let mut staged_deleg = None;
            let mut staged_taint = None;
            let mut staged_admitted = None;
            let mut updated_ver = None;
            let mut meta_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(6);

            if decision == DecisionKind::Allow {
                let empty_fanout = PendingFanout::default();
                let pending_fanout = deleg_outcome
                    .as_ref()
                    .map_or(&empty_fanout, |o| &o.pending_fanout);
                if let Some(dm) = &self.delegation {
                    let handoff_ob = handoff_child_token.as_ref().map(|(to_a, to_g, child_tok)| {
                        (to_a.as_str(), to_g.as_str(), child_tok.as_str())
                    });
                    let peer_target_owned = if handoff_ob.is_none() {
                        if action == ACTION_AGENT_MESSAGE {
                            event_input_str(&event, "to_agent")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        } else if action == ACTION_HTTP_REQUEST {
                            ifc_active
                                .then(|| self.taint.find_peer_agent(&event))
                                .flatten()
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let peer_prop = peer_target_owned
                        .as_deref()
                        .map(|target| (agent_id.as_str(), target, raw_token));
                    staged_deleg =
                        dm.stage_post_allow_commit(pending_fanout, handoff_ob, peer_prop, ts_ns)?;
                }

                if !self.options.bench_options.skip_pre_allow_taint() && ifc_active {
                    let (ver, commit) = self.taint.stage_prepropagate_on_allow_with_override(
                        &agent_id,
                        &group,
                        &action,
                        &event,
                        envelope,
                        effective_task_ids.as_slice(),
                        ts_ns,
                        allow_message_declass_override,
                        None,
                    )?;
                    updated_ver = Some(ver);
                    staged_taint = commit;
                }

                if let Some(ref mut d_commit) = staged_deleg {
                    meta_entries.extend(d_commit.take_meta_entries());
                }
                if let Some(ref mut t_commit) = staged_taint {
                    meta_entries.extend(t_commit.take_meta_entries());
                }

                // Durably persist `fs:delete` admission permits together with the
                // decide-time `(ObjectKey, ObjectRecord.version)` snapshot.
                if action == ACTION_FS_DELETE && ifc_active {
                    let norm_path = event_input_str(&event, "path").and_then(normalize_fs_path);
                    let expected_obj = norm_path.as_deref().and_then(|p| {
                        if let Some(ref st) = staged_taint {
                            st.snapshot_fs_path_object(p)
                        } else {
                            self.taint.snapshot_fs_path_object(p)
                        }
                    });
                    let (expected_object_key, expected_object_version) = match expected_obj {
                        Some((k, v)) => (Some(k), Some(v)),
                        None => (None, None),
                    };
                    let permit = AdmittedDeletePermit {
                        agent_id: agent_id.clone(),
                        group_id: group.clone(),
                        request_id: key.1.clone(),
                        normalized_path: norm_path,
                        ts_ns,
                        expected_object_key,
                        expected_object_version,
                    };
                    let (next_store, bytes) = lock(&self.admitted_requests)
                        .stage_insert(permit)
                        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                    meta_entries.push((META_ADMITTED_DELETES.to_string(), bytes));
                    staged_admitted = Some(next_store);
                }
            } else if hit_risk_rule && let Some(dm) = &self.delegation {
                staged_deleg = dm.stage_record_risk_hit(&agent_id, 1, ts_ns)?;
                if let Some(ref mut d_commit) = staged_deleg {
                    meta_entries.extend(d_commit.take_meta_entries());
                }
            }

            Ok(StagedDecidePostCommit {
                deleg: staged_deleg,
                taint: staged_taint,
                admitted: staged_admitted,
                updated_ver,
                meta_entries,
            })
        })();

        let StagedDecidePostCommit {
            deleg: staged_deleg,
            taint: staged_taint,
            admitted: staged_admitted,
            updated_ver,
            mut meta_entries,
        } = match stage_result {
            Ok(staged) => staged,
            Err(err) => {
                let mut shard = lock(&shard_arc);
                self.ensure_not_poisoned()?;
                self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                return Err(err);
            }
        };

        // Step 3 (under GroupShard lock): reserve egress budget (if allowed), then atomically
        // commit the deferred event + all security/budget metadata in a SINGLE redb transaction!
        {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let mut reserved_budget = false;
            if decision == DecisionKind::Allow
                && let Some(reserved_bytes) = reservation
            {
                let b = &mut shard.egress_budget;
                if let Err(err) = b.reserve(
                    key.clone(),
                    ts_ns,
                    reserved_bytes,
                    effective_task_ids.clone(),
                ) {
                    let api_err = ApiError::new(error_code::STORAGE_UNAVAILABLE, err);
                    self.rollback_shard_or_poison(&mut shard, &policy, Some(&api_err))?;
                    return Err(api_err);
                }
                reserved_budget = true;
                match b.encode_in_flight() {
                    Ok(encoded) => meta_entries.push((reservation_key(&group), encoded)),
                    Err(err) => {
                        b.rollback_reservation(&key, ts_ns);
                        let api_err = ApiError::new(error_code::STORAGE_UNAVAILABLE, err);
                        self.rollback_shard_or_poison(&mut shard, &policy, Some(&api_err))?;
                        return Err(api_err);
                    }
                }
            }

            let commit_res = if let Some(deferred_ev) = deferred {
                shard
                    .commit_deferred_with_meta(
                        &self.batch_log,
                        self.retention,
                        deferred_ev,
                        meta_entries,
                    )
                    .map(|_| ())
            } else if !meta_entries.is_empty() {
                self.batch_log
                    .set_meta_batch(meta_entries)
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))
            } else {
                Ok(())
            };
            if let Err(err) = commit_res {
                if reserved_budget {
                    shard.egress_budget.rollback_reservation(&key, ts_ns);
                }
                self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                return Err(err);
            }
        }

        // Step 4 (GroupShard unlocked, `security_eval_lock.write()` held): publish committed
        // staged security metadata to memory.
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        if let Some(t_commit) = staged_taint {
            self.taint.commit_staged_taint(t_commit);
        }
        if let Some(next_store) = staged_admitted {
            *lock(&self.admitted_requests) = next_store;
        }
        if let Some(ver) = updated_ver {
            final_taint_version = Some(ver);
        }

        let audit_ctx = build_audit_context(
            self.delegation.is_some() || ifc_active || admin_quarantined,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            admin_quarantined,
            &resolved_roles,
            &res_tags,
        );

        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            &policy,
            &classifier,
            decision,
            &errors,
            &action,
            Some(&event),
            envelope,
            deleg_outcome.as_ref(),
            has_dynamic_resource_tags,
            ifc_active,
        );

        drop(sec_eval);
        drop(policy);
        self.security_mutating_decisions
            .fetch_add(1, Ordering::Relaxed);

        Ok((
            DecideResponse {
                decision,
                ts_ns,
                request_id: key.1,
                generation,
                policy_hash,
                model_hash,
                determining_policies,
                errors,
                taint_version: final_taint_version,
                delegation_task_id: deleg_outcome.and_then(|o| o.task_id),
                ro_runtime_cacheable,
            },
            audit_ctx,
        ))
    }

    fn resolve_decide_task_id(
        &self,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        inspect_now_ns: i64,
    ) -> Result<(String, Option<dbox_proto::VerifiedDelegation>), ApiError> {
        let env_task_id = envelope
            .and_then(|e| e.task_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let input_task_id = event_input_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());

        if let Some(raw) = raw_token {
            let Some(dm) = &self.delegation else {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "delegation permit presented while delegation is not enabled on this server",
                ));
            };
            let verified = dm.verify_envelope_token(raw, inspect_now_ns)?;
            if let Some(et) = env_task_id
                && et != verified.task_id
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "envelope.task_id '{et}' does not match delegation permit task_id '{}'",
                        verified.task_id
                    ),
                ));
            }
            if let Some(it) = input_task_id
                && it != verified.task_id
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "event input.task_id '{it}' does not match delegation permit task_id '{}'",
                        verified.task_id
                    ),
                ));
            }
            let tid = verified.task_id.clone();
            Ok((tid, Some(verified)))
        } else {
            if let (Some(et), Some(it)) = (env_task_id, input_task_id)
                && et != it
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!("envelope.task_id '{et}' conflicts with event input.task_id '{it}'"),
                ));
            }
            let tid = env_task_id
                .or(input_task_id)
                .unwrap_or(DEFAULT_TASK_ID)
                .to_string();
            if tid != DEFAULT_TASK_ID
                && let Some(dm) = &self.delegation
                && !dm.is_task_open(&tid, inspect_now_ns)
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!("unauthenticated task_id '{tid}' is not an open delegation task"),
                ));
            }
            Ok((tid, None))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_upstream_dbox_value(
        &self,
        classifier: &WorldClassifier,
        up_agent: &str,
        up_group: &str,
        effective_token_roles: Option<&[String]>,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        deleg_ctx: &DboxDelegationCtx,
        up_risk: u32,
        inspect_now_ns: i64,
        allow_message_declass_override: bool,
        ifc_active: bool,
        res_tags: Option<&BTreeSet<String>>,
    ) -> Value {
        let up_roles = classifier.resolve_roles(up_agent, up_group, effective_token_roles);
        let up_admin_risk: u32 = if self.quarantine.is_quarantined(up_agent) {
            QUARANTINED_RISK
        } else {
            0
        };
        if ifc_active {
            let snap = self.taint.inspect_upstream_for_cedar_nt(
                up_agent,
                up_group,
                action,
                event,
                envelope,
                &deleg_ctx.task_id,
                inspect_now_ns,
                allow_message_declass_override,
                None,
            );
            let taint_risk: u32 = if snap.quarantined {
                QUARANTINED_RISK
            } else if !snap.principal_integ.is_empty() {
                2
            } else {
                0
            };
            let combined_risk = up_risk.max(taint_risk).max(up_admin_risk);
            build_dbox_context_value(&DboxContextInput {
                delegation: Some(deleg_ctx),
                direct_roles: &up_roles.direct_roles,
                conf: &snap.principal_conf,
                integ: &snap.principal_integ,
                payload_conf: &snap.payload_conf,
                payload_integ: &snap.payload_integ,
                res_conf: snap.resource_conf.as_ref(),
                res_integ: snap.resource_integ.as_ref(),
                res_tags,
                transition: None,
                risk: i64::from(combined_risk),
            })
        } else {
            let empty = BTreeSet::new();
            let combined_risk = up_risk.max(up_admin_risk);
            build_dbox_context_value(&DboxContextInput {
                delegation: Some(deleg_ctx),
                direct_roles: &up_roles.direct_roles,
                conf: &empty,
                integ: &empty,
                payload_conf: &empty,
                payload_integ: &empty,
                res_conf: None,
                res_integ: None,
                res_tags,
                transition: None,
                risk: i64::from(combined_risk),
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_pure_dogwood(
        &self,
        policy: &ActivePolicy,
        classifier: &WorldClassifier,
        group: &str,
        key: ReservationKey,
        action: &str,
        event: Event,
        budget: Option<EgressBudgetConfig>,
        bytes: Option<u64>,
        admin_quarantined: bool,
        admin_quarantine_reason: Option<&str>,
        ro_candidate: bool,
        resolved_roles: &ResolvedRoles,
        direct_roles_set: &BTreeSet<String>,
        res_tags: &BTreeSet<String>,
        has_dynamic_resource_tags: bool,
    ) -> Result<(DecideResponse, AuditDecisionContext), ApiError> {
        let fs_path_is_dynamic = action == ACTION_FS_READ
            && event_input_str(&event, "path")
                .is_some_and(|p| classifier.is_dynamic_fs_path(p));
        let res_tags_opt = (!res_tags.is_empty()).then_some(res_tags);
        let attach_dbox = res_tags_opt.is_some()
            || !direct_roles_set.is_empty()
            || policy.references_dynamic_context
            || admin_quarantined;
        let event = build_security_event(
            event,
            attach_dbox,
            direct_roles_set,
            None,
            None,
            res_tags_opt,
            admin_quarantined,
        );
        let event = attach_role_parents_for_effective(event, &key.0, resolved_roles);
        let shard_arc = self.shard(group, policy)?;
        let generation = policy.generation;
        let policy_hash = policy.policy_hash.clone();
        let model_hash = policy.model_hash.clone();
        let (decision, ts_ns, determining_policies, errors) = {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let event = event.into_builder().timestamp(self.next_ts_ns()).build();
            let ts_ns = event.timestamp();
            if let (Some(config), Some(offered)) = (budget, bytes) {
                let cutoff = ts_ns.saturating_sub(self.retention.retention_ns.max(0));
                {
                    let mut history = lock(&shard.history);
                    history.prune_expired(cutoff);
                    if history.has_terminal_record(&key.0, ACTION_HTTP_REQUEST, &key.1) {
                        return Err(ApiError::new(
                            error_code::INVALID_EVENT_PAYLOAD,
                            "request_id already completed within retention window",
                        ));
                    }
                }
                let b = &mut shard.egress_budget;
                b.expire(ts_ns, config);
                if b.in_flight.contains_key(&key) {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        "duplicate active request_id for in-flight egress budget reservation",
                    ));
                }
                let reservation = if !admin_quarantined {
                    let used = b.completed_bytes + u128::from(b.reserved_bytes);
                    let charge = u128::from(offered) + u128::from(config.header_overhead_bytes);
                    let max = u128::from(config.max_bytes);
                    if used < max && used + charge <= max {
                        offered.checked_add(config.header_overhead_bytes)
                    } else {
                        None
                    }
                } else {
                    None
                };

                // defer commit during Dogwood eval and combine event + reservation into 1 fsync.
                let (resp_opt, deferred) = shard.submit_deferred(&event)?;
                let Some(resp) = resp_opt else {
                    let err = ApiError::new(
                        error_code::INVALID_EVENT_KIND,
                        "event was treated as non-decision kind by authorizer",
                    );
                    self.rollback_shard_or_poison(&mut shard, policy, Some(&err))?;
                    return Err(err);
                };
                let (mut decision, mut determining_policies, mut errors, _) =
                    resolve_authorizer_decision(
                        &resp,
                        &policy.compiled.risk_rules,
                        false,
                        false,
                        None,
                        None,
                        true,
                        reservation.is_some(),
                    );
                if admin_quarantined {
                    apply_admin_quarantine(
                        &mut decision,
                        &mut determining_policies,
                        &mut errors,
                        admin_quarantine_reason,
                    );
                }
                let mut meta_entries = Vec::new();
                let mut reserved_budget = false;
                if decision == DecisionKind::Allow
                    && let Some(reserved_bytes) = reservation
                {
                    let b = &mut shard.egress_budget;
                    if let Err(err) = b.reserve(key.clone(), ts_ns, reserved_bytes, Vec::new()) {
                        let api_err = ApiError::new(error_code::STORAGE_UNAVAILABLE, err);
                        self.rollback_shard_or_poison(&mut shard, policy, Some(&api_err))?;
                        return Err(api_err);
                    }
                    reserved_budget = true;
                    match b.encode_in_flight() {
                        Ok(encoded) => meta_entries.push((reservation_key(group), encoded)),
                        Err(err) => {
                            b.rollback_reservation(&key, ts_ns);
                            let api_err = ApiError::new(error_code::STORAGE_UNAVAILABLE, err);
                            self.rollback_shard_or_poison(&mut shard, policy, Some(&api_err))?;
                            return Err(api_err);
                        }
                    }
                }
                if let Some(deferred_ev) = deferred
                    && let Err(err) = shard.commit_deferred_with_meta(
                        &self.batch_log,
                        self.retention,
                        deferred_ev,
                        meta_entries,
                    )
                {
                    if reserved_budget {
                        shard.egress_budget.rollback_reservation(&key, ts_ns);
                    }
                    self.rollback_shard_or_poison(&mut shard, policy, Some(&err))?;
                    return Err(err);
                }
                (decision, ts_ns, determining_policies, errors)
            } else {
                let resp = shard.submit(&event)?.ok_or_else(|| {
                    ApiError::new(
                        error_code::INVALID_EVENT_KIND,
                        "event was treated as non-decision kind by authorizer",
                    )
                })?;
                let (mut decision, mut determining_policies, mut errors, _) =
                    resolve_authorizer_decision(
                        &resp,
                        &policy.compiled.risk_rules,
                        false,
                        false,
                        None,
                        None,
                        false,
                        false,
                    );
                if admin_quarantined {
                    apply_admin_quarantine(
                        &mut decision,
                        &mut determining_policies,
                        &mut errors,
                        admin_quarantine_reason,
                    );
                }
                (decision, ts_ns, determining_policies, errors)
            }
        };
        let audit_ctx = build_audit_context(
            admin_quarantined,
            None,
            None,
            admin_quarantined,
            resolved_roles,
            res_tags,
        );
        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            policy,
            classifier,
            decision,
            &errors,
            action,
            None,
            None,
            None,
            has_dynamic_resource_tags || fs_path_is_dynamic,
            false,
        );
        Ok((
            DecideResponse {
                decision,
                ts_ns,
                request_id: key.1,
                generation,
                policy_hash,
                model_hash,
                determining_policies,
                errors,
                taint_version: None,
                delegation_task_id: None,
                ro_runtime_cacheable,
            },
            audit_ctx,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn try_decide_security_readonly(
        &self,
        policy: &ActivePolicy,
        classifier: &WorldClassifier,
        group: &str,
        key: &ReservationKey,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        allow_message_declass_override: bool,
        agent_requires_delegation: bool,
        ifc_active: bool,
        admin_quarantined: bool,
        admin_quarantine_reason: Option<&str>,
        ro_candidate: bool,
        resolved_roles: &ResolvedRoles,
        direct_roles_set: &BTreeSet<String>,
        token_roles: Option<&[String]>,
        res_tags: &BTreeSet<String>,
        has_dynamic_resource_tags: bool,
    ) -> Result<Option<(DecideResponse, AuditDecisionContext)>, ApiError> {
        let agent_id = key.0.as_str();
        let sec_read = read(&self.security_eval_lock);
        self.ensure_not_poisoned()?;

        let inspect_now_ns = now_ns().max(self.high_water());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());
        let (mut effective_task_id, _) =
            self.resolve_decide_task_id(event, envelope, inspect_now_ns)?;

        let mut taint_outcome: Option<TaintInspectOutcome> = if ifc_active {
            if self
                .taint
                .has_pending_quarantine(agent_id, &[effective_task_id.as_str()], inspect_now_ns)?
            {
                return Ok(None);
            }
            Some(self.taint.inspect_decide_readonly(
                agent_id,
                group,
                action,
                event,
                envelope,
                &[effective_task_id.as_str()],
                inspect_now_ns,
                allow_message_declass_override,
                None,
            )?)
        } else {
            None
        };

        let deleg_outcome: Option<DelegationEvalOutcome> = if let Some(dm) = &self.delegation {
            let res_conf = taint_outcome
                .as_ref()
                .and_then(|o| o.resource_conf.as_ref());
            let has_integ = |subject: &str| {
                ifc_active && self.taint.has_any_active_integrity_defect(subject)
            };
            let res_tags_opt = (!res_tags.is_empty()).then_some(res_tags);
            let build_upstream_dbox = |up_agent: &str,
                                       up_group: &str,
                                       deleg_ctx: &DboxDelegationCtx,
                                       up_risk: u32|
             -> Value {
                let effective_token_roles = if up_agent == agent_id && up_group == group {
                    token_roles
                } else {
                    None
                };
                self.build_upstream_dbox_value(
                    classifier,
                    up_agent,
                    up_group,
                    effective_token_roles,
                    action,
                    event,
                    envelope,
                    deleg_ctx,
                    up_risk,
                    inspect_now_ns,
                    allow_message_declass_override,
                    ifc_active,
                    res_tags_opt,
                )
            };
            let attach_upstream_roles = |ev: Event, up_agent: &str, up_group: &str| -> Event {
                let effective_token_roles = if up_agent == agent_id && up_group == group {
                    token_roles
                } else {
                    None
                };
                let up_roles = resolved_roles_from_classifier(
                    classifier,
                    up_agent,
                    up_group,
                    effective_token_roles,
                );
                attach_role_parents_for_effective(ev, up_agent, &up_roles)
            };
            if raw_token.is_none() && agent_requires_delegation {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "agent with require_delegation must present a valid delegation permit",
                ));
            }
            let outcome = dm.evaluate_request_staged_with_roles(
                agent_id,
                group,
                action,
                event,
                raw_token,
                res_conf,
                &has_integ,
                &build_upstream_dbox,
                &attach_upstream_roles,
                inspect_now_ns,
            )?;
            if !outcome.pending_fanout.is_empty() {
                return Ok(None);
            }
            if action == ACTION_HTTP_REQUEST
                && ifc_active
                && self.taint.find_peer_agent(event).is_some()
            {
                return Ok(None);
            }
            Some(outcome)
        } else {
            None
        };

        if let Some(ref outcome) = deleg_outcome {
            let extra_tasks: Vec<&str> = outcome
                .task_ids
                .iter()
                .map(String::as_str)
                .filter(|tid| *tid != effective_task_id.as_str())
                .collect();
            if !extra_tasks.is_empty() && ifc_active {
                let mut all_tasks: Vec<&str> = Vec::with_capacity(extra_tasks.len() + 1);
                all_tasks.push(effective_task_id.as_str());
                all_tasks.extend(extra_tasks);
                if self
                    .taint
                    .has_pending_quarantine(agent_id, &all_tasks, inspect_now_ns)?
                {
                    return Ok(None);
                }
                let extra_out = self.taint.inspect_decide_readonly(
                    agent_id,
                    group,
                    action,
                    event,
                    envelope,
                    &all_tasks,
                    inspect_now_ns,
                    allow_message_declass_override,
                    None,
                )?;
                taint_outcome = Some(match taint_outcome {
                    Some(prev) => merge_taint_outcomes(prev, extra_out),
                    None => extra_out,
                });
            }
            if effective_task_id == DEFAULT_TASK_ID
                && let Some(resolved_tid) = outcome.task_id.as_deref()
            {
                effective_task_id = resolved_tid.to_string();
            }
        }

        let effective_task_ids = collect_effective_task_ids(
            &effective_task_id,
            deleg_outcome
                .as_ref()
                .map_or(&[], |o| o.task_ids.as_slice()),
        );
        let deleg_hard_deny = deleg_outcome.as_ref().is_some_and(|o| {
            !o.in_scope || !o.chain_policies_ok || !o.clearance_ok || o.deny_reason.is_some()
        });
        let taint_hard_deny = taint_outcome.as_ref().is_some_and(|o| o.quarantined);
        let security_hard_deny = deleg_hard_deny || taint_hard_deny || admin_quarantined;

        let mut final_taint_version = taint_outcome.as_ref().map(|o| o.taint_version);
        if !security_hard_deny && !self.options.bench_options.skip_pre_allow_taint() && ifc_active {
            let Some(noop_ver) = self.taint.prepropagate_noop_version(
                agent_id,
                action,
                event,
                envelope,
                effective_task_ids.as_slice(),
                allow_message_declass_override,
                None,
            )?
            else {
                return Ok(None);
            };
            final_taint_version = Some(noop_ver);
        }

        let res_tags_opt = (!res_tags.is_empty()).then_some(res_tags);
        let enriched = build_security_event(
            event.clone(),
            self.delegation.is_some()
                || ifc_active
                || res_tags_opt.is_some()
                || !direct_roles_set.is_empty()
                || admin_quarantined,
            direct_roles_set,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            res_tags_opt,
            admin_quarantined,
        );
        let enriched = attach_role_parents_for_effective(enriched, agent_id, resolved_roles);
        let shard_arc = self.shard(group, policy)?;
        let needs_deferred_risk_check =
            self.delegation.is_some() && !policy.compiled.risk_rules.is_empty();
        let (decision, ts_ns, determining_policies, errors) = {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let ts_event = enriched.into_builder().timestamp(self.next_ts_ns()).build();
            let ts_ns = ts_event.timestamp();
            if needs_deferred_risk_check {
                let (resp_opt, deferred) = shard.submit_deferred(&ts_event)?;
                let Some(resp) = resp_opt else {
                    let err = ApiError::new(
                        error_code::INVALID_EVENT_KIND,
                        "event was treated as non-decision kind by authorizer",
                    );
                    self.rollback_shard_or_poison(&mut shard, policy, Some(&err))?;
                    return Err(err);
                };
                let (mut decision, mut determining_policies, mut errors, hit_risk_rule) =
                    resolve_authorizer_decision(
                        &resp,
                        &policy.compiled.risk_rules,
                        deleg_hard_deny,
                        taint_hard_deny,
                        deleg_outcome.as_ref(),
                        taint_outcome.as_ref(),
                        false,
                        false,
                    );
                if admin_quarantined {
                    apply_admin_quarantine(
                        &mut decision,
                        &mut determining_policies,
                        &mut errors,
                        admin_quarantine_reason,
                    );
                }
                if hit_risk_rule {
                    // roll back in-memory Dogwood state without flushing to disk, release
                    // GroupShard and security_eval_lock.read(), and retry atomically on the write
                    // path via single-transaction `commit_deferred_with_meta`.
                    self.rollback_shard_or_poison(&mut shard, policy, None)?;
                    drop(shard);
                    drop(sec_read);
                    return Ok(None);
                }
                if let Some(deferred_ev) = deferred
                    && let Err(err) = shard.commit_deferred_with_meta(
                        &self.batch_log,
                        self.retention,
                        deferred_ev,
                        Vec::new(),
                    )
                {
                    self.rollback_shard_or_poison(&mut shard, policy, Some(&err))?;
                    return Err(err);
                }
                (decision, ts_ns, determining_policies, errors)
            } else {
                let resp = shard.submit(&ts_event)?.ok_or_else(|| {
                    ApiError::new(
                        error_code::INVALID_EVENT_KIND,
                        "event was treated as non-decision kind by authorizer",
                    )
                })?;
                let (mut decision, mut determining_policies, mut errors, _) =
                    resolve_authorizer_decision(
                        &resp,
                        &policy.compiled.risk_rules,
                        deleg_hard_deny,
                        taint_hard_deny,
                        deleg_outcome.as_ref(),
                        taint_outcome.as_ref(),
                        false,
                        false,
                    );
                if admin_quarantined {
                    apply_admin_quarantine(
                        &mut decision,
                        &mut determining_policies,
                        &mut errors,
                        admin_quarantine_reason,
                    );
                }
                (decision, ts_ns, determining_policies, errors)
            }
        };
        let audit_ctx = build_audit_context(
            self.delegation.is_some() || ifc_active || admin_quarantined,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            admin_quarantined,
            resolved_roles,
            res_tags,
        );
        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            policy,
            classifier,
            decision,
            &errors,
            action,
            Some(event),
            envelope,
            deleg_outcome.as_ref(),
            has_dynamic_resource_tags,
            ifc_active,
        );
        drop(sec_read);

        Ok(Some((
            DecideResponse {
                decision,
                ts_ns,
                request_id: key.1.clone(),
                generation: policy.generation,
                policy_hash: policy.policy_hash.clone(),
                model_hash: policy.model_hash.clone(),
                determining_policies,
                errors,
                taint_version: final_taint_version,
                delegation_task_id: deleg_outcome.and_then(|o| o.task_id),
                ro_runtime_cacheable,
            },
            audit_ctx,
        )))
    }

    /// Returns the active read-only runtime cache eligibility settings.
    pub fn ro_runtime_cache_config(&self) -> &RoRuntimeCacheConfig {
        &self.ro_runtime
    }

    /// Final fail-closed gate for [`DecideResponse::ro_runtime_cacheable`]: requires the raw
    /// request precondition (`ro_candidate`), a clean `Allow` without errors under an unpoisoned
    /// policy free of temporal leaves touching `fs:read` and free of dynamic context references,
    /// no dynamic Registry selectors matching this path, no delegation permit or delegation
    /// context, and, when IFC is active, a provably label-free target.
    #[allow(clippy::too_many_arguments)]
    fn ro_runtime_cacheable(
        &self,
        ro_candidate: bool,
        policy: &ActivePolicy,
        classifier: &WorldClassifier,
        decision: DecisionKind,
        errors: &[String],
        action: &str,
        event: Option<&Event>,
        envelope: Option<&RequestEnvelope>,
        deleg_outcome: Option<&DelegationEvalOutcome>,
        has_dynamic_resource_tags: bool,
        ifc_active: bool,
    ) -> bool {
        if !ro_candidate
            || action != ACTION_FS_READ
            || decision != DecisionKind::Allow
            || !errors.is_empty()
            || policy.poisoned.is_some()
            || policy.ro_runtime_temporal_sensitive
            || policy.ro_runtime_dynamic_sensitive
            || has_dynamic_resource_tags
            || envelope
                .and_then(|e| e.delegation_permit.as_deref())
                .is_some()
        {
            return false;
        }
        if deleg_outcome.is_some_and(|o| {
            o.delegation_ctx.is_some()
                || o.task_id.is_some()
                || !o.task_ids.is_empty()
                || o.deny_reason.is_some()
                || !o.in_scope
        }) {
            return false;
        }
        if let Some(ev) = event
            && let Some(path) = event_input_str(ev, "path")
            && classifier.is_dynamic_fs_path(path)
        {
            return false;
        }
        if !ifc_active {
            return true;
        }
        match event {
            Some(ev) => self.taint.fs_read_is_label_free(action, ev, envelope),
            None => false,
        }
    }

    /// Records an outcome without a token-bound identity.
    pub fn record(&self, req: RecordRequest) -> Result<RecordResponse, ApiError> {
        self.record_as(req, None)
    }

    /// Records a bound response or error once (carrying any optional envelope) and settles its
    /// HTTP reservation.
    pub fn record_as(
        &self,
        req: RecordRequest,
        bound: Option<&NodeIdentity>,
    ) -> Result<RecordResponse, ApiError> {
        self.record_as_with_options(req, bound, true)
    }

    pub(crate) fn record_as_with_options(
        &self,
        req: RecordRequest,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
    ) -> Result<RecordResponse, ApiError> {
        self.record_as_with_caller_options(req, bound, allow_message_declass_override, false)
    }

    pub(crate) fn record_as_with_caller_options(
        &self,
        req: RecordRequest,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
    ) -> Result<RecordResponse, ApiError> {
        let kind = req.event.get("kind").and_then(|value| value.as_str());
        if !matches!(kind, Some(KIND_RESPONSE) | Some(KIND_ERROR)) {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_KIND,
                format!(
                    "record requires event kind `{KIND_RESPONSE}` or `{KIND_ERROR}`, got {}",
                    kind.unwrap_or("<missing>")
                ),
            ));
        }
        let event = event_from_json(&req.event, 0).map_err(|err| {
            ApiError::with_details(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid event payload: {err}"),
                vec![err],
            )
        })?;
        self.record_with_envelope_with_options(
            event,
            req.envelope.as_ref(),
            bound,
            allow_message_declass_override,
            force_non_ambient,
        )
    }

    /// Records a parsed Dogwood response or error [`Event`] once with optional delegation/IFC
    /// [`RequestEnvelope`] and token-bound [`NodeIdentity`].
    pub fn record_with_envelope(
        &self,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        bound: Option<&NodeIdentity>,
    ) -> Result<RecordResponse, ApiError> {
        self.record_with_envelope_with_options(event, envelope, bound, true, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_record_tasks_and_closed_settlement(
        &self,
        group: &str,
        agent_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        budget: Option<EgressBudgetConfig>,
        verify_now_ns: i64,
    ) -> Result<(Vec<String>, Option<ClosedTaskSettlement>), ApiError> {
        let env_task_id = envelope
            .and_then(|e| e.task_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let input_task_id = event_input_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());

        // Verify HMAC signature on `/v1/record` before using `task_id`
        // and enforce strict cross-field task_id consistency.
        let effective_task_id = if let Some(raw) = raw_token {
            let Some(dm) = &self.delegation else {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "delegation permit presented while delegation is not enabled on this server",
                ));
            };
            let verified =
                dm.verify_envelope_token_for_record(raw, agent_id, group, action, verify_now_ns)?;
            if let Some(et) = env_task_id
                && et != verified.task_id
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "envelope.task_id '{et}' does not match delegation permit task_id '{}'",
                        verified.task_id
                    ),
                ));
            }
            if let Some(it) = input_task_id
                && it != verified.task_id
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "event input.task_id '{it}' does not match delegation permit task_id '{}'",
                        verified.task_id
                    ),
                ));
            }
            verified.task_id
        } else {
            if let (Some(et), Some(it)) = (env_task_id, input_task_id)
                && et != it
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!("envelope.task_id '{et}' conflicts with event input.task_id '{it}'"),
                ));
            }
            let tid = env_task_id
                .or(input_task_id)
                .unwrap_or(DEFAULT_TASK_ID)
                .to_string();
            if tid != DEFAULT_TASK_ID
                && let Some(dm) = &self.delegation
                && !dm.is_task_open(&tid, verify_now_ns)
                && !dm.is_task_closed_or_revoked(&tid, verify_now_ns)
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!("unauthenticated task_id '{tid}' is not an open delegation task"),
                ));
            }
            tid
        };

        // Always unify primary verified task_id with all active caller obligations
        // regardless of whether an explicit delegation permit was presented.
        let effective_task_ids = if let Some(dm) = &self.delegation {
            let active_obs = dm.active_obligation_task_ids(agent_id, verify_now_ns);
            if raw_token.is_none() && effective_task_id == DEFAULT_TASK_ID && !active_obs.is_empty()
            {
                active_obs
            } else {
                collect_effective_task_ids(&effective_task_id, &active_obs)
            }
        } else {
            vec![effective_task_id]
        };

        let mut closed_err: Option<ApiError> = None;
        let mut closed_task_ids: Vec<String> = Vec::new();
        let mut push_closed = |tid: &str| {
            if tid != DEFAULT_TASK_ID && !closed_task_ids.iter().any(|existing| existing == tid) {
                closed_task_ids.push(tid.to_string());
            }
        };

        if let Some(dm) = &self.delegation
            && let Err(err) = dm.ensure_tasks_not_closed_or_revoked(
                effective_task_ids.as_slice(),
                raw_token,
                verify_now_ns,
            )
        {
            if err.error.code != error_code::DELEGATION_REVOKED {
                return Err(err);
            }
            for tid in &effective_task_ids {
                if tid != DEFAULT_TASK_ID && dm.is_task_closed_or_revoked(tid, verify_now_ns) {
                    push_closed(tid);
                }
            }
            if raw_token.is_some()
                && let Some(primary) = effective_task_ids.first()
            {
                push_closed(primary);
            }
            closed_err = Some(err);
        }

        if let Err(err) = self
            .taint
            .ensure_tasks_not_closed(effective_task_ids.as_slice())
        {
            if err.error.code != error_code::DELEGATION_REVOKED {
                return Err(err);
            }
            for tid in &effective_task_ids {
                if tid != DEFAULT_TASK_ID && self.taint.is_task_closed(tid) {
                    push_closed(tid);
                }
            }
            if closed_err.is_none() {
                closed_err = Some(err);
            }
        }

        let closed_settlement = if let Some(err) = closed_err {
            if budget.is_none() {
                return Err(err);
            }
            Some(ClosedTaskSettlement {
                closed_task_ids,
                err,
            })
        } else {
            None
        };

        Ok((effective_task_ids, closed_settlement))
    }

    fn record_with_envelope_with_options(
        &self,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
    ) -> Result<RecordResponse, ApiError> {
        let kind = event.kind().to_string();
        if !matches!(kind.as_str(), KIND_RESPONSE | KIND_ERROR) {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_KIND,
                format!(
                    "record requires event kind `{KIND_RESPONSE}` or `{KIND_ERROR}`, got {kind}"
                ),
            ));
        }
        let (group, key) = validate_event_identity(&event, bound)?;
        let agent_id = key.0.clone();
        if has_self_reported_dbox(&event) {
            return Err(ApiError::new(
                error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
                "client-supplied events must not include server-owned `context.dbox`",
            ));
        }
        if event.entity_uids().next().is_some() {
            return Err(ApiError::new(
                error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
                "client-supplied events must not include server-owned `entities` or `parents`",
            ));
        }
        let action = event.action().to_string();
        if matches!(
            action.as_str(),
            ACTION_TAINT_DECLASSIFY | ACTION_TAINT_ENDORSE
        ) {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "action `{action}` is server-managed and cannot be submitted via /v1/record"
                ),
            ));
        }
        validate_a2a_sender(&event, &action, &agent_id)?;
        let event = canonicalize_fs_event_paths(&action, event, envelope)?;

        let budget = self.egress_budget.filter(|_| action == ACTION_HTTP_REQUEST);
        let bytes = if budget.is_some() && kind == KIND_RESPONSE {
            Some(body_bytes(&event).ok_or_else(|| {
                ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    "input.body_bytes must be a non-negative integer",
                )
            })?)
        } else {
            None
        };

        let _gate = self.global_gate.as_ref().map(lock);
        self.ensure_not_poisoned()?;
        let policy = self.read_policy_tracked();
        if let Some(reason) = &policy.poisoned {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                reason.clone(),
            ));
        }
        self.ensure_not_poisoned()?;

        let classifier = self.world.classifier();
        let require_delegation_effective = force_non_ambient
            || classifier.agent_requires_delegation(&agent_id)
            || self
                .delegation
                .as_ref()
                .is_some_and(|dm| dm.is_non_ambient(&agent_id));
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());
        if self.delegation.is_none() && (require_delegation_effective || raw_token.is_some()) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation verification is not enabled on this server",
            ));
        }
        if require_delegation_effective && raw_token.is_none() {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "agent with require_delegation must present a valid delegation permit",
            ));
        }

        let is_fs_completion_action = matches!(action.as_str(), ACTION_FS_WRITE | ACTION_FS_MOVE);
        let is_fs_delete_action = action == ACTION_FS_DELETE;
        let ifc_active = self.ifc_active();
        let has_pending_delete_permits =
            is_fs_delete_action && !lock(&self.admitted_requests).entries.is_empty();
        let sec_needed = self.delegation.is_some()
            || ifc_active
            || has_pending_delete_permits
            || is_fs_completion_action
            || is_fs_delete_action;

        // Pure Dogwood `/v1/record` or read-lock fast path when no security or completion
        // metadata writes are needed: commits event + optional settled egress snapshot in one txn.
        let try_read_fast = sec_needed
            && !self.options.bench_options.skip_pre_allow_taint()
            && action != ACTION_FS_DELETE
            && !is_fs_completion_action
            && !has_pending_delete_permits;
        if !sec_needed || try_read_fast {
            let sec_read = try_read_fast.then(|| read(&self.security_eval_lock));
            self.ensure_not_poisoned()?;
            let can_commit_fast = if try_read_fast {
                let verify_now_ns = now_ns().max(self.high_water());
                let (effective_task_ids, closed_settlement) = self
                    .resolve_record_tasks_and_closed_settlement(
                        &group,
                        &agent_id,
                        &action,
                        &event,
                        envelope,
                        budget,
                        verify_now_ns,
                    )?;
                // Closed-task settlement NEVER runs under `security_eval_lock.read()`.
                closed_settlement.is_none()
                    && (!ifc_active
                        || self
                            .taint
                            .record_is_noop_with_source(
                                &agent_id,
                                &action,
                                &kind,
                                &event,
                                envelope,
                                effective_task_ids.as_slice(),
                                None,
                            )
                            .unwrap_or(false))
            } else {
                true
            };
            if can_commit_fast {
                let shard_arc = self.shard(&group, &policy)?;
                let generation = policy.generation;
                let (ts_ns, offset) = self.commit_record_on_shard(
                    &shard_arc,
                    &group,
                    key,
                    event,
                    budget,
                    bytes,
                    Vec::new(),
                    None,
                )?;
                drop(sec_read);
                drop(policy);
                self.registry
                    .touch_passive(&agent_id, &group, ts_ns, generation);
                return Ok(RecordResponse {
                    recorded: true,
                    ts_ns,
                    offset,
                });
            }
            drop(sec_read);
        }

        let sec_eval = write(&self.security_eval_lock);
        // Re-check poisoned flag AFTER acquiring `security_eval_lock`.
        self.ensure_not_poisoned()?;
        let verify_now_ns = now_ns().max(self.high_water());
        let (effective_task_ids, closed_settlement) = self
            .resolve_record_tasks_and_closed_settlement(
                &group,
                &agent_id,
                &action,
                &event,
                envelope,
                budget,
                verify_now_ns,
            )?;

        let shard_arc = self.shard(&group, &policy)?;
        let admitted_delete_key: AdmittedDeleteKey =
            (agent_id.clone(), group.clone(), key.1.clone());

        // Fast idempotency check before staging taint or completion mutations (preserves
        // GroupHistory dedupe without re-applying side effects on duplicate retries); skipped for
        // closed-task settlement so the atomic GroupShard check enforces reservation binding.
        if closed_settlement.is_none()
            && (ifc_active || is_fs_completion_action || is_fs_delete_action)
        {
            let shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let mut history = lock(&shard.history);
            history.prune_expired(verify_now_ns.saturating_sub(self.retention.retention_ns.max(0)));
            if let Some((prev_ts, offset)) = history.recorded(&event) {
                return Ok(RecordResponse {
                    recorded: true,
                    ts_ns: prev_ts,
                    offset,
                });
            }
        }

        // Verify prior `decide(Allow)` permit for `fs:delete::response`, stage IFC taint changes,
        // file completion records, and delete-permit consumption WITHOUT mutating memory or disk,
        // and commit them atomically with the event append + settled egress reservation in a
        // SINGLE redb transaction.
        let mut staged_taint = None;
        let mut staged_completion = None;
        let mut staged_admitted_remove = None;
        let mut meta_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(5);
        if closed_settlement.is_none()
            && (ifc_active || is_fs_completion_action || is_fs_delete_action)
        {
            let delete_permit = if ifc_active && is_fs_delete_action && kind == KIND_RESPONSE {
                let req_norm_path = event_input_str(&event, "path").and_then(normalize_fs_path);
                let permit = lock(&self.admitted_requests)
                    .get_matching(&admitted_delete_key, req_norm_path.as_deref())
                    .ok_or_else(|| {
                        ApiError::new(
                            error_code::FORBIDDEN,
                            "fs:delete record requires a prior matching decide(Allow) permit",
                        )
                    })?;
                Some(permit)
            } else {
                None
            };
            let expected_delete = delete_permit.as_ref().and_then(|p| {
                p.expected_object_key
                    .as_deref()
                    .zip(p.expected_object_version)
            });
            if ifc_active || is_fs_completion_action {
                staged_taint = self.taint.stage_apply_on_record_with_override(
                    &agent_id,
                    &action,
                    &kind,
                    &event,
                    envelope,
                    effective_task_ids.as_slice(),
                    expected_delete,
                    verify_now_ns,
                    allow_message_declass_override,
                    None,
                )?;
                if let Some(ref mut t_commit) = staged_taint {
                    meta_entries.extend(t_commit.take_meta_entries());
                }
            }

            // Stage durable `FileCompletionRecord` atomically for content-bearing `fs:write` / `fs:move`.
            let fs_write_is_non_content = action == ACTION_FS_WRITE
                && matches!(
                    event_input_str_or_entity(&event, "operation")
                        .or_else(|| event_input_str_or_entity(&event, "op")),
                    Some("create_dir" | "set_permissions" | "symlink")
                );
            let result_id = event_output_str_or_entity(&event, "result");
            let fs_outcome_failed =
                kind == KIND_ERROR || matches!(result_id, Some("failed") | Some("error"));
            if is_fs_completion_action
                && !fs_outcome_failed
                && !fs_write_is_non_content
                && let Some(norm_path) = fs_completion_path(&action, &event, envelope)
            {
                let file_meta = envelope.and_then(|e| e.file_meta);
                let file_sha = envelope
                    .and_then(|e| e.file_content_sha256.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let file_sha_valid = file_sha.is_some_and(is_valid_sha256_hex);
                let (object_ref, object_version, effective_label) = match &staged_taint {
                    Some(st) => {
                        st.fs_completion_object_info(&classifier, &norm_path, file_meta, file_sha)
                    }
                    None => self
                        .taint
                        .fs_completion_object_info(&norm_path, file_meta, file_sha),
                };
                let review_status = if kind == KIND_RESPONSE
                    && result_id == Some("completed")
                    && file_meta.is_some()
                    && file_sha_valid
                {
                    if effective_label.conf.is_empty() && effective_label.integ.is_empty() {
                        FileReviewStatus::Clean
                    } else {
                        FileReviewStatus::Ready
                    }
                } else {
                    FileReviewStatus::Pending
                };
                let mut superseded_paths = Vec::new();
                if action == ACTION_FS_MOVE
                    && let Some(src_path) = fs_move_source_path(&event, envelope)
                    && src_path != norm_path
                {
                    superseded_paths.push(src_path);
                }
                let staged_comp = self
                    .completions
                    .stage_record_completion(NewCompletionParams {
                        request_id: key.1.clone(),
                        workspace_id: group.clone(),
                        producer_id: agent_id.clone(),
                        object_ref,
                        object_version,
                        path: norm_path,
                        superseded_paths,
                        content_sha256: file_sha.unwrap_or_default().to_string(),
                        effective_label,
                        review_status,
                        model_hash: policy.model_hash.clone(),
                        now_ns: u64::try_from(verify_now_ns.max(0)).unwrap_or(0),
                    })
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                meta_entries.push((META_COMPLETIONS.to_string(), staged_comp.meta_bytes.clone()));
                staged_completion = Some(staged_comp);
            } else if is_fs_delete_action && kind == KIND_RESPONSE && result_id == Some("completed")
            {
                let del_path = event_input_str(&event, "path").and_then(normalize_fs_path);
                let mut del_refs = Vec::new();
                if let Some(meta) = envelope.and_then(|e| e.file_meta) {
                    del_refs.push(format!("inode:{}:{}:{}", meta.dev, meta.inode, meta.r#gen));
                }
                if let Some(ref p) = del_path {
                    del_refs.push(format!("path:{p}"));
                }
                if let Some(ref permit) = delete_permit
                    && let Some(ref expected_key) = permit.expected_object_key
                {
                    del_refs.push(expected_key.clone());
                }
                if let Some(staged_comp) = self
                    .completions
                    .stage_supersede_for_delete(
                        &group,
                        &del_refs,
                        del_path.as_deref(),
                        u64::try_from(verify_now_ns.max(0)).unwrap_or(0),
                    )
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?
                {
                    meta_entries
                        .push((META_COMPLETIONS.to_string(), staged_comp.meta_bytes.clone()));
                    staged_completion = Some(staged_comp);
                }
            }
        }
        // Consume any persisted matching delete permit atomically.
        if action == ACTION_FS_DELETE
            && let Some((next_store, bytes)) = lock(&self.admitted_requests)
                .stage_remove(&admitted_delete_key)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?
        {
            meta_entries.push((META_ADMITTED_DELETES.to_string(), bytes));
            staged_admitted_remove = Some(next_store);
        }

        let (ts_ns, offset) = self.commit_record_on_shard(
            &shard_arc,
            &group,
            key,
            event,
            budget,
            bytes,
            meta_entries,
            closed_settlement,
        )?;
        // Durable transaction succeeded; publish staged IFC, completion, and delete-permit state
        // to memory after releasing GroupShard lock while still holding `security_eval_lock`.
        if let Some(t_commit) = staged_taint {
            self.taint.commit_staged_taint(t_commit);
        }
        if let Some(c_commit) = staged_completion {
            self.completions.commit_staged(c_commit);
        }
        if let Some(next_store) = staged_admitted_remove {
            *lock(&self.admitted_requests) = next_store;
        }
        let generation = policy.generation;
        drop(sec_eval);
        drop(policy);
        self.registry
            .touch_passive(&agent_id, &group, ts_ns, generation);

        Ok(RecordResponse {
            recorded: true,
            ts_ns,
            offset,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_record_on_shard(
        &self,
        shard_arc: &Shard,
        group: &str,
        key: ReservationKey,
        event: Event,
        budget: Option<EgressBudgetConfig>,
        bytes: Option<u64>,
        mut meta_entries: Vec<(String, Vec<u8>)>,
        closed_settlement: Option<ClosedTaskSettlement>,
    ) -> Result<(i64, u64), ApiError> {
        let mut shard = lock(shard_arc);
        self.ensure_not_poisoned()?;
        // Allocate after acquiring the shard so its temporal stream is monotonic.
        let event = event.into_builder().timestamp(self.next_ts_ns()).build();
        let ts_ns = event.timestamp();
        if let Some(closed) = closed_settlement {
            // expire stale reservations and verify an active, unconsumed in-flight
            // reservation bound to every closed non-default task inside the SAME GroupShard lock.
            let Some(config) = budget else {
                return Err(closed.err);
            };
            shard.egress_budget.expire(ts_ns, config);
            let valid_reservation = !closed.closed_task_ids.is_empty()
                && shard.egress_budget.in_flight.get(&key).is_some_and(|res| {
                    closed
                        .closed_task_ids
                        .iter()
                        .all(|tid| res.task_ids.iter().any(|rt| rt == tid))
                });
            if !valid_reservation {
                return Err(closed.err);
            }
        } else {
            let mut history = lock(&shard.history);
            history.prune_expired(ts_ns.saturating_sub(self.retention.retention_ns.max(0)));
            if let Some((prev_ts, offset)) = history.recorded(&event) {
                return Ok((prev_ts, offset));
            }
        }
        // merge settled egress reservation snapshot into the same single-txn commit.
        if let Some(config) = budget
            && let Some(encoded) = shard
                .egress_budget
                .stage_settled_in_flight(&key, ts_ns, config)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?
        {
            meta_entries.push((reservation_key(group), encoded));
        }
        if shard.submit_with_meta(&event, meta_entries)?.is_some() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_KIND,
                "record received a decision-kind event",
            ));
        }
        if let Some(config) = budget {
            let b = &mut shard.egress_budget;
            b.expire(ts_ns, config);
            b.settle(key, ts_ns);
            if let Some(bytes) = bytes {
                b.complete(ts_ns, bytes);
            }
        }
        let offset = lock(&shard.history)
            .last_offset
            .ok_or_else(|| ApiError::new(error_code::INTERNAL_ERROR, "missing recorded offset"))?;
        Ok((ts_ns, offset))
    }

    /// Issues a signed root delegation token and durably persists its task state.
    pub fn issue_delegation_root(
        &self,
        req: IssueDelegationRequest,
    ) -> Result<IssueDelegationResponse, ApiError> {
        let Some(dm) = &self.delegation else {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation is not enabled on this server",
            ));
        };
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        if self.taint.is_task_closed(&req.task_id) {
            return Err(ApiError::new(
                error_code::DELEGATION_REVOKED,
                format!("task '{}' is permanently closed in IFC state", req.task_id),
            ));
        }
        dm.issue_root(req, now_ns().max(self.high_water()))
    }

    /// Marks `agent_id` as quarantined (`risk = 100`) and persists durably across both delegation
    /// state (when enabled) and the standalone quarantine table.
    pub fn quarantine_agent(&self, agent_id: &str) -> Result<(), ApiError> {
        self.quarantine_agent_with_reason(agent_id, None)
            .map(|_| ())
    }

    /// Marks `agent_id` as quarantined with an optional reason (`risk = 100`) and persists durably.
    pub fn quarantine_agent_with_reason(
        &self,
        agent_id: &str,
        reason: Option<String>,
    ) -> Result<QuarantineAgentResponse, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let _gate = self.global_gate.as_ref().map(lock);
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let now = now_ns().max(self.high_water());
        let mut staged_deleg = if let Some(dm) = &self.delegation {
            dm.stage_quarantine_agents(&[agent_id.to_string()])?
        } else {
            None
        };
        let (next_q, q_bytes) = self
            .quarantine
            .stage_insert(agent_id, reason.clone(), now)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        let mut meta_entries = Vec::with_capacity(3);
        if let Some(ref mut d_commit) = staged_deleg {
            meta_entries.extend(d_commit.take_meta_entries());
        }
        meta_entries.push((META_QUARANTINED_AGENTS.to_string(), q_bytes));
        self.batch_log
            .set_meta_batch(meta_entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        self.quarantine.commit(next_q);
        Ok(QuarantineAgentResponse {
            agent_id: agent_id.to_string(),
            quarantined: true,
            risk: QUARANTINED_RISK,
            reason,
        })
    }

    /// Lifts ONLY manual admin quarantine for `agent_id` without resetting delegation risk score
    /// or closing expired tasks.
    pub fn unquarantine_agent(&self, agent_id: &str) -> Result<QuarantineAgentResponse, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let mut staged_deleg = if let Some(dm) = &self.delegation {
            dm.stage_unquarantine_agent(agent_id)?
        } else {
            None
        };
        let staged_q = self
            .quarantine
            .stage_remove(agent_id)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        let mut meta_entries = Vec::with_capacity(3);
        if let Some(ref mut d_commit) = staged_deleg {
            meta_entries.extend(d_commit.take_meta_entries());
        }
        if let Some((_, ref q_bytes)) = staged_q {
            meta_entries.push((META_QUARANTINED_AGENTS.to_string(), q_bytes.clone()));
        }
        if !meta_entries.is_empty() {
            self.batch_log
                .set_meta_batch(meta_entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        }
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        if let Some((next_q, _)) = staged_q {
            self.quarantine.commit(next_q);
        }
        let now = now_ns().max(self.high_water());
        let (deleg_risk, deleg_q) = self
            .delegation
            .as_ref()
            .map_or((0, false), |dm| dm.agent_risk_and_quarantine(agent_id, now));
        let taint_q = self.taint.is_agent_task_ttl_quarantined(agent_id, now);
        Ok(QuarantineAgentResponse {
            agent_id: agent_id.to_string(),
            quarantined: deleg_q || taint_q,
            risk: deleg_risk.max(if taint_q { QUARANTINED_RISK } else { 0 }),
            reason: None,
        })
    }

    /// Resets ONLY the accumulated delegation `@risk` score for `agent_id` without lifting manual
    /// admin quarantine or task-TTL restrictions.
    pub fn reset_agent_risk_score_only(
        &self,
        agent_id: &str,
    ) -> Result<ResetAgentRiskResponse, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let now = now_ns().max(self.high_water());
        let (previous_risk, mut staged_deleg) = if let Some(dm) = &self.delegation {
            dm.stage_reset_risk_score_only(agent_id, now)?
        } else {
            (0, None)
        };
        if let Some(ref mut d_commit) = staged_deleg {
            let meta_entries = d_commit.take_meta_entries();
            self.batch_log
                .set_meta_batch(meta_entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        }
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        let admin_q = self.quarantine.is_quarantined(agent_id);
        let taint_q = self.taint.is_agent_task_ttl_quarantined(agent_id, now);
        let deleg_q = self
            .delegation
            .as_ref()
            .is_some_and(|dm| dm.agent_risk_and_quarantine(agent_id, now).1);
        let remaining_score = self
            .delegation
            .as_ref()
            .and_then(|dm| dm.risk_restriction_info(agent_id, now))
            .map_or(0, |(score, _)| score);
        let quarantined = admin_q || taint_q || deleg_q;
        Ok(ResetAgentRiskResponse {
            agent_id: agent_id.to_string(),
            previous_risk,
            risk: remaining_score,
            quarantined,
        })
    }

    /// Clears the accumulated `@risk` hit score and quarantine status for `agent_id` and persists
    /// durably.
    ///
    /// Returns `Ok(true)` if an existing risk or quarantine entry was cleared, or `Ok(false)` if none existed.
    pub fn reset_agent_risk(&self, agent_id: &str) -> Result<bool, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let mut staged_deleg = if let Some(dm) = &self.delegation {
            dm.stage_reset_agent_risk(agent_id)?
        } else {
            None
        };
        let staged_q = self
            .quarantine
            .stage_remove(agent_id)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        if staged_deleg.is_none() && staged_q.is_none() {
            return Ok(false);
        }
        let mut meta_entries = Vec::with_capacity(3);
        if let Some(ref mut d_commit) = staged_deleg {
            meta_entries.extend(d_commit.take_meta_entries());
        }
        if let Some((_, ref q_bytes)) = staged_q {
            meta_entries.push((META_QUARANTINED_AGENTS.to_string(), q_bytes.clone()));
        }
        self.batch_log
            .set_meta_batch(meta_entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        if let Some((next_q, _)) = staged_q {
            self.quarantine.commit(next_q);
        }
        Ok(true)
    }

    /// Closes a task across delegation and IFC managers atomically in a single durable
    /// metadata transaction, revoking delegation permits and sealing task taint state.
    pub fn close_task(&self, task_id: &str) -> Result<CloseTaskResponse, ApiError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "task_id must not be empty",
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let ts = now_ns().max(self.high_water());
        let resp = if let Some(dm) = &self.delegation {
            let taint_has_task = self.taint.has_task(task_id);
            let mut taint_staged = self.taint.stage_close_task(task_id, ts)?;
            let ttl_candidates = dm.task_ttl_quarantined_agents();
            let clear_ttl_agents: Vec<String> = ttl_candidates
                .into_iter()
                .filter(|agent| match taint_staged.as_ref() {
                    Some(staged) => !self
                        .taint
                        .is_agent_task_ttl_quarantined_in_staged(staged, agent, ts),
                    None => !self.taint.is_agent_task_ttl_quarantined(agent, ts),
                })
                .collect();
            let (had_deleg_task, mut deleg_staged) =
                dm.stage_close_task_with_ttl_cleanup(task_id, &clear_ttl_agents, ts)?;
            if !had_deleg_task && !taint_has_task {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!("unknown delegation task '{task_id}'"),
                ));
            }
            let mut meta_entries = Vec::with_capacity(4);
            if let Some(ref mut d_commit) = deleg_staged {
                meta_entries.extend(d_commit.take_meta_entries());
            }
            if let Some(ref mut t_commit) = taint_staged {
                meta_entries.extend(t_commit.take_meta_entries());
            }
            if !meta_entries.is_empty() {
                self.batch_log
                    .set_meta_batch(meta_entries)
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            }
            if let Some(d_commit) = deleg_staged {
                dm.commit_staged_deleg(d_commit);
            }
            if let Some(t_commit) = taint_staged {
                self.taint.commit_staged_taint(t_commit);
            }
            CloseTaskResponse {
                task_id: task_id.to_string(),
                closed: true,
            }
        } else {
            self.taint.close_task(task_id, ts)?;
            CloseTaskResponse {
                task_id: task_id.to_string(),
                closed: true,
            }
        };
        Ok(resp)
    }

    /// Increments an agent's LLM context epoch so subsequent actions start from clean labels
    /// while prior epoch labels are pruned.
    pub fn advance_epoch(
        &self,
        agent_id: &str,
        req: AdvanceEpochRequest,
    ) -> Result<AdvanceEpochResponse, ApiError> {
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        self.taint.advance_epoch(
            agent_id,
            req.task_id.as_deref(),
            now_ns().max(self.high_water()),
        )
    }

    /// Issues a single-use signed Release Approval bound to
    /// `(action, workspace_id, object_id, object_version, from_label, content_sha256, to_label, requester)`.
    pub fn issue_approval(
        &self,
        req: IssueApprovalRequest,
    ) -> Result<IssueApprovalResponse, ApiError> {
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        self.taint
            .issue_approval(req, now_ns().max(self.high_water()))
    }

    /// Executes the 4-step internal PDP pipeline for `taint:declassify` and `taint:endorse`:
    /// 1. Prepare (resolve real object identity/version, digest check, T4 `provenance_clean`,
    ///    optional `release_approval` HMAC/nonce verification, build `DboxTransitionCtx`).
    /// 2. Decide (run real Dogwood/Cedar `Authorizer` against active `.dw` policies using
    ///    `context.dbox.transition` and `context.dbox.direct_roles`, persist `DecisionAuditRecord`).
    /// 3. Kernel Invariant Verify (subset/equality invariants, non-quarantined, version 409 check).
    /// 4. Atomic Commit (persist new object version, consume approval nonce, mark matching
    ///    `FileCompletionRecord` as `Approved` + `reviewer_id`, commit response audit event).
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn execute_taint_transition(
        &self,
        action: &str,
        caller_agent: Option<&str>,
        caller_workspace: Option<&str>,
        caller_key_roles: Option<&[String]>,
        caller_requires_delegation: bool,
        is_admin_caller: bool,
        req_workspace: Option<&str>,
        has_release_approval: bool,
        delegation_permit: Option<&str>,
        prepare_fn: impl FnOnce(&str, Option<&str>, &str, i64) -> Result<PreparedTransition, ApiError>,
    ) -> Result<(crate::taint::TransitionCommitResult, String), ApiError> {
        if self.options.bench_options.disable_declassify() {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "declassify/endorse disabled by bench ablation",
            ));
        }

        let (approver, submitter) = resolve_taint_approver(caller_agent, has_release_approval)?;
        let effective_ws = match (
            caller_workspace.map(str::trim).filter(|s| !s.is_empty()),
            req_workspace.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(bound_ws), Some(req_ws)) if bound_ws != req_ws => {
                return Err(ApiError::new(
                    error_code::FORBIDDEN,
                    format!(
                        "caller in workspace `{bound_ws}` cannot perform `{action}` in workspace `{req_ws}`"
                    ),
                ));
            }
            (Some(bound_ws), _) => bound_ws.to_string(),
            (None, Some(req_ws)) => req_ws.to_string(),
            (None, None) => DEFAULT_GROUP_ID.to_string(),
        };

        let _gate = self.global_gate.as_ref().map(lock);
        self.ensure_not_poisoned()?;
        let policy = self.read_policy_tracked();
        if let Some(reason) = &policy.poisoned {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                reason.clone(),
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;

        let prepare_ts_ns = now_ns().max(self.high_water());
        // Reject manually quarantined or delegation-risk-quarantined callers before evaluation/commit.
        let is_deleg_quarantined = |agent: &str| {
            self.delegation
                .as_ref()
                .is_some_and(|dm| dm.agent_risk_and_quarantine(agent, prepare_ts_ns).1)
        };
        if self.quarantine.is_quarantined(approver)
            || submitter.is_some_and(|s| self.quarantine.is_quarantined(s))
            || is_deleg_quarantined(approver)
            || submitter.is_some_and(is_deleg_quarantined)
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "transition denied: caller is quarantined",
            ));
        }

        let classifier = self.world.classifier();
        let eval_principal_pre = submitter.unwrap_or(approver);
        let registry_requires_deleg =
            classifier.agent_requires_delegation(eval_principal_pre);
        let non_ambient_deleg = self
            .delegation
            .as_ref()
            .is_some_and(|dm| dm.is_non_ambient(eval_principal_pre));
        let require_delegation_effective =
            caller_requires_delegation || registry_requires_deleg || non_ambient_deleg;
        let bypass_deleg_for_admin_approval = is_admin_caller && has_release_approval;
        let clean_permit = delegation_permit
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if clean_permit.is_some() && self.delegation.is_none() {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation permit supplied while delegation verification is disabled",
            ));
        }
        if require_delegation_effective
            && !bypass_deleg_for_admin_approval
            && clean_permit.is_none()
        {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("agent `{eval_principal_pre}` requires a delegation permit for `{action}`"),
            ));
        }

        // Step 1: Prepare kernel-verified transition context.
        let prepared = prepare_fn(approver, submitter, &effective_ws, prepare_ts_ns)?;

        // Step 2: Internal PDP Decide against active `.dw` policies on the target workspace shard's
        // live temporal engine (logging KIND_REQUEST atomically so temporal rules and replay_diff
        // observe transition history).
        let eval_principal = prepared
            .submitter
            .as_deref()
            .unwrap_or(&prepared.approver)
            .to_string();
        let resolved_roles = resolved_roles_from_classifier(
            &classifier,
            &eval_principal,
            &prepared.workspace_id,
            caller_key_roles,
        );
        let direct_roles_set: BTreeSet<String> =
            resolved_roles.direct_roles.iter().cloned().collect();
        let mut path_res_tags: BTreeSet<String> = BTreeSet::new();
        for p in &prepared.path_hints {
            path_res_tags.extend(classifier.classify_fs_path(p).tags.res_tags);
        }

        let eval_id = NodeIdentity::new(&eval_principal, &prepared.workspace_id);
        let ts_ns = self.next_ts_ns();
        let req_id = format!("rel-{action}-{ts_ns}");
        let base_req_event = build_event(
            &eval_id,
            action,
            KIND_REQUEST,
            &req_id,
            &[
                ("object_id", Value::String(prepared.raw_object_id.clone())),
                (
                    "content_sha256",
                    Value::String(prepared.content_sha256.clone()),
                ),
                ("requester", Value::String(prepared.requester.clone())),
                ("approver", Value::String(prepared.approver.clone())),
                ("reason", Value::String(prepared.reason.clone())),
            ],
            None,
        );

        let deleg_outcome = if let Some(dm) = &self.delegation {
            let need_deleg_eval = clean_permit.is_some()
                || (!bypass_deleg_for_admin_approval
                    && (require_delegation_effective
                        || dm.has_active_obligations(&eval_principal, prepare_ts_ns)));
            if need_deleg_eval {
                let agent_has_defect = |a: &str| self.taint.has_any_active_integrity_defect(a);
                let build_up = |up_agent: &str,
                                up_group: &str,
                                deleg_ctx: &DboxDelegationCtx,
                                up_risk: u32| {
                    let up_roles =
                        classifier.resolve_roles(up_agent, up_group, caller_key_roles);
                    let up_label = self.taint.principal_active_union_label(up_agent);
                    let up_taint_risk: u32 = if !up_label.integ.is_empty() { 2 } else { 0 };
                    let up_admin_risk: u32 = if self.quarantine.is_quarantined(up_agent) {
                        QUARANTINED_RISK
                    } else {
                        0
                    };
                    let combined = up_risk.max(up_taint_risk).max(up_admin_risk);
                    build_dbox_context_value(&DboxContextInput {
                        delegation: Some(deleg_ctx),
                        direct_roles: &up_roles.direct_roles,
                        conf: &up_label.conf,
                        integ: &up_label.integ,
                        payload_conf: &up_label.conf,
                        payload_integ: &up_label.integ,
                        res_conf: Some(&prepared.from_label.conf),
                        res_integ: Some(&prepared.from_label.integ),
                        res_tags: Some(&path_res_tags),
                        transition: Some(&prepared.transition_ctx),
                        risk: i64::from(combined),
                    })
                };
                let attach_up_roles = |ev: Event, up_agent: &str, up_group: &str| {
                    let up_roles = resolved_roles_from_classifier(
                        &classifier,
                        up_agent,
                        up_group,
                        caller_key_roles,
                    );
                    attach_role_parents_for_effective(ev, up_agent, &up_roles)
                };
                Some(dm.evaluate_request_staged_with_roles(
                    &eval_principal,
                    &prepared.workspace_id,
                    action,
                    &base_req_event,
                    clean_permit,
                    Some(&prepared.from_label.conf),
                    &agent_has_defect,
                    &build_up,
                    &attach_up_roles,
                    prepare_ts_ns,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        let deleg_hard_deny = deleg_outcome.as_ref().is_some_and(|o| {
            !o.in_scope || !o.chain_policies_ok || !o.clearance_ok || o.deny_reason.is_some()
        });
        let taint_risk: u32 = if !prepared.principal_integ.is_empty() {
            2
        } else {
            0
        };
        let deleg_risk = deleg_outcome.as_ref().map_or_else(
            || {
                self.delegation.as_ref().map_or(0, |dm| {
                    dm.agent_risk_and_quarantine(&eval_principal, prepare_ts_ns)
                        .0
                })
            },
            |o| o.risk,
        );
        let admin_risk: u32 = if self.quarantine.is_quarantined(&eval_principal) {
            QUARANTINED_RISK
        } else {
            0
        };
        let combined_risk = deleg_risk.max(taint_risk).max(admin_risk);

        let dbox_val = build_dbox_context_value(&DboxContextInput {
            delegation: deleg_outcome.as_ref().and_then(|o| o.delegation_ctx.as_ref()),
            direct_roles: &direct_roles_set,
            conf: &prepared.principal_conf,
            integ: &prepared.principal_integ,
            payload_conf: &prepared.principal_conf,
            payload_integ: &prepared.principal_integ,
            res_conf: Some(&prepared.from_label.conf),
            res_integ: Some(&prepared.from_label.integ),
            res_tags: Some(&path_res_tags),
            transition: Some(&prepared.transition_ctx),
            risk: i64::from(combined_risk),
        });
        let req_event = base_req_event
            .into_builder()
            .timestamp(ts_ns)
            .request_context_field("dbox", dbox_val)
            .build();
        let req_event =
            attach_role_parents_for_effective(req_event, &eval_principal, &resolved_roles);
        let req_input_json = extract_event_input_json(&req_event);

        let shard_arc = self.shard(&prepared.workspace_id, &policy)?;
        let (pdp_decision, determining_policies, mut diag_errors, deferred_req) = {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let (resp_opt, deferred_req) = shard.submit_deferred(&req_event)?;
            let Some(auth_resp) = resp_opt else {
                let err = ApiError::new(
                    error_code::INTERNAL_ERROR,
                    format!("internal PDP returned no decision for `{action}`"),
                );
                self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                return Err(err);
            };
            let mut pdp_decision = if auth_resp.decision() == Decision::Allow && !deleg_hard_deny {
                DecisionKind::Allow
            } else {
                DecisionKind::Deny
            };
            let determining_policies: Vec<String> = auth_resp
                .diagnostics()
                .determining()
                .map(|r| r.id().to_string())
                .collect();
            let mut diag_errors: Vec<String> = auth_resp
                .diagnostics()
                .errors()
                .map(ToString::to_string)
                .collect();
            if deleg_hard_deny {
                pdp_decision = DecisionKind::Deny;
                if let Some(reason) = deleg_outcome
                    .as_ref()
                    .and_then(|o| o.deny_reason.as_ref())
                {
                    diag_errors.push(reason.clone());
                }
            }
            if pdp_decision != DecisionKind::Allow {
                if let Some(d_req) = deferred_req
                    && let Err(api_err) =
                        shard.commit_deferred_with_meta(&self.batch_log, self.retention, d_req, Vec::new())
                {
                    self.rollback_shard_or_poison(&mut shard, &policy, Some(&api_err))?;
                    return Err(api_err);
                }
                (pdp_decision, determining_policies, diag_errors, None)
            } else {
                (pdp_decision, determining_policies, diag_errors, deferred_req)
            }
        };

        let audit_deleg = deleg_outcome
            .as_ref()
            .and_then(|o| o.delegation_ctx.as_ref())
            .map(|d| AuditDelegationInfo {
                origin: d.origin.clone(),
                chain: d.chain.clone(),
                hop_count: d.hop_count,
                task_id: d.task_id.clone(),
                in_scope: d.in_scope,
            });
        let mut audit_record = DecisionAuditRecord {
            audit_id: 0,
            ts_ns,
            request_id: req_id.clone(),
            group_id: prepared.workspace_id.clone(),
            agent_id: eval_principal.clone(),
            action: action.to_string(),
            input: req_input_json,
            decision: pdp_decision,
            determining_policies: determining_policies.clone(),
            errors: std::mem::take(&mut diag_errors),
            generation: policy.generation,
            policy_hash: policy.policy_hash.clone(),
            model_hash: policy.model_hash.clone(),
            delegation: audit_deleg,
            taints: Some(AuditTaintInfo {
                conf: prepared.principal_conf.iter().cloned().collect(),
                integ: prepared.principal_integ.iter().cloned().collect(),
                conf_classes: project_label_classes(&prepared.principal_conf)
                    .into_iter()
                    .collect(),
                integ_classes: project_label_classes(&prepared.principal_integ)
                    .into_iter()
                    .collect(),
                payload_conf: prepared.principal_conf.iter().cloned().collect(),
                payload_integ: prepared.principal_integ.iter().cloned().collect(),
                payload_conf_classes: project_label_classes(&prepared.principal_conf)
                    .into_iter()
                    .collect(),
                payload_integ_classes: project_label_classes(&prepared.principal_integ)
                    .into_iter()
                    .collect(),
                risk: combined_risk,
            }),
            roles: resolved_roles.effective_roles.clone(),
            resource_tags: path_res_tags.iter().cloned().collect(),
        };

        if pdp_decision != DecisionKind::Allow {
            let _persisted_audit = self
                .audit
                .append(audit_record, Some(&self.audit_tx))
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let reason = if deleg_hard_deny {
                deleg_outcome
                    .as_ref()
                    .and_then(|o| o.deny_reason.clone())
                    .unwrap_or_else(|| format!("{action} denied by delegation policy"))
            } else if !prepared.transition_ctx.provenance_clean {
                if !determining_policies.is_empty() {
                    format!(
                        "{action} denied by policy ({}): provenance is not clean",
                        determining_policies.join(", ")
                    )
                } else {
                    format!("{action} denied by policy: provenance is not clean")
                }
            } else if !determining_policies.is_empty() {
                format!(
                    "{action} denied by policy ({})",
                    determining_policies.join(", ")
                )
            } else {
                format!("{action} denied by policy: no matching permit rule")
            };
            return Err(ApiError::new(error_code::DECLASSIFY_FORBIDDEN, reason));
        }

        // Steps 3 & 4: Kernel invariant verification BEFORE persisting/broadcasting Allow audit,
        // followed by atomic persistence of KIND_REQUEST + KIND_RESPONSE, taint transition,
        // delegation fanout, approval nonce consumption, and FileCompletionRecord approval.
        let model_hash = policy.model_hash.clone();
        let audit_object_id = prepared.raw_object_id.clone();
        let audit_sha256 = prepared.content_sha256.clone();
        let audit_requester = prepared.requester.clone();
        let audit_approver = prepared.approver.clone();
        let audit_reason = prepared.reason.clone();
        let audit_workspace = prepared.workspace_id.clone();

        let staged_step = (|| -> Result<_, ApiError> {
            let (commit_res, mut staged_taint) =
                self.taint
                    .stage_commit_transition(prepared, model_hash.clone(), ts_ns)?;
            let mut meta_entries = staged_taint.take_meta_entries();
            let mut staged_deleg = None;
            if let (Some(dm), Some(outcome)) = (&self.delegation, &deleg_outcome)
                && let Some(mut d_commit) =
                    dm.stage_post_allow_commit(&outcome.pending_fanout, None, None, ts_ns)?
            {
                meta_entries.extend(d_commit.take_meta_entries());
                staged_deleg = Some(d_commit);
            }
            let object_refs = vec![
                commit_res.object_ref.clone(),
                commit_res.object_id.clone(),
            ];
            let staged_completion = self
                .completions
                .stage_mark_approved(
                    &audit_workspace,
                    &object_refs,
                    &commit_res.path_hints,
                    &audit_sha256,
                    commit_res.version,
                    &commit_res.label,
                    &audit_approver,
                    u64::try_from(ts_ns.max(0)).unwrap_or(0),
                )
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            if let Some(ref c_commit) = staged_completion {
                meta_entries.push((META_COMPLETIONS.to_string(), c_commit.meta_bytes.clone()));
            }
            Ok((
                commit_res,
                staged_taint,
                staged_deleg,
                staged_completion,
                meta_entries,
            ))
        })();

        let (commit_res, staged_taint, staged_deleg, staged_completion, meta_entries) =
            match staged_step {
                Ok(res) => res,
                Err(kernel_err) => {
                    {
                        let mut shard = lock(&shard_arc);
                        self.rollback_shard_or_poison(&mut shard, &policy, Some(&kernel_err))?;
                    }
                    audit_record.decision = DecisionKind::Deny;
                    audit_record.errors.push(kernel_err.error.message.clone());
                    let _persisted_audit = self
                        .audit
                        .append(audit_record, Some(&self.audit_tx))
                        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                    return Err(kernel_err);
                }
            };

        {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            let commit_ts_ns = self.next_ts_ns();
            let audit_event = build_event(
                &eval_id,
                action,
                KIND_RESPONSE,
                &req_id,
                &[
                    ("object_id", Value::String(audit_object_id)),
                    ("content_sha256", Value::String(audit_sha256)),
                    ("requester", Value::String(audit_requester)),
                    ("approver", Value::String(audit_approver)),
                    ("reason", Value::String(audit_reason)),
                ],
                None,
            )
            .into_builder()
            .timestamp(commit_ts_ns)
            .build();
            let (_, deferred_resp) = match shard.submit_deferred(&audit_event) {
                Ok(res) => res,
                Err(err) => {
                    self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                    return Err(err);
                }
            };
            let mut deferred_batch = Vec::with_capacity(2);
            if let Some(d_req) = deferred_req {
                deferred_batch.push(d_req);
            }
            if let Some(d_resp) = deferred_resp {
                deferred_batch.push(d_resp);
            }
            if let Err(api_err) = shard.commit_deferred_many_with_meta(
                &self.batch_log,
                self.retention,
                deferred_batch,
                meta_entries,
            ) {
                self.rollback_shard_or_poison(&mut shard, &policy, Some(&api_err))?;
                return Err(api_err);
            }
        }
        self.taint.commit_staged_taint(staged_taint);
        if let (Some(dm), Some(d_commit)) = (&self.delegation, staged_deleg) {
            dm.commit_staged_deleg(d_commit);
        }
        if let Some(c_commit) = staged_completion {
            self.completions.commit_staged(c_commit);
        }
        let _persisted_audit = self
            .audit
            .append(audit_record, Some(&self.audit_tx))
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        Ok((commit_res, model_hash))
    }

    /// Performs controlled data-object confidentiality declassification through the 4-step
    /// internal PDP pipeline (Prepare -> `.dw` Authorizer -> Kernel Invariants -> Atomic Commit).
    pub fn declassify(
        &self,
        caller_agent: Option<&str>,
        req: DeclassifyRequest,
    ) -> Result<DeclassifyResponse, ApiError> {
        self.declassify_with_caller(caller_agent, None, None, req)
    }

    /// Performs controlled data-object confidentiality declassification with full caller identity,
    /// workspace scope, and `Agent Key` role attenuation.
    pub fn declassify_with_caller(
        &self,
        caller_agent: Option<&str>,
        caller_workspace: Option<&str>,
        caller_key_roles: Option<&[String]>,
        req: DeclassifyRequest,
    ) -> Result<DeclassifyResponse, ApiError> {
        self.declassify_with_caller_options(
            caller_agent,
            caller_workspace,
            caller_key_roles,
            false,
            caller_agent.is_none(),
            req,
        )
    }

    /// Performs controlled data-object confidentiality declassification with full caller identity,
    /// workspace scope, `Agent Key` role attenuation, and delegation-requirement enforcement.
    pub fn declassify_with_caller_options(
        &self,
        caller_agent: Option<&str>,
        caller_workspace: Option<&str>,
        caller_key_roles: Option<&[String]>,
        caller_requires_delegation: bool,
        is_admin_caller: bool,
        req: DeclassifyRequest,
    ) -> Result<DeclassifyResponse, ApiError> {
        let req_ws = req.workspace_id.clone();
        let has_approval = req.release_approval.is_some();
        let deleg_permit = req.delegation_permit.clone();
        let (res, model_hash) = self.execute_taint_transition(
            ACTION_TAINT_DECLASSIFY,
            caller_agent,
            caller_workspace,
            caller_key_roles,
            caller_requires_delegation,
            is_admin_caller,
            req_ws.as_deref(),
            has_approval,
            deleg_permit.as_deref(),
            move |approver, submitter, ws, ts_ns| {
                self.taint
                    .prepare_declassify(approver, submitter, ws, req, ts_ns)
            },
        )?;
        Ok(DeclassifyResponse {
            object_id: res.object_id,
            object_ref: res.object_ref,
            version: res.version,
            object_version: res.version,
            label: res.label,
            model_hash,
        })
    }

    /// Performs controlled data-object integrity endorsement through the 4-step internal PDP
    /// pipeline (Prepare -> `.dw` Authorizer -> Kernel Invariants -> Atomic Commit).
    pub fn endorse(
        &self,
        caller_agent: Option<&str>,
        req: EndorseRequest,
    ) -> Result<EndorseResponse, ApiError> {
        self.endorse_with_caller(caller_agent, None, None, req)
    }

    /// Performs controlled data-object integrity endorsement with full caller identity,
    /// workspace scope, and `Agent Key` role attenuation.
    pub fn endorse_with_caller(
        &self,
        caller_agent: Option<&str>,
        caller_workspace: Option<&str>,
        caller_key_roles: Option<&[String]>,
        req: EndorseRequest,
    ) -> Result<EndorseResponse, ApiError> {
        self.endorse_with_caller_options(
            caller_agent,
            caller_workspace,
            caller_key_roles,
            false,
            caller_agent.is_none(),
            req,
        )
    }

    /// Performs controlled data-object integrity endorsement with full caller identity,
    /// workspace scope, `Agent Key` role attenuation, and delegation-requirement enforcement.
    pub fn endorse_with_caller_options(
        &self,
        caller_agent: Option<&str>,
        caller_workspace: Option<&str>,
        caller_key_roles: Option<&[String]>,
        caller_requires_delegation: bool,
        is_admin_caller: bool,
        req: EndorseRequest,
    ) -> Result<EndorseResponse, ApiError> {
        let req_ws = req.workspace_id.clone();
        let has_approval = req.release_approval.is_some();
        let deleg_permit = req.delegation_permit.clone();
        let (res, model_hash) = self.execute_taint_transition(
            ACTION_TAINT_ENDORSE,
            caller_agent,
            caller_workspace,
            caller_key_roles,
            caller_requires_delegation,
            is_admin_caller,
            req_ws.as_deref(),
            has_approval,
            deleg_permit.as_deref(),
            move |approver, submitter, ws, ts_ns| {
                self.taint
                    .prepare_endorse(approver, submitter, ws, req, ts_ns)
            },
        )?;
        Ok(EndorseResponse {
            object_id: res.object_id,
            object_ref: res.object_ref,
            version: res.version,
            object_version: res.version,
            label: res.label,
            model_hash,
        })
    }

    // -----------------------------------------------------------------------
    // Unified Operation Lifecycle & File Completion Stream APIs
    // -----------------------------------------------------------------------

    /// Queries persisted file completion records (`GET /v1/operations/completions`) with
    /// optional workspace enforcement for `Agent Key` callers.
    pub fn query_completions(
        &self,
        q: &CompletionsQuery,
        enforced_workspace: Option<&str>,
    ) -> Result<CompletionsResponse, ApiError> {
        self.ensure_not_poisoned()?;
        self.completions.query(q, enforced_workspace)
    }

    /// Queries persisted file completion backfill for SSE streaming, returning
    /// `(records, truncated)` in ascending `(updated_seq, completion_id)` order.
    pub(crate) fn query_completions_stream_backfill(
        &self,
        workspace_id: Option<&str>,
        since_seq: Option<u64>,
        since_id: Option<u64>,
        max_records: usize,
    ) -> Result<(Vec<FileCompletionRecord>, bool), ApiError> {
        self.ensure_not_poisoned()?;
        Ok(self
            .completions
            .query_stream_backfill(workspace_id, since_seq, since_id, max_records))
    }

    /// Subscribes to live file completion notifications for `GET /v1/operations/completions/stream`.
    pub fn subscribe_completions(&self) -> broadcast::Receiver<Arc<FileCompletionRecord>> {
        self.completions.subscribe()
    }

    /// Returns the highest persisted file `completion_id` (`0` when empty), optionally scoped
    /// to `workspace_id`.
    pub fn latest_completion_id_for_workspace(&self, workspace_id: Option<&str>) -> u64 {
        self.completions
            .latest_completion_id_for_workspace(workspace_id)
    }

    /// Updates a completion record's review status (`Clean` | `Scanning` | `Rejected` | `Error`)
    /// with lock serialization, declarative `.dw` PDP authorization
    /// (`Box::Action::"operation:review_status"`) for Agent Key callers, workspace isolation,
    /// and optimistic concurrency verification (`409 Conflict`).
    pub fn patch_completion_status(
        &self,
        completion_id: u64,
        req: PatchCompletionStatusRequest,
        enforced_workspace: Option<&str>,
        reviewer_id: &str,
        caller_key_roles: Option<&[String]>,
    ) -> Result<FileCompletionRecord, ApiError> {
        let _gate = self.global_gate.as_ref().map(lock);
        self.ensure_not_poisoned()?;
        let policy = self.read_policy_tracked();
        if let Some(reason) = &policy.poisoned {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                reason.clone(),
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let eval_ts_ns = now_ns().max(self.high_water());
        if let Some(ws) = enforced_workspace {
            let admin_q = self.quarantine.is_quarantined(reviewer_id);
            let (deleg_risk, deleg_q) = self
                .delegation
                .as_ref()
                .map_or((0, false), |dm| dm.agent_risk_and_quarantine(reviewer_id, eval_ts_ns));
            let taint_q = self.taint.is_agent_task_ttl_quarantined(reviewer_id, eval_ts_ns);
            if admin_q || deleg_q || taint_q {
                return Err(ApiError::new(
                    error_code::FORBIDDEN,
                    "caller is quarantined and cannot update completion review status",
                ));
            }
            let existing = self.completions.get(completion_id).ok_or_else(|| {
                ApiError::new(
                    error_code::NOT_FOUND,
                    format!("unknown completion_id {completion_id}"),
                )
            })?;
            if existing.workspace_id != ws {
                return Err(ApiError::new(
                    error_code::FORBIDDEN,
                    "completion record belongs to another workspace",
                ));
            }
            let classifier = self.world.classifier();
            let resolved = resolved_roles_from_classifier(
                &classifier,
                reviewer_id,
                ws,
                caller_key_roles,
            );
            let direct_roles_set: BTreeSet<String> =
                resolved.direct_roles.iter().cloned().collect();
            let res_tags = if existing.path.is_empty() {
                BTreeSet::new()
            } else {
                classifier.classify_fs_path(&existing.path).tags.res_tags
            };
            let res_conf: BTreeSet<String> = existing.effective_conf.iter().cloned().collect();
            let res_integ: BTreeSet<String> = existing.effective_integ.iter().cloned().collect();
            let principal_label = self.taint.principal_active_union_label(reviewer_id);
            let taint_risk: u32 = if !principal_label.integ.is_empty() { 2 } else { 0 };
            let combined_risk = deleg_risk.max(taint_risk);
            let dbox_val = build_dbox_context_value(&DboxContextInput {
                delegation: None,
                direct_roles: &direct_roles_set,
                conf: &principal_label.conf,
                integ: &principal_label.integ,
                payload_conf: &principal_label.conf,
                payload_integ: &principal_label.integ,
                res_conf: Some(&res_conf),
                res_integ: Some(&res_integ),
                res_tags: Some(&res_tags),
                transition: None,
                risk: i64::from(combined_risk),
            });
            let eval_id = NodeIdentity::new(reviewer_id, ws);
            let ts_ns = self.next_ts_ns();
            let req_id = format!("rev-{completion_id}-{ts_ns}");
            let review_ev = build_event(
                &eval_id,
                ACTION_OPERATION_REVIEW_STATUS,
                KIND_REQUEST,
                &req_id,
                &[
                    (
                        "completion_id",
                        Value::Int(i64::try_from(completion_id).unwrap_or(i64::MAX)),
                    ),
                    ("status", Value::String(req.status.as_str().to_string())),
                    ("object_ref", Value::String(existing.object_ref.clone())),
                    ("path", Value::String(existing.path.clone())),
                ],
                None,
            )
            .into_builder()
            .timestamp(ts_ns)
            .request_context_field("dbox", dbox_val)
            .build();
            let review_ev = attach_role_parents_for_effective(review_ev, reviewer_id, &resolved);
            let req_input_json = extract_event_input_json(&review_ev);
            let shard_arc = self.shard(ws, &policy)?;
            let (pdp_decision, determining_policies, diag_errors) = {
                let mut shard = lock(&shard_arc);
                self.ensure_not_poisoned()?;
                let (resp_opt, deferred) = shard.submit_deferred(&review_ev)?;
                let Some(auth_resp) = resp_opt else {
                    let err = ApiError::new(
                        error_code::INTERNAL_ERROR,
                        "internal PDP returned no decision for `operation:review_status`",
                    );
                    self.rollback_shard_or_poison(&mut shard, &policy, Some(&err))?;
                    return Err(err);
                };
                let pdp_decision = if auth_resp.decision() == Decision::Allow {
                    DecisionKind::Allow
                } else {
                    DecisionKind::Deny
                };
                let determining_policies: Vec<String> = auth_resp
                    .diagnostics()
                    .determining()
                    .map(|r| r.id().to_string())
                    .collect();
                let diag_errors: Vec<String> = auth_resp
                    .diagnostics()
                    .errors()
                    .map(ToString::to_string)
                    .collect();
                if let Some(d_rev) = deferred
                    && let Err(api_err) =
                        shard.commit_deferred_with_meta(&self.batch_log, self.retention, d_rev, Vec::new())
                {
                    self.rollback_shard_or_poison(&mut shard, &policy, Some(&api_err))?;
                    return Err(api_err);
                }
                (pdp_decision, determining_policies, diag_errors)
            };
            let audit_record = DecisionAuditRecord {
                audit_id: 0,
                ts_ns,
                request_id: req_id,
                group_id: ws.to_string(),
                agent_id: reviewer_id.to_string(),
                action: ACTION_OPERATION_REVIEW_STATUS.to_string(),
                input: req_input_json,
                decision: pdp_decision,
                determining_policies: determining_policies.clone(),
                errors: diag_errors,
                generation: policy.generation,
                policy_hash: policy.policy_hash.clone(),
                model_hash: policy.model_hash.clone(),
                delegation: None,
                taints: Some(AuditTaintInfo {
                    conf: principal_label.conf.iter().cloned().collect(),
                    integ: principal_label.integ.iter().cloned().collect(),
                    conf_classes: project_label_classes(&principal_label.conf)
                        .into_iter()
                        .collect(),
                    integ_classes: project_label_classes(&principal_label.integ)
                        .into_iter()
                        .collect(),
                    payload_conf: principal_label.conf.iter().cloned().collect(),
                    payload_integ: principal_label.integ.iter().cloned().collect(),
                    payload_conf_classes: project_label_classes(&principal_label.conf)
                        .into_iter()
                        .collect(),
                    payload_integ_classes: project_label_classes(&principal_label.integ)
                        .into_iter()
                        .collect(),
                    risk: combined_risk,
                }),
                roles: resolved.effective_roles,
                resource_tags: res_tags.iter().cloned().collect(),
            };
            let _persisted_audit = self
                .audit
                .append(audit_record, Some(&self.audit_tx))
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            if pdp_decision != DecisionKind::Allow {
                let msg = if !determining_policies.is_empty() {
                    format!(
                        "operation:review_status denied by policy ({})",
                        determining_policies.join(", ")
                    )
                } else {
                    "operation:review_status denied by policy: no matching permit rule".to_string()
                };
                return Err(ApiError::new(error_code::FORBIDDEN, msg));
            }
        }
        let now = u64::try_from(now_ns().max(self.high_water()).max(0)).unwrap_or(0);
        self.completions.patch_status(
            completion_id,
            req,
            enforced_workspace,
            reviewer_id,
            now,
            &self.batch_log,
        )
    }

    /// Returns the unified operation lifecycle trace for `request_id`
    /// (`GET /v1/operations/{request_id}`), strictly scoped to `enforced_workspace` when present.
    pub fn get_operation_trace(
        &self,
        request_id: &str,
        enforced_workspace: Option<&str>,
    ) -> Result<OperationTraceResponse, ApiError> {
        let req_id = request_id.trim();
        if req_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_QUERY,
                "request_id must not be empty",
            ));
        }
        let decision = self.audit.find_by_request_id(req_id, enforced_workspace)?;
        let completions = self.completions.for_request_id(req_id, enforced_workspace);

        let cutoff = self.cutoff();
        let mut recorded_events = Vec::new();
        for shard in self.selected(enforced_workspace) {
            let shard = lock(&shard);
            let mut history = lock(&shard.history);
            history.prune_expired(cutoff);
            for entry in &history.retained {
                if extract_request_id(&entry.event).as_deref() == Some(req_id)
                    && matches!(entry.event.kind(), KIND_RESPONSE | KIND_ERROR)
                {
                    let group_id = extract_entity_id(&entry.event, "resource").unwrap_or_default();
                    if enforced_workspace.is_some_and(|ws| group_id != ws) {
                        continue;
                    }
                    recorded_events.push(EventRecordItem {
                        offset: entry.offset,
                        ts_ns: entry.ts_ns,
                        agent_id: extract_entity_id(&entry.event, "principal").unwrap_or_default(),
                        group_id,
                        action: entry.event.action().to_string(),
                        kind: entry.event.kind().to_string(),
                        request_id: req_id.to_string(),
                        event: event_to_json(&entry.event),
                    });
                }
            }
        }
        recorded_events.sort_by_key(|e| e.offset);

        let release_audits = self
            .taint
            .release_audits_for_completions(&completions, enforced_workspace);

        if decision.is_none() && recorded_events.is_empty() && completions.is_empty() {
            if enforced_workspace.is_some() {
                return Err(ApiError::new(
                    error_code::FORBIDDEN,
                    "operation not accessible in caller workspace",
                ));
            }
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown operation request_id `{req_id}`"),
            ));
        }

        let workspace_id = decision
            .as_ref()
            .map(|d| d.group_id.clone())
            .or_else(|| completions.first().map(|c| c.workspace_id.clone()))
            .or_else(|| recorded_events.first().map(|e| e.group_id.clone()));
        if let Some(ws) = enforced_workspace
            && workspace_id.as_deref() != Some(ws)
        {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                "operation not accessible in caller workspace",
            ));
        }
        let agent_id = decision
            .as_ref()
            .map(|d| d.agent_id.clone())
            .or_else(|| completions.first().map(|c| c.producer_id.clone()))
            .or_else(|| recorded_events.first().map(|e| e.agent_id.clone()));
        let action = decision
            .as_ref()
            .map(|d| d.action.clone())
            .or_else(|| recorded_events.first().map(|e| e.action.clone()));
        let model_hash = decision
            .as_ref()
            .map(|d| d.model_hash.clone())
            .or_else(|| completions.first().map(|c| c.model_hash.clone()))
            .filter(|h| !h.is_empty());

        let state = if !release_audits.is_empty()
            || completions
                .iter()
                .any(|c| c.review_status == FileReviewStatus::Approved)
        {
            OperationLifecycleState::Settled
        } else if let Some(last_ev) = recorded_events.last() {
            if last_ev.kind == KIND_ERROR {
                OperationLifecycleState::Failed
            } else {
                let res_id = dbox_proto::event_from_json(&last_ev.event, last_ev.ts_ns)
                    .ok()
                    .and_then(|ev| match ev.field("output", "result") {
                        Some(Value::String(s)) => Some(s.clone()),
                        Some(Value::Entity { id, .. }) => Some(id.clone()),
                        _ => None,
                    });
                match res_id.as_deref() {
                    Some("indeterminate") => OperationLifecycleState::Indeterminate,
                    Some("descriptor_issued") => OperationLifecycleState::Authorized,
                    Some("failed") | Some("error") => OperationLifecycleState::Failed,
                    _ => OperationLifecycleState::Completed,
                }
            }
        } else if let Some(ref dec) = decision {
            if dec.decision == DecisionKind::Allow {
                OperationLifecycleState::Authorized
            } else {
                OperationLifecycleState::Failed
            }
        } else {
            OperationLifecycleState::Requested
        };

        Ok(OperationTraceResponse {
            request_id: req_id.to_string(),
            state,
            workspace_id,
            agent_id,
            action,
            model_hash,
            decision,
            events: recorded_events,
            completions,
            release_audits,
        })
    }

    /// Returns a snapshot summary of tracked IFC taint state, optionally filtered by
    /// `agent_id` and/or `task_id`.
    ///
    /// Reads directly from `TaintManager`'s internal `RwLock` without acquiring
    /// `security_eval_lock`.
    pub fn taint_state(
        &self,
        agent_id: Option<&str>,
        task_id: Option<&str>,
    ) -> Result<TaintStateResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let mut summary = self.taint.state_summary();
        if agent_id.is_some() || task_id.is_some() {
            summary.principals.retain(|p| {
                agent_id.is_none_or(|a| p.agent_id == a) && task_id.is_none_or(|t| p.task_id == t)
            });
            summary.principal_count = summary.principals.len();
            summary.tainted_principal_count = summary
                .principals
                .iter()
                .filter(|p| !p.label.is_empty())
                .count();
            summary.taint_spread = if summary.principal_count == 0 {
                0.0
            } else {
                summary.tainted_principal_count as f64 / summary.principal_count as f64
            };
        }
        Ok(summary)
    }

    /// Queries live events in offset order, reading only the selected group when specified.
    pub fn query_events(&self, q: EventsQuery) -> Result<EventsResponse, ApiError> {
        if let Some(kind) = q.kind.as_deref()
            && !matches!(kind, KIND_REQUEST | KIND_RESPONSE | KIND_ERROR)
        {
            return Err(ApiError::new(
                error_code::INVALID_QUERY,
                format!(
                    "invalid kind `{kind}`; expected `{KIND_REQUEST}`, `{KIND_RESPONSE}`, or `{KIND_ERROR}`"
                ),
            ));
        }
        let cutoff = self.cutoff();
        let mut page = EventPage::new(&q, self.batch_log.log.next_offset());
        for shard in self.selected(q.group_id.as_deref()) {
            let shard = lock(&shard);
            let mut history = lock(&shard.history);
            history.prune_expired(cutoff);
            page.collect(&history);
        }
        self.compact(cutoff).map_err(storage_error)?;
        Ok(page.finish())
    }

    /// Queries persisted decision audit records with filtering and newest-first cursor pagination.
    pub fn query_audit_decisions(
        &self,
        q: AuditDecisionsQuery,
    ) -> Result<AuditDecisionsResponse, ApiError> {
        self.audit.query(&q, now_ns().max(self.high_water()))
    }

    /// Subscribes to the live decision audit broadcast stream used by `GET /v1/audit/stream`.
    pub fn subscribe_audit_stream(&self) -> broadcast::Receiver<Arc<DecisionAuditRecord>> {
        self.audit_tx.subscribe()
    }

    /// Reads up to `max_records` persisted audit decisions strictly after `since_audit_id` in
    /// ascending `audit_id` order for SSE `Last-Event-ID` / `since_audit_id` reconnection replay.
    /// Returns `(records, truncated)`.
    pub fn audit_decisions_since(
        &self,
        since_audit_id: u64,
        decision_filter: Option<DecisionKind>,
        group_id: Option<&str>,
        agent_id: Option<&str>,
        max_records: usize,
    ) -> Result<(Vec<DecisionAuditRecord>, bool), ApiError> {
        self.audit.read_since(
            since_audit_id,
            decision_filter,
            group_id,
            agent_id,
            now_ns().max(self.high_water()),
            max_records,
        )
    }

    /// Records a node heartbeat and refreshes agent asset metadata and online status.
    pub fn record_heartbeat(
        &self,
        req: HeartbeatRequest,
        bound: Option<&NodeIdentity>,
    ) -> Result<HeartbeatResponse, ApiError> {
        let current_generation = read(&self.policy_swap).generation;
        let ts = now_ns().max(self.high_water());
        self.registry
            .record_heartbeat(req, bound, ts, current_generation)
    }

    /// Lists registered agents aggregated with live online status, taint tags, risk, quarantine
    /// status, and recent-window denial counts.
    pub fn list_agents(&self, q: AgentsQuery) -> Result<AgentsResponse, ApiError> {
        if let Some(status) = q.status.as_deref()
            && !matches!(status, "online" | "offline")
        {
            return Err(ApiError::new(
                error_code::INVALID_QUERY,
                format!("invalid status filter `{status}`; expected `online` or `offline`"),
            ));
        }
        let now = now_ns().max(self.high_water());
        let records = self.registry.snapshot();
        let classifier = self.world.classifier();
        let mut taint_by_agent: HashMap<String, (BTreeSet<String>, BTreeSet<String>, bool)> =
            HashMap::new();
        for p in self.taint.state_summary().principals {
            let entry = taint_by_agent.entry(p.agent_id).or_default();
            entry.0.extend(p.label.conf);
            entry.1.extend(p.label.integ);
            entry.2 |= p.quarantined;
        }
        let deny_counts = self
            .audit
            .deny_counts_since(now.saturating_sub(self.retention.retention_ns.max(0)));

        let mut agents = Vec::with_capacity(records.len());
        let mut online_count = 0usize;
        for rec in records {
            if q.group_id.as_deref().is_some_and(|g| rec.group_id != g) {
                continue;
            }
            let online = AgentRegistry::is_online(rec.last_seen_ns, now, self.heartbeat_ttl_ns);
            let status = if online { "online" } else { "offline" };
            if q.status.as_deref().is_some_and(|s| s != status) {
                continue;
            }
            if online {
                online_count += 1;
            }
            let (deleg_risk, deleg_q) = self.delegation.as_ref().map_or((0, false), |dm| {
                dm.agent_risk_and_quarantine(&rec.agent_id, now)
            });
            let (conf_set, integ_set, taint_q) = taint_by_agent
                .get(&rec.agent_id)
                .cloned()
                .unwrap_or_default();
            let admin_entry = self.quarantine.entry(&rec.agent_id);
            let admin_q = admin_entry.is_some();

            let mut restrictions = Vec::new();
            if let Some(ref q_entry) = admin_entry {
                restrictions.push(AgentRestriction {
                    source: AgentRestrictionSource::Admin,
                    reason: q_entry
                        .reason
                        .clone()
                        .unwrap_or_else(|| "manually quarantined by admin".to_string()),
                    scope: None,
                    expires_at_ns: None,
                });
            }
            let ttl_restrictions = self.taint.task_ttl_restrictions(&rec.agent_id, now);
            let has_ttl_restriction = !ttl_restrictions.is_empty();
            restrictions.extend(ttl_restrictions);
            if !has_ttl_restriction
                && self
                    .delegation
                    .as_ref()
                    .is_some_and(|dm| dm.is_task_ttl_quarantined(&rec.agent_id))
            {
                restrictions.push(AgentRestriction {
                    source: AgentRestrictionSource::TaskTtl,
                    reason: "agent is quarantined due to expired task TTL (close expired task to lift)"
                        .to_string(),
                    scope: None,
                    expires_at_ns: None,
                });
            }
            if let Some(dm) = &self.delegation
                && let Some((score, expires_at_ns)) = dm.risk_restriction_info(&rec.agent_id, now)
            {
                restrictions.push(AgentRestriction {
                    source: AgentRestrictionSource::DelegationRisk,
                    reason: format!("delegation risk score {score} is active"),
                    scope: None,
                    expires_at_ns,
                });
            }

            let quarantined = deleg_q || taint_q || admin_q;
            let taint_risk = if taint_q {
                QUARANTINED_RISK
            } else if !integ_set.is_empty() {
                2
            } else {
                0
            };
            let risk = deleg_risk
                .max(taint_risk)
                .max(if admin_q { QUARANTINED_RISK } else { 0 });
            let deny_count = deny_counts
                .get(&(rec.agent_id.clone(), rec.group_id.clone()))
                .copied()
                .unwrap_or(0);
            let effective_roles: Vec<String> = classifier
                .resolve_roles(&rec.agent_id, &rec.group_id, None)
                .effective_roles
                .into_iter()
                .collect();
            let workspace_id = rec.group_id.clone();

            agents.push(AgentSummary {
                agent_id: rec.agent_id,
                group_id: rec.group_id,
                workspace_id,
                instance_id: rec.instance_id,
                status: status.to_string(),
                mode: rec.mode,
                host: rec.host,
                pid: rec.pid,
                conversation_id: rec.conversation_id,
                workload: rec.workload,
                labels: rec.labels,
                first_seen_ns: rec.first_seen_ns,
                last_seen_ns: rec.last_seen_ns,
                policy_generation: rec.policy_generation,
                conf: conf_set.into_iter().collect(),
                integ: integ_set.into_iter().collect(),
                risk,
                quarantined,
                restrictions,
                deny_count,
                roles: effective_roles,
            });
        }
        agents.sort_by(|a, b| (&a.agent_id, &a.group_id).cmp(&(&b.agent_id, &b.group_id)));
        let total = agents.len();
        Ok(AgentsResponse {
            agents,
            total,
            online_count,
        })
    }

    /// Lists per-group active agent counts, retained event watermarks, and egress budget usage.
    pub fn list_groups(&self) -> GroupsResponse {
        let now = now_ns().max(self.high_water());
        let cutoff = self.cutoff();
        let mut agent_counts: HashMap<String, (usize, usize)> = HashMap::new();
        for rec in self.registry.snapshot() {
            let entry = agent_counts.entry(rec.group_id).or_default();
            entry.0 += 1;
            if AgentRegistry::is_online(rec.last_seen_ns, now, self.heartbeat_ttl_ns) {
                entry.1 += 1;
            }
        }
        let shard_map = read(&self.shards).clone();
        let mut group_ids: BTreeSet<String> = agent_counts.keys().cloned().collect();
        group_ids.extend(shard_map.keys().cloned());

        let mut groups = Vec::with_capacity(group_ids.len());
        for group_id in group_ids {
            let (active_agents, online_agents) =
                agent_counts.get(&group_id).copied().unwrap_or((0, 0));
            let (retained_events, retained_bytes, used, reserved, max_budget) =
                if let Some(shard_arc) = shard_map.get(&group_id) {
                    let shard = lock(shard_arc);
                    let (ev_cnt, ev_bytes) = {
                        let history = lock(&shard.history);
                        history.live_retained_stats(cutoff)
                    };
                    let (used, reserved, max_budget) = if let Some(cfg) = self.egress_budget {
                        let completed_cutoff = now.saturating_sub(cfg.window_ns);
                        let completed_live: u128 = shard
                            .egress_budget
                            .completed
                            .iter()
                            .filter(|(ts, _)| *ts >= completed_cutoff)
                            .map(|(_, bytes)| u128::from(*bytes))
                            .sum();
                        let res_cutoff = now.saturating_sub(cfg.reservation_ttl_ns);
                        let reserved_live: u64 = shard
                            .egress_budget
                            .in_flight
                            .values()
                            .filter(|res| res.ts_ns >= res_cutoff)
                            .fold(0u64, |acc, res| acc.saturating_add(res.bytes));
                        let used = u64::try_from(completed_live + u128::from(reserved_live))
                            .unwrap_or(u64::MAX);
                        (Some(used), Some(reserved_live), Some(cfg.max_bytes))
                    } else {
                        (None, None, None)
                    };
                    (ev_cnt, ev_bytes, used, reserved, max_budget)
                } else {
                    let max_budget = self.egress_budget.map(|c| c.max_bytes);
                    let zero = max_budget.map(|_| 0u64);
                    (0, 0, zero, zero, max_budget)
                };
            groups.push(GroupSummary {
                group_id,
                active_agents,
                online_agents,
                retained_events,
                max_retained_events: self.retention.max_retained_events,
                retained_bytes,
                max_retained_bytes: self.retention.max_retained_bytes,
                egress_budget_used_bytes: used,
                egress_budget_reserved_bytes: reserved,
                egress_budget_max_bytes: max_budget,
            });
        }
        GroupsResponse { groups }
    }

    /// Issues a dynamic Agent Key persisted as a SHA-256 hash in `META`.
    pub fn create_key(&self, req: CreateKeyRequest) -> Result<CreateKeyResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let validated_roles = self.world.validate_roles_exist(&req.roles)?;
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens
            .create_key(req, validated_roles, now, &self.batch_log)
    }

    /// Lists all dynamic `Agent Key` metadata (plaintext secrets are never stored or returned).
    pub fn list_keys(&self) -> ListKeysResponse {
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.list_keys(now)
    }

    /// Immediately revokes a dynamically issued `Agent Key` by `key_id` and persists to `META`.
    pub fn revoke_key(&self, key_id: &str) -> Result<RevokeKeyResponse, ApiError> {
        self.ensure_not_poisoned()?;
        self.dynamic_tokens.revoke_key(key_id, &self.batch_log)
    }

    /// Compatibility wrapper: issues a dynamic scoped Bearer token (`POST /v1/tokens`).
    pub fn create_token(&self, req: CreateTokenRequest) -> Result<CreateTokenResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let validated_roles = self.world.validate_roles_exist(&req.roles)?;
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens
            .create_token(req, validated_roles, now, &self.batch_log)
    }

    /// Compatibility wrapper: lists all dynamic tokens (`GET /v1/tokens`).
    pub fn list_tokens(&self) -> ListTokensResponse {
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.list_tokens(now)
    }

    /// Compatibility wrapper: revokes a dynamically issued token (`POST /v1/tokens/{id}/revoke`).
    pub fn revoke_token(&self, token_id: &str) -> Result<RevokeTokenResponse, ApiError> {
        self.ensure_not_poisoned()?;
        self.dynamic_tokens.revoke_token(token_id, &self.batch_log)
    }

    /// Authenticates a Bearer token against dynamically issued tokens.
    pub(crate) fn authenticate_dynamic_token(&self, bearer_token: &str) -> DynamicTokenAuth {
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.authenticate(bearer_token, now)
    }

    /// Returns `true` when at least one dynamic Agent Key record exists in persistent storage.
    pub(crate) fn has_dynamic_tokens(&self) -> bool {
        self.dynamic_tokens.has_any_tokens()
    }

    /// Returns aggregated service metrics, agent counts, audit volume, and per-group watermarks.
    pub fn metrics_response(&self) -> MetricsResponse {
        self.metrics_response_with_counters().0
    }

    pub(crate) fn metrics_response_with_counters(&self) -> (MetricsResponse, PdpMetrics) {
        let m = self.metrics();
        let now = now_ns().max(self.high_water());
        let groups_resp = self.list_groups();
        let records = self.registry.snapshot();
        let registered_agents = records.len();
        let online_agents = records
            .iter()
            .filter(|r| AgentRegistry::is_online(r.last_seen_ns, now, self.heartbeat_ttl_ns))
            .count();
        let audit_records_total = self.audit.len(now);
        let audit_prune_errors = self.audit.prune_errors();
        let policy_generation = read(&self.policy_swap).generation;
        (
            MetricsResponse {
                commit_txns: m.commit_txns,
                committed_events: m.committed_events,
                max_batch_size: m.max_batch_size,
                replayed_events_total: m.replayed_events_total,
                meta_commit_txns: m.meta_commit_txns,
                taint_state_bytes: m.taint_state_bytes,
                taint_meta_written_bytes: m.taint_meta_written_bytes,
                deleg_state_bytes: m.deleg_state_bytes,
                taint_clone_count: m.taint_clone_count,
                security_fastpath_decisions: m.security_fastpath_decisions,
                security_mutating_decisions: m.security_mutating_decisions,
                audit_commit_txns: m.audit_commit_txns,
                audit_committed_records: m.audit_committed_records,
                active_groups: groups_resp.groups.len(),
                registered_agents,
                online_agents,
                audit_records_total,
                audit_prune_errors,
                policy_generation,
                groups: groups_resp.groups,
            },
            m,
        )
    }

    /// Exports the active augmented `.cedarschema` and pinned `.dwschema`.
    pub fn export_schema(&self) -> SchemaResponse {
        SchemaResponse {
            action_schema: self.schemas.action_schema.clone(),
            event_schema: self.schemas.event_schema.clone(),
        }
    }
}

#[derive(Default)]
struct AuditDecisionContext {
    delegation: Option<AuditDelegationInfo>,
    taints: Option<AuditTaintInfo>,
    roles: Vec<String>,
    resource_tags: Vec<String>,
}

fn resolved_roles_from_classifier(
    classifier: &WorldClassifier,
    agent_id: &str,
    workspace_id: &str,
    key_roles: Option<&[String]>,
) -> ResolvedRoles {
    let set = classifier.resolve_roles(agent_id, workspace_id, key_roles);
    // Attach effective_roles to the Agent entity (bounded by `role_edges` which only connect
    // within `effective_roles`) so `principal in Box::Role::r` is exact even when an `Agent Key`
    // attenuates to an inherited parent role, while `direct_roles` strictly holds
    // `registry_direct ∩ key_roles` for `context.dbox.direct_roles`.
    let parent_edges = set
        .role_edges
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    ResolvedRoles {
        direct_roles: set.direct_roles.into_iter().collect(),
        effective_roles: set.effective_roles.into_iter().collect(),
        parent_edges,
    }
}

fn attach_role_parents_for_effective(
    event: Event,
    agent_id: &str,
    resolved: &ResolvedRoles,
) -> Event {
    if resolved.effective_roles.is_empty() {
        return event;
    }
    let mut builder = event.into_builder();
    let agent_pairs: Vec<(&str, &str)> = resolved
        .effective_roles
        .iter()
        .map(|r| (dbox_proto::ROLE_TYPE, r.as_str()))
        .collect();
    builder = builder.parents_for(dbox_proto::PRINCIPAL_TYPE, agent_id, agent_pairs);
    for (role_id, parents) in &resolved.parent_edges {
        if !parents.is_empty() {
            let parent_pairs: Vec<(&str, &str)> = parents
                .iter()
                .map(|p| (dbox_proto::ROLE_TYPE, p.as_str()))
                .collect();
            builder = builder.parents_for(dbox_proto::ROLE_TYPE, role_id, parent_pairs);
        }
    }
    builder.build()
}

fn build_audit_context(
    include_taints: bool,
    taint_outcome: Option<&TaintInspectOutcome>,
    deleg_outcome: Option<&DelegationEvalOutcome>,
    admin_quarantined: bool,
    resolved_roles: &ResolvedRoles,
    res_tags: &BTreeSet<String>,
) -> AuditDecisionContext {
    let delegation = deleg_outcome
        .and_then(|o| o.delegation_ctx.as_ref())
        .map(|d| AuditDelegationInfo {
            origin: d.origin.clone(),
            chain: d.chain.clone(),
            hop_count: d.hop_count,
            task_id: d.task_id.clone(),
            in_scope: d.in_scope,
        });
    let taints = if include_taints {
        let empty = BTreeSet::new();
        let conf_set = taint_outcome.map_or(&empty, |o| &o.principal_conf);
        let integ_set = taint_outcome.map_or(&empty, |o| &o.principal_integ);
        let payload_conf_set = taint_outcome.map_or(&empty, |o| &o.payload_conf);
        let payload_integ_set = taint_outcome.map_or(&empty, |o| &o.payload_integ);
        let taint_risk: u32 = match taint_outcome {
            Some(o) if o.quarantined => QUARANTINED_RISK,
            Some(o) if !o.principal_integ.is_empty() => 2,
            _ => 0,
        };
        let risk = deleg_outcome
            .map_or(0, |o| o.risk)
            .max(taint_risk)
            .max(if admin_quarantined {
                QUARANTINED_RISK
            } else {
                0
            });
        Some(AuditTaintInfo {
            conf: conf_set.iter().cloned().collect(),
            integ: integ_set.iter().cloned().collect(),
            conf_classes: project_label_classes(conf_set).into_iter().collect(),
            integ_classes: project_label_classes(integ_set).into_iter().collect(),
            payload_conf: payload_conf_set.iter().cloned().collect(),
            payload_integ: payload_integ_set.iter().cloned().collect(),
            payload_conf_classes: project_label_classes(payload_conf_set)
                .into_iter()
                .collect(),
            payload_integ_classes: project_label_classes(payload_integ_set)
                .into_iter()
                .collect(),
            risk,
        })
    } else {
        None
    };
    AuditDecisionContext {
        delegation,
        taints,
        roles: resolved_roles.effective_roles.clone(),
        resource_tags: res_tags.iter().cloned().collect(),
    }
}

fn apply_admin_quarantine(
    decision: &mut DecisionKind,
    determining_policies: &mut Vec<PolicyRuleInfo>,
    errors: &mut Vec<String>,
    reason: Option<&str>,
) {
    *decision = DecisionKind::Deny;
    if !determining_policies
        .iter()
        .any(|p| p.id == "agent_quarantined")
    {
        determining_policies.push(PolicyRuleInfo {
            id: "agent_quarantined".into(),
            revision: "builtin".into(),
        });
    }
    let msg = match reason {
        Some(r) if !r.is_empty() => format!("agent is quarantined: {r}"),
        _ => "agent is quarantined".to_string(),
    };
    if !errors.iter().any(|e| e == &msg) {
        errors.push(msg);
    }
}

fn dogwood_value_to_json(val: &Value) -> serde_json::Value {
    match val {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Int(n) => serde_json::Value::Number((*n).into()),
        Value::Decimal(s) => serde_json::Value::String(s.clone()),
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Entity { id, .. } => serde_json::Value::String(id.clone()),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(dogwood_value_to_json).collect())
        }
        Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), dogwood_value_to_json(v)))
                .collect(),
        ),
    }
}

fn extract_event_input_json(event: &Event) -> serde_json::Value {
    let key = ["input".to_string()];
    event
        .field_path(&key)
        .or_else(|| event.request_context_path(&key))
        .map(dogwood_value_to_json)
        .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()))
}

fn build_security_event(
    event: Event,
    attach_dbox: bool,
    direct_roles: &BTreeSet<String>,
    taint_outcome: Option<&TaintInspectOutcome>,
    deleg_outcome: Option<&DelegationEvalOutcome>,
    res_tags: Option<&BTreeSet<String>>,
    admin_quarantined: bool,
) -> Event {
    if !attach_dbox {
        return event;
    }
    let empty_tags = BTreeSet::new();
    let principal_conf = taint_outcome.map_or(&empty_tags, |o| &o.principal_conf);
    let principal_integ = taint_outcome.map_or(&empty_tags, |o| &o.principal_integ);
    let payload_conf = taint_outcome.map_or(&empty_tags, |o| &o.payload_conf);
    let payload_integ = taint_outcome.map_or(&empty_tags, |o| &o.payload_integ);
    let res_conf = taint_outcome.and_then(|o| o.resource_conf.as_ref());
    let res_integ = taint_outcome.and_then(|o| o.resource_integ.as_ref());
    let taint_risk: u32 = match taint_outcome {
        Some(o) if o.quarantined => QUARANTINED_RISK,
        Some(o) if !o.principal_integ.is_empty() => 2,
        _ => 0,
    };
    let admin_risk: u32 = if admin_quarantined {
        QUARANTINED_RISK
    } else {
        0
    };
    let combined_risk = deleg_outcome
        .map_or(0, |o| o.risk)
        .max(taint_risk)
        .max(admin_risk);
    let dbox_val = build_dbox_context_value(&DboxContextInput {
        delegation: deleg_outcome.and_then(|o| o.delegation_ctx.as_ref()),
        direct_roles,
        conf: principal_conf,
        integ: principal_integ,
        payload_conf,
        payload_integ,
        res_conf,
        res_integ,
        res_tags,
        transition: None,
        risk: i64::from(combined_risk),
    });
    event
        .into_builder()
        .request_context_field("dbox", dbox_val)
        .build()
}

#[allow(clippy::too_many_arguments)]
fn resolve_authorizer_decision(
    resp: &AuthorizerResponse,
    risk_rules: &HashSet<String>,
    deleg_hard_deny: bool,
    taint_hard_deny: bool,
    deleg_outcome: Option<&DelegationEvalOutcome>,
    taint_outcome: Option<&TaintInspectOutcome>,
    has_budget: bool,
    has_reservation: bool,
) -> (DecisionKind, Vec<PolicyRuleInfo>, Vec<String>, bool) {
    let mut determining_policies: Vec<_> = resp
        .diagnostics()
        .determining()
        .map(|rule| PolicyRuleInfo {
            id: rule.id().to_string(),
            revision: rule.revision().to_string(),
        })
        .collect();
    let mut errors: Vec<_> = resp
        .diagnostics()
        .errors()
        .map(ToString::to_string)
        .collect();
    let hit_risk_rule = resp.decision() == Decision::Deny
        && determining_policies
            .iter()
            .any(|rule| risk_rules.contains(&rule.id));

    let decision = if deleg_hard_deny {
        if let Some(o) = deleg_outcome
            && (resp.decision() == Decision::Allow || !o.chain_policies_ok || !o.clearance_ok)
        {
            determining_policies.push(PolicyRuleInfo {
                id: "delegation_enforcement".into(),
                revision: "builtin".into(),
            });
            if let Some(ref reason) = o.deny_reason {
                errors.push(reason.clone());
            }
        }
        DecisionKind::Deny
    } else if taint_hard_deny {
        if resp.decision() == Decision::Allow {
            determining_policies.push(PolicyRuleInfo {
                id: "task_ttl_quarantine".into(),
                revision: "builtin".into(),
            });
            let msg = if taint_outcome.is_some_and(|o| o.quarantined) {
                "task exceeded max_task_ttl and is quarantined"
            } else {
                "principal is quarantined"
            };
            errors.push(msg.into());
        }
        DecisionKind::Deny
    } else if has_budget && !has_reservation {
        determining_policies.push(PolicyRuleInfo {
            id: "egress_budget_reservation".into(),
            revision: "builtin".into(),
        });
        errors.push("group egress budget exceeded".into());
        DecisionKind::Deny
    } else if resp.decision() == Decision::Allow {
        DecisionKind::Allow
    } else {
        DecisionKind::Deny
    };

    (decision, determining_policies, errors, hit_risk_rule)
}

fn classify_security_open_error(err: String) -> PdpError {
    if err.contains("corrupt")
        || err.contains("unsupported persisted")
        || err.contains("cannot open sharded")
        || err.contains("missing non-empty")
    {
        PdpError::Storage(err)
    } else {
        PdpError::Policy(err)
    }
}

fn has_self_reported_dbox(event: &Event) -> bool {
    let key = ["dbox".to_string()];
    event.request_context_path(&key).is_some() || event.field_path(&key).is_some()
}

fn event_input_str<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event
        .field("input", key)
        .filter(|v| !v.is_null())
        .or_else(|| {
            event
                .request_context_path(&["input".to_string(), key.to_string()])
                .filter(|v| !v.is_null())
        }) {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn validate_a2a_sender(event: &Event, action: &str, agent_id: &str) -> Result<(), ApiError> {
    if !matches!(action, ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE) {
        return Ok(());
    }
    let logged_from = match event.field("input", "from_agent") {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    };
    let ctx_from =
        match event.request_context_path(&["input".to_string(), "from_agent".to_string()]) {
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        };
    for candidate in [logged_from, ctx_from].into_iter().flatten() {
        if candidate != agent_id {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                format!(
                    "{action} input.from_agent '{candidate}' does not match caller agent '{agent_id}'"
                ),
            ));
        }
    }
    if logged_from.is_none() && ctx_from.is_none() {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("{action} requires input.from_agent matching caller agent"),
        ));
    }
    Ok(())
}

fn collect_effective_task_ids(primary: &str, extra: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(1 + extra.len());
    if seen.insert(primary.to_string()) {
        out.push(primary.to_string());
    }
    for tid in extra {
        if seen.insert(tid.clone()) {
            out.push(tid.clone());
        }
    }
    out
}

fn merge_taint_outcomes(mut a: TaintInspectOutcome, b: TaintInspectOutcome) -> TaintInspectOutcome {
    a.principal_conf.extend(b.principal_conf);
    a.principal_integ.extend(b.principal_integ);
    a.payload_conf.extend(b.payload_conf);
    a.payload_integ.extend(b.payload_integ);
    a.resource_conf = match (a.resource_conf, b.resource_conf) {
        (Some(mut lhs), Some(rhs)) => {
            lhs.extend(rhs);
            Some(lhs)
        }
        (Some(lhs), None) => Some(lhs),
        (None, Some(rhs)) => Some(rhs),
        (None, None) => None,
    };
    a.resource_integ = match (a.resource_integ, b.resource_integ) {
        (Some(mut lhs), Some(rhs)) => {
            lhs.extend(rhs);
            Some(lhs)
        }
        (Some(lhs), None) => Some(lhs),
        (None, Some(rhs)) => Some(rhs),
        (None, None) => None,
    };
    a.quarantined = a.quarantined || b.quarantined;
    a.taint_version = a.taint_version.max(b.taint_version);
    a.newly_quarantined_agents
        .extend(b.newly_quarantined_agents);
    a
}

fn event_output_str_or_entity<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event
        .field("output", key)
        .filter(|v| !v.is_null())
        .or_else(|| {
            event
                .request_context_path(&["output".to_string(), key.to_string()])
                .filter(|v| !v.is_null())
        }) {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Entity { id, .. }) => Some(id.as_str()),
        _ => None,
    }
}

fn fs_completion_path(
    action: &str,
    event: &Event,
    envelope: Option<&RequestEnvelope>,
) -> Option<String> {
    if action == ACTION_FS_MOVE {
        envelope
            .and_then(|e| e.move_dst.as_deref())
            .or_else(|| event_input_str(event, "dst_path"))
            .or_else(|| event_input_str(event, "destination"))
            .or_else(|| event_input_str(event, "target_path"))
            .or_else(|| event_input_str(event, "path"))
            .and_then(normalize_fs_path)
    } else {
        event_input_str(event, "path").and_then(normalize_fs_path)
    }
}

fn fs_move_source_path(
    event: &Event,
    envelope: Option<&RequestEnvelope>,
) -> Option<String> {
    envelope
        .and_then(|e| e.move_src.as_deref())
        .or_else(|| event_input_str(event, "src_path"))
        .or_else(|| event_input_str(event, "source"))
        .or_else(|| event_input_str(event, "path"))
        .and_then(normalize_fs_path)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_taint_approver(
    caller_agent: Option<&str>,
    has_approval_token: bool,
) -> Result<(&str, Option<&str>), ApiError> {
    let submitter = caller_agent.map(str::trim).filter(|s| !s.is_empty());
    if has_approval_token {
        return Ok(("admin", submitter));
    }
    if let Some(agent) = submitter {
        return Ok((agent, Some(agent)));
    }
    Err(ApiError::new(
        error_code::DECLASSIFY_FORBIDDEN,
        "declassification/endorsement without release_approval requires an Agent Key identity",
    ))
}

fn validate_event_identity(
    event: &Event,
    bound: Option<&NodeIdentity>,
) -> Result<(String, ReservationKey), ApiError> {
    let identity = |field| {
        extract_entity_id(event, field)
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("event {field} must be non-empty"),
                )
            })
    };
    let agent = identity("principal")?;
    let group = identity("resource")?;
    if let Some(expected) = bound {
        let mismatched = |field: &str, scope| {
            event
                .field_path(&[field.into()])
                .is_some_and(|value| Some(value) != event.scope_attr(scope, &[]).as_ref())
        };
        if agent != expected.agent_id
            || group != expected.group_id
            || mismatched("callerPrincipal", "principal")
            || mismatched("callerResource", "resource")
        {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                "event identity does not match the bound node",
            ));
        }
    }
    let request = extract_request_id(event)
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| {
            ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "request_id must be non-empty",
            )
        })?;
    Ok((group, (agent, request)))
}

fn compile_and_shadow_validate(
    source: &str,
    schemas: &BoxSchemas,
    retention_ns: i64,
) -> Result<CompiledPolicy, ApiError> {
    // Step: parse + macro-expand against ServiceSchema.
    let parsed = ParsedPolicySet::parse(source, &schemas.service).map_err(map_parse_error)?;

    // Step: assign stable @id annotations; fall back to positional ids only on Missing.
    let (parsed, stable_ids) = match parsed.with_ids(IdSource::Annotation) {
        Ok(with_stable) => (with_stable, true),
        Err(DogwoodError::PolicyId(id_err)) if id_err.kind() == PolicyIdErrorKind::Missing => {
            let fallback =
                ParsedPolicySet::parse(source, &schemas.service).map_err(map_parse_error)?;
            (fallback, false)
        }
        Err(err) => {
            return Err(ApiError::with_details(
                error_code::POLICY_ID_ERROR,
                format!("policy id assignment failed: {err}"),
                vec![err.to_string()],
            ));
        }
    };

    let risk_indices: HashSet<usize> = parsed
        .policies()
        .filter(|policy| {
            policy.effect() == Effect::Forbid
                && policy
                    .expanded_source()
                    .lines()
                    .any(|line| line.trim_start().starts_with("@risk"))
        })
        .map(|policy| policy.index())
        .collect();

    // Step: lower against PolicySchema.
    let lowered = parsed.lower(&schemas.policy).map_err(|err| {
        ApiError::with_details(
            error_code::POLICY_LOWER_ERROR,
            format!("policy lowering failed: {err}"),
            vec![err.to_string()],
        )
    })?;

    // Step: schema-aware validation.
    let validation = Validator::new().validate(&lowered);
    if !validation.validation_passed() {
        let details: Vec<String> = validation
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(ApiError::with_details(
            error_code::POLICY_VALIDATION_ERROR,
            format!("policy validation failed with {} error(s)", details.len()),
            details,
        ));
    }

    let max_window_secs = max_temporal_window_secs(&lowered)?;
    if max_window_secs > 0
        && i128::from(max_window_secs).saturating_mul(i128::from(NANOS_PER_SEC))
            > i128::from(retention_ns)
    {
        return Err(ApiError::new(
            error_code::POLICY_RETENTION_TOO_SHORT,
            format!(
                "policy temporal window ({max_window_secs}s) exceeds server retention ({}s)",
                retention_secs(retention_ns)
            ),
        ));
    }

    // Step: shadow Authorizer build to verify engine compilation before touching live state.
    Authorizer::builder(lowered.clone())
        .temporal_engine(LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS))
        .partition_temporal()
        .mirror_rule(MirrorRule::Strict)
        .build()
        .map_err(|err| {
            ApiError::with_details(
                error_code::POLICY_ENGINE_REJECTED,
                format!("policy rejected by engine: {err}"),
                vec![err.to_string()],
            )
        })?;

    let mut rules = Vec::new();
    let mut risk_rules = HashSet::new();
    for (idx, policy_ref) in lowered.policy_refs().enumerate() {
        let id = policy_ref.id().to_string();
        if risk_indices.contains(&idx) {
            risk_rules.insert(id.clone());
        }
        rules.push(PolicyRuleInfo {
            id,
            revision: policy_ref.revision().to_string(),
        });
    }

    Ok(CompiledPolicy {
        lowered,
        stable_ids,
        rules,
        risk_rules,
    })
}

fn map_parse_error(err: DogwoodError) -> ApiError {
    let details = match &err {
        DogwoodError::Parse(errs) => errs.iter().map(ToString::to_string).collect(),
        _ => vec![err.to_string()],
    };
    ApiError::with_details(
        error_code::POLICY_PARSE_ERROR,
        format!("policy parse failed: {err}"),
        details,
    )
}

/// Fail-closed check whether `lowered` (compiled from `source`) carries any temporal leaf that
/// may apply to `fs:read` (its rule scope resolves to `fs:read`, including unconstrained and
/// group scopes) or that observes `fs:read` events in its condition (predicates, aggregates,
/// or opaque calls). When the compiled set exposes no temporal leaves but the comment- and
/// string-stripped source still carries temporal keywords, the policy is also treated as
/// sensitive.
fn policy_temporal_affects_fs_read(lowered: &LoweredPolicySet, source: &str) -> bool {
    let mut saw_temporal = false;
    for field in lowered
        .temporal_fields()
        .chain(lowered.nonrelativized_temporal_fields())
    {
        saw_temporal = true;
        if matches!(field.action, dogwood_language::ActionScope::Unconstrained)
            || field
                .target_actions
                .iter()
                .any(|action| action.id == ACTION_FS_READ)
        {
            return true;
        }
        let condition = format!("{:?}", field.condition.condition);
        if condition.contains(&format!("{ACTION_FS_READ:?}")) || condition.contains("Call(") {
            return true;
        }
    }
    !saw_temporal && source_mentions_temporal_keyword(source)
}

/// Strips line comments, block comments, and double-quoted string literals from Dogwood `source`.
fn strip_policy_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut code = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                code.push(' ');
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i += 2;
                code.push(' ');
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                code.push(' ');
            }
            b => {
                code.push(if b.is_ascii() { b as char } else { ' ' });
                i += 1;
            }
        }
    }
    code
}

/// Scans Dogwood `source` outside comments and string literals for temporal keywords.
fn source_mentions_temporal_keyword(source: &str) -> bool {
    const KEYWORDS: [&str; 6] = ["temporal", "formerly", "within", "previous", "since", "tp"];
    let code = strip_policy_comments_and_strings(source);
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| KEYWORDS.contains(&tok))
}

/// Inspects the lowered Cedar AST (`LoweredPolicySet::as_cedar()`) after Cedar's own parsing
/// and Unicode unescaping, conservatively returning `true` when any policy or template
/// references `context.dbox`, any dynamic context attribute (`direct_roles`, `conf*`, `integ*`,
/// `payload_*`, `res_*`, `provenance_clean`, `approval_verified`, `delegation`, `transition`,
/// `risk`), or `Box::Role` entity membership.
fn policy_references_dynamic_context(lowered: &LoweredPolicySet) -> bool {
    let cedar_set = lowered.as_cedar();
    for policy in cedar_set.policies() {
        let Ok(est_json) = policy.to_json() else {
            return true;
        };
        if cedar_est_references_dynamic_context(&est_json) {
            return true;
        }
    }
    for template in cedar_set.templates() {
        let Ok(est_json) = template.to_json() else {
            return true;
        };
        if cedar_est_references_dynamic_context(&est_json) {
            return true;
        }
    }
    false
}

/// Scopes dynamic-context inspection to policies or templates whose action constraint can match
/// `Box::Action::"fs:read"`, preserving Cedar EST Unicode-unescaped AST safety.
fn policy_fs_read_references_dynamic_context(lowered: &LoweredPolicySet) -> bool {
    let cedar_set = lowered.as_cedar();
    for policy in cedar_set.policies() {
        let Ok(est_json) = policy.to_json() else {
            return true;
        };
        if cedar_est_action_can_match_fs_read(&est_json)
            && cedar_est_references_dynamic_context(&est_json)
        {
            return true;
        }
    }
    for template in cedar_set.templates() {
        let Ok(est_json) = template.to_json() else {
            return true;
        };
        if cedar_est_action_can_match_fs_read(&est_json)
            && cedar_est_references_dynamic_context(&est_json)
        {
            return true;
        }
    }
    false
}

fn est_entity_is_fs_read(val: &serde_json::Value) -> Option<bool> {
    let obj = val.as_object()?;
    let inner = obj
        .get("__entity")
        .and_then(|v| v.as_object())
        .unwrap_or(obj);
    let ty = inner.get("type")?.as_str()?;
    let id = inner.get("id")?.as_str()?;
    if ty == "Box::Action" {
        Some(id == ACTION_FS_READ)
    } else {
        None
    }
}

fn cedar_est_action_can_match_fs_read(est: &serde_json::Value) -> bool {
    let Some(action) = est.get("action").and_then(|v| v.as_object()) else {
        return true;
    };
    match action.get("op").and_then(|v| v.as_str()) {
        Some("All") => true,
        Some("==") => action
            .get("entity")
            .and_then(est_entity_is_fs_read)
            .unwrap_or(true),
        Some("in") => {
            if let Some(entities) = action.get("entities").and_then(|v| v.as_array()) {
                for item in entities {
                    match est_entity_is_fs_read(item) {
                        Some(true) | None => return true,
                        Some(false) => {}
                    }
                }
                false
            } else if let Some(entity) = action.get("entity") {
                est_entity_is_fs_read(entity).unwrap_or(true)
            } else {
                true
            }
        }
        _ => true,
    }
}

fn is_dynamic_context_attr(attr: &str) -> bool {
    const DYNAMIC_ATTRS: [&str; 18] = [
        "dbox",
        "direct_roles",
        "conf",
        "integ",
        "conf_classes",
        "integ_classes",
        "payload_conf",
        "payload_integ",
        "payload_conf_classes",
        "payload_integ_classes",
        "res_conf",
        "res_integ",
        "res_tags",
        "provenance_clean",
        "approval_verified",
        "delegation",
        "transition",
        "risk",
    ];
    DYNAMIC_ATTRS.contains(&attr) || attr.starts_with("payload_") || attr.starts_with("res_")
}

fn cedar_est_references_dynamic_context(node: &serde_json::Value) -> bool {
    match node {
        serde_json::Value::Object(map) => {
            // GetAttr: { ".": { "left": ..., "attr": "<unescaped>" } }
            if let Some(serde_json::Value::Object(get_attr)) = map.get(".") {
                if get_attr
                    .get("attr")
                    .and_then(|v| v.as_str())
                    .is_some_and(is_dynamic_context_attr)
                {
                    return true;
                }
                if get_attr
                    .get("left")
                    .is_some_and(cedar_est_references_dynamic_context)
                {
                    return true;
                }
            }
            // HasAttr: { "has": { "left": ..., "attr": "<unescaped>" | ["<unescaped>", ...] } }
            if let Some(serde_json::Value::Object(has_attr)) = map.get("has") {
                match has_attr.get("attr") {
                    Some(serde_json::Value::String(s)) if is_dynamic_context_attr(s) => {
                        return true;
                    }
                    Some(serde_json::Value::Array(arr))
                        if arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .any(is_dynamic_context_attr) =>
                    {
                        return true;
                    }
                    _ => {}
                }
                if has_attr
                    .get("left")
                    .is_some_and(cedar_est_references_dynamic_context)
                {
                    return true;
                }
            }
            // Entity type reference in head constraints, `is`, or `__entity` literals: `Box::Role`
            if map
                .get("entity_type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t == "Box::Role" || t.ends_with("::Role"))
            {
                return true;
            }
            if let Some(serde_json::Value::Object(ent)) = map.get("__entity")
                && ent
                    .get("type")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t == "Box::Role" || t.ends_with("::Role"))
            {
                return true;
            }
            if let Some(serde_json::Value::Object(ent)) = map.get("entity")
                && ent
                    .get("type")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t == "Box::Role" || t.ends_with("::Role"))
            {
                return true;
            }
            // Do not treat literal string values (or annotations) as dynamic attribute references;
            // recurse into all child expressions/clauses/constraints.
            for (k, v) in map {
                if k == "annotations" || k == "Value" && v.is_string() {
                    continue;
                }
                if cedar_est_references_dynamic_context(v) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(arr) => arr.iter().any(cedar_est_references_dynamic_context),
        _ => false,
    }
}

fn synthesize_legacy_docs(
    source: &str,
    schemas: &BoxSchemas,
    retention_ns: i64,
    updated_at_ns: i64,
) -> Vec<PersistedPolicyDocument> {
    if source.is_empty() {
        return Vec::new();
    }
    let rules = compile_and_shadow_validate(source, schemas, retention_ns)
        .map(|c| c.rules)
        .unwrap_or_default();
    vec![PersistedPolicyDocument::from_legacy_single(
        source.to_string(),
        rules,
        updated_at_ns,
        None,
        None,
    )]
}

fn build_initial_policy_documents(
    initial: Vec<InitialPolicyDocument>,
    schemas: &BoxSchemas,
    retention_ns: i64,
    now_ns: i64,
) -> Result<(Vec<PersistedPolicyDocument>, String), PdpError> {
    let mut docs = Vec::with_capacity(initial.len());
    let mut seen_ids = BTreeSet::new();
    for item in initial {
        let id = validate_doc_id(&item.id).map_err(|err| PdpError::Policy(err.error.message))?;
        if !seen_ids.insert(id.clone()) {
            return Err(PdpError::Policy(format!(
                "duplicate policy document id `{id}`"
            )));
        }
        let doc_compiled =
            compile_and_shadow_validate(&item.source, schemas, retention_ns).map_err(|err| {
                PdpError::Policy(format!("document `{id}`: {}", err.error.message))
            })?;
        let policy_hash = dbox_proto::sha256_hex(item.source.as_bytes());
        docs.push(PersistedPolicyDocument {
            id,
            layer: item.layer,
            description: item.description.trim().to_string(),
            enabled: item.enabled,
            priority: item.priority,
            source: item.source,
            rule_count: doc_compiled.rules.len(),
            policy_hash,
            rules: doc_compiled.rules,
            version: 1,
            updated_at_ns: now_ns,
            author: None,
            comment: None,
            bindings: item.bindings,
        });
    }
    sort_policy_documents(&mut docs);
    let assembled = assemble_policy_documents(&docs);
    Ok((docs, assembled))
}

/// Extracts a string or entity-id `input.<key>` value from the logged or context bag.
fn event_input_str_or_entity<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event
        .field("input", key)
        .filter(|v| !v.is_null())
        .or_else(|| {
            event
                .request_context_path(&["input".to_string(), key.to_string()])
                .filter(|v| !v.is_null())
        }) {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Entity { id, .. }) => Some(id.as_str()),
        _ => None,
    }
}

/// Raw-request precondition for `ro_runtime_cacheable`, evaluated before lexical path
/// canonicalization: `fs:read` with a `read_content`/`enumerate` operation whose every raw
/// `input.path` occurrence (logged and context) is already canonical, absolute, free of `.`/`..`
/// segments, and covered by `config`, with no other filesystem path field present.
fn ro_runtime_request_candidate(
    config: &RoRuntimeCacheConfig,
    action: &str,
    event: &Event,
) -> bool {
    if action != ACTION_FS_READ || config.prefixes.is_empty() {
        return false;
    }
    if !matches!(
        event_input_str_or_entity(event, "operation"),
        Some("read_content" | "enumerate")
    ) {
        return false;
    }
    for field in ["dst_path", "target_path", "src_path", "destination"] {
        if event.field("input", field).is_some_and(|v| !v.is_null())
            || event
                .request_context_path(&["input".to_string(), field.to_string()])
                .is_some_and(|v| !v.is_null())
        {
            return false;
        }
    }
    let ctx_key = ["input".to_string(), "path".to_string()];
    let raw_paths = [
        event.field("input", "path"),
        event.request_context_path(&ctx_key),
    ];
    let mut seen = false;
    for raw in raw_paths.into_iter().flatten() {
        if raw.is_null() {
            continue;
        }
        let Value::String(path) = raw else {
            return false;
        };
        if path.split('/').any(|seg| seg == "..")
            || normalize_fs_path(path).as_deref() != Some(path.as_str())
            || !config.covers(path)
        {
            return false;
        }
        seen = true;
    }
    seen
}

fn max_temporal_window_secs(lowered: &LoweredPolicySet) -> Result<i64, ApiError> {
    lowered
        .nonrelativized_temporal_fields()
        .try_fold(0_i64, |max, field| {
            Ok(max.max(condition_window_secs(&field.condition.condition, 0)?))
        })
}

fn condition_window_secs(condition: &Condition, depth: usize) -> Result<i64, ApiError> {
    if depth >= MAX_TEMPORAL_AST_DEPTH {
        return Ok(i64::MAX);
    }
    let next = depth + 1;
    Ok(match &condition.kind {
        ConditionKind::And { left, right } | ConditionKind::Or { left, right } => {
            condition_window_secs(left, next)?.max(condition_window_secs(right, next)?)
        }
        ConditionKind::Not { inner } | ConditionKind::Exists { body: inner, .. } => {
            condition_window_secs(inner, next)?
        }
        ConditionKind::Formerly { within, body } | ConditionKind::Previous { within, body } => {
            within_secs(within)?.saturating_add(condition_window_secs(body, next)?)
        }
        ConditionKind::Since {
            left,
            within,
            right,
        } => {
            let child_max =
                condition_window_secs(left, next)?.max(condition_window_secs(right, next)?);
            within_secs(within)?.saturating_add(child_max)
        }
        ConditionKind::Comparison { left, right, .. } => {
            term_window_secs(left, next)?.max(term_window_secs(right, next)?)
        }
        _ => 0,
    })
}

fn term_window_secs(term: &Term, depth: usize) -> Result<i64, ApiError> {
    if depth >= MAX_TEMPORAL_AST_DEPTH {
        return Ok(i64::MAX);
    }
    let next = depth + 1;
    match term {
        Term::Agg(agg) => match &agg.kind {
            AggExprKind::Sum { body, .. } | AggExprKind::Count { body, .. } => {
                condition_window_secs(body, next)
            }
            _ => Ok(0),
        },
        Term::Arith { left, right, .. } => {
            Ok(term_window_secs(left, next)?.max(term_window_secs(right, next)?))
        }
        _ => Ok(0),
    }
}

fn within_secs(within: &WithinSpec) -> Result<i64, ApiError> {
    match within {
        WithinSpec::Concrete(interval) => Ok(interval.seconds().max(0)),
        WithinSpec::ParamRef(name) => Err(ApiError::new(
            error_code::POLICY_VALIDATION_ERROR,
            format!("unresolved temporal window parameter ?{name}"),
        )),
    }
}

fn now_ns() -> i64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    i64::try_from(nanos).unwrap_or(i64::MAX)
}

fn retention_secs(retention_ns: i64) -> u64 {
    u64::try_from(retention_ns.max(0) / NANOS_PER_SEC).unwrap_or(0)
}

#[cfg(test)]
#[path = "ro_runtime_tests.rs"]
mod ro_runtime_tests;

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::test_helpers::{fs_read_event_json, shell_exec_event_json};
    use dbox_proto::{
        ACTION_FS_READ, ACTION_NET_CONNECT, FS_READ_OPERATION_TYPE, build_event, entity_value,
        event_to_json,
    };
    use dogwood_language::dummy_span;
    use dogwood_language::temporal_ast::{Interval, TimeUnit};

    const RISK: &str = include_str!("../../../examples/cross_agent_risk.dw");

    #[test]
    fn compile_pipeline_validates_ids_schema_and_retention_limit() {
        let schemas = load_box_schemas().expect("schemas should load");

        let ok_annotated = compile_and_shadow_validate(
            r#"
            @id("allow_exec")
            permit (principal, action == Box::Action::"shell:exec", resource);
            "#,
            &schemas,
            3_600 * NANOS_PER_SEC,
        )
        .expect("valid annotated policy");
        assert!(ok_annotated.stable_ids);
        assert_eq!(ok_annotated.rules.len(), 1);
        assert_eq!(ok_annotated.rules[0].id, "allow_exec");

        let ok_positional = compile_and_shadow_validate(
            r#"
            permit (principal, action == Box::Action::"shell:exec", resource);
            "#,
            &schemas,
            3_600 * NANOS_PER_SEC,
        )
        .expect("unannotated policy falls back to positional ids");
        assert!(!ok_positional.stable_ids);
        assert_eq!(ok_positional.rules.len(), 1);

        let parse_err = compile_and_shadow_validate("permit (broken", &schemas, 60 * NANOS_PER_SEC)
            .expect_err("syntax error must fail");
        assert_eq!(parse_err.error.code, error_code::POLICY_PARSE_ERROR);

        let dup_id_err = compile_and_shadow_validate(
            r#"
            @id("dup")
            permit (principal, action == Box::Action::"shell:exec", resource);
            @id("dup")
            permit (principal, action == Box::Action::"fs:read", resource);
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect_err("duplicate @id must fail");
        assert_eq!(dup_id_err.error.code, error_code::POLICY_ID_ERROR);

        let validation_err = compile_and_shadow_validate(
            r#"
            @id("bad_attr")
            permit (principal, action == Box::Action::"shell:exec", resource)
            when { context.input.nonexistent == "x" };
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect_err("unknown attribute must fail validation");
        assert_eq!(
            validation_err.error.code,
            error_code::POLICY_VALIDATION_ERROR
        );
        assert!(!validation_err.error.details.is_empty());

        let long_window = compile_and_shadow_validate(
            r#"
            @id("long_window")
            forbid (principal, action == Box::Action::"shell:exec", resource)
            when temporal {
                formerly within 120s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
            };
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect_err("long windows must fail");
        assert_eq!(
            long_window.error.code,
            error_code::POLICY_RETENTION_TOO_SHORT
        );
        assert_eq!(long_window.status_code(), 400);
        let unresolved = within_secs(&WithinSpec::ParamRef("window".into())).unwrap_err();
        assert_eq!(unresolved.error.code, error_code::POLICY_VALIDATION_ERROR);
        assert!(unresolved.error.message.contains("?window"));
    }

    #[test]
    fn nested_temporal_windows_accumulate_and_guard_depth() {
        let schemas = load_box_schemas().expect("schemas should load");

        let serial_nested = compile_and_shadow_validate(
            r#"
            @id("nested_formerly")
            forbid (principal, action == Box::Action::"shell:exec", resource)
            when temporal {
                formerly within 40s (formerly within 40s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" })
            };
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect_err("serial windows are cumulative");
        assert!(serial_nested.error.message.contains("80s"));

        compile_and_shadow_validate(
            r#"
            @id("parallel_and")
            forbid (principal, action == Box::Action::"shell:exec", resource)
            when temporal {
                formerly within 40s Box::Action::"fs:read"::request{ input.path: "~/a" } &&
                formerly within 40s Box::Action::"fs:read"::request{ input.path: "~/b" }
            };
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect("parallel conjunction takes max window");

        let nested_since = compile_and_shadow_validate(
            r#"
            @id("nested_since")
            forbid (principal, action == Box::Action::"shell:exec", resource)
            when temporal {
                !Box::Action::"fs:read"::request{ input.path: "~/reset" }
                since within 30s (formerly within 40s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" })
            };
            "#,
            &schemas,
            60 * NANOS_PER_SEC,
        )
        .expect_err("nested since accumulates outer and inner windows");
        assert!(nested_since.error.message.contains("70s"));

        // Build a 200-level nested AST to verify the recursion depth guard prevents stack overflow.
        let mut deep = Condition {
            span: dummy_span(),
            kind: ConditionKind::Tp {
                var: dogwood_language::temporal_ast::BinderSlot::Name("t".to_string()),
            },
        };
        for _ in 0..200 {
            deep = Condition {
                span: dummy_span(),
                kind: ConditionKind::Formerly {
                    within: WithinSpec::Concrete(Interval {
                        amount: 1,
                        unit: TimeUnit::Seconds,
                    }),
                    body: Box::new(deep),
                },
            };
        }
        assert_eq!(condition_window_secs(&deep, 0).unwrap(), i64::MAX);
    }

    #[test]
    fn rejects_empty_and_whitespace_agent_or_group_before_persisting() {
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let service = PdpService::open(PdpConfig {
            db_path: None,
            initial_policy: Some(policy.to_string()),
            override_policy: false,
            egress_budget: None,
            retention: RetentionConfig::default(),
        })
        .expect("open ephemeral PDP");

        let make_raw_event = |agent_id: &str, group_id: &str, kind: &str| {
            let identity = NodeIdentity {
                agent_id: agent_id.to_string(),
                group_id: group_id.to_string(),
            };
            let ev = build_event(
                &identity,
                ACTION_FS_READ,
                kind,
                "req-invalid",
                &[
                    ("path", Value::String("~/proj/a".to_string())),
                    (
                        "operation",
                        entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                    ),
                ],
                None,
            );
            event_to_json(&ev)
        };

        for (agent_id, group_id) in [
            ("", "group-1"),
            ("   \t ", "group-1"),
            ("agent-a", ""),
            ("agent-a", " \n "),
        ] {
            let decide_err = service
                .decide(DecideRequest::new(make_raw_event(
                    agent_id,
                    group_id,
                    KIND_REQUEST,
                )))
                .expect_err("blank identity must fail decide");
            assert_eq!(decide_err.error.code, error_code::INVALID_EVENT_PAYLOAD);

            let record_err = service
                .record(RecordRequest::new(make_raw_event(
                    agent_id, group_id, KIND_ERROR,
                )))
                .expect_err("blank identity must fail record");
            assert_eq!(record_err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }

        assert_eq!(service.batch_log.log.next_offset(), 0);
        assert_eq!(service.health().1.retained_events, 0);
    }

    #[test]
    fn open_drains_expired_batches_and_preserves_the_high_water_mark() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = PdpConfig {
            db_path: Some(dir.path().join("expired.redb")),
            ..Default::default()
        };
        let service = PdpService::open(config.clone()).unwrap();
        for i in 0..3 {
            service
                .decide(read_request("g", &i.to_string(), "~/file"))
                .unwrap();
        }
        let high_water = service.high_water();
        drop(service);
        std::thread::sleep(Duration::from_millis(2));
        config.retention.retention_ns = 1;
        config.retention.prune_batch = 1;
        let service = PdpService::open(config.clone()).unwrap();
        assert_eq!(service.batch_log.log.base_offset(), 3);
        assert_eq!(service.health().1.retained_events, 0);
        drop(service);
        assert_eq!(PdpService::open(config).unwrap().high_water(), high_water);
    }

    #[test]
    fn expired_events_are_hidden_from_query_events_and_health() {
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let service = PdpService::open(PdpConfig {
            db_path: None,
            initial_policy: Some(policy.to_string()),
            override_policy: false,
            egress_budget: None,
            retention: RetentionConfig {
                retention_ns: 20_000_000, // 20 ms
                ..RetentionConfig::default()
            },
        })
        .expect("open ephemeral PDP");

        service
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "group-1",
                KIND_REQUEST,
                "req-1",
                "~/secret",
            )))
            .expect("decide succeeds");
        std::thread::sleep(Duration::from_millis(50));

        let queried = service
            .query_events(EventsQuery::default())
            .expect("query_events succeeds");
        assert!(queried.events.is_empty());
        assert_eq!(queried.total_retained, 0);
        assert_eq!(service.batch_log.log.base_offset(), 1);

        service
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "group-1",
                KIND_REQUEST,
                "req-2",
                "~/secret",
            )))
            .expect("second decide succeeds");
        std::thread::sleep(Duration::from_millis(50));

        let (is_ok, health) = service.health();
        assert!(is_ok);
        assert_eq!(health.retained_events, 0);
        assert_eq!(service.batch_log.log.base_offset(), 2);
        assert!(read(&service.shards).is_empty());
    }

    #[test]
    fn health_reaps_idle_shards_only_after_holders_and_policy_updates_finish() {
        let service = PdpService::open(PdpConfig::default()).unwrap();
        service.decide(read_request("g", "id", "~/file")).unwrap();
        let held = service.selected(Some("g"));
        service
            .last_ts_ns
            .fetch_add(service.retention.retention_ns + 1, Ordering::Relaxed);
        assert_eq!(service.health().1.retained_events, 0);
        assert!(read(&service.shards).contains_key("g"));
        drop(held);
        let update = lock(&service.update_lock);
        service.health();
        assert!(read(&service.shards).contains_key("g"));
        drop(update);
        service.health();
        assert!(read(&service.shards).is_empty());
    }

    #[test]
    fn put_policies_reports_last_replayed_for_temporal_static_and_empty_policies() {
        let static_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_exec")
permit (principal, action == Box::Action::"shell:exec", resource);
"#;
        let temporal_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("forbid_exec_after_env")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#;

        let service = PdpService::open(PdpConfig {
            db_path: None,
            initial_policy: Some(static_policy.to_string()),
            override_policy: false,
            egress_budget: None,
            retention: RetentionConfig::default(),
        })
        .expect("ephemeral PDP service should open");

        let read_req = service
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "group-1",
                KIND_REQUEST,
                "req-1",
                "~/proj/.env",
            )))
            .expect("fs:read decide should succeed");
        assert_eq!(read_req.decision, DecisionKind::Allow);

        let read_resp = service
            .record(RecordRequest::new(fs_read_event_json(
                "agent-a",
                "group-1",
                KIND_RESPONSE,
                "req-1",
                "~/proj/.env",
            )))
            .expect("fs:read record should succeed");
        assert!(read_resp.recorded);
        assert_eq!(service.health().1.retained_events, 2);

        // 1. Hot-update to a policy with a temporal rule.
        let temporal_resp = service
            .put_policies(temporal_policy.to_string())
            .expect("temporal policy update should succeed");
        assert_eq!(temporal_resp.replayed_events, 2);
        assert_eq!(
            temporal_resp.replayed_events,
            service.health().1.retained_events
        );

        // Record a 3rd event (denied retrospectively by the temporal rule) so the retained count changes.
        let denied_exec = service
            .decide(DecideRequest::new(shell_exec_event_json(
                "agent-b", "group-1", "req-2",
            )))
            .expect("shell:exec decide should succeed");
        assert_eq!(denied_exec.decision, DecisionKind::Deny);
        assert_eq!(service.health().1.retained_events, 3);

        // Static policies still replay all retained events.
        let static_resp = service
            .put_policies(static_policy.to_string())
            .expect("static policy update should succeed");
        assert_eq!(static_resp.replayed_events, 3);
        assert_eq!(
            static_resp.replayed_events,
            service.health().1.retained_events
        );

        // Record a 4th event so the retained count changes again before testing empty policy.
        let allowed_exec = service
            .decide(DecideRequest::new(shell_exec_event_json(
                "agent-b", "group-1", "req-3",
            )))
            .expect("shell:exec decide under static policy should succeed");
        assert_eq!(allowed_exec.decision, DecisionKind::Allow);
        assert_eq!(service.health().1.retained_events, 4);

        // Empty policies follow the same replay path.
        let empty_resp = service
            .put_policies(String::new())
            .expect("empty policy update should succeed");
        assert_eq!(empty_resp.replayed_events, 4);
        assert_eq!(
            empty_resp.replayed_events,
            service.health().1.retained_events
        );

        // Expire all retained events past the retention window and hot-update to an empty policy:
        // must drop from stale 4 to 0.
        service
            .last_ts_ns
            .fetch_add(service.retention.retention_ns + 1, Ordering::Relaxed);
        let expired_empty_resp = service
            .put_policies(String::new())
            .expect("empty policy update after expiry should succeed");
        assert_eq!(service.health().1.retained_events, 0);
        assert_eq!(expired_empty_resp.replayed_events, 0);
    }

    fn read_request(group: &str, id: &str, path: &str) -> DecideRequest {
        DecideRequest::new(fs_read_event_json("a", group, KIND_REQUEST, id, path))
    }

    fn assert_frozen(service: &PdpService, group: &str) {
        let result = service
            .decide(DecideRequest::new(shell_exec_event_json(
                "b", group, "exec",
            )))
            .unwrap();
        assert_eq!(result.decision, DecisionKind::Deny);
        assert!(
            result
                .determining_policies
                .iter()
                .any(|rule| rule.id == "cross_agent_risk")
        );
    }

    #[test]
    fn group_caps_preserve_live_risk_on_reload_and_restart() {
        for (events, bytes) in [(3, usize::MAX), (100, 8192)] {
            let dir = tempfile::tempdir().unwrap();
            let config = PdpConfig {
                db_path: Some(dir.path().join("risk.redb")),
                initial_policy: Some(RISK.into()),
                retention: RetentionConfig {
                    max_retained_events: events,
                    max_retained_bytes: bytes,
                    ..Default::default()
                },
                ..Default::default()
            };
            let service = PdpService::open(config.clone()).unwrap();
            service
                .decide(read_request("group-a", "risk", "~/proj/.env"))
                .unwrap();
            let flood_path = format!("/{}", "x".repeat(999));
            let flood = read_request("group-b", "flood", &flood_path);
            let mut count = 0;
            let error = loop {
                match service.decide(flood.clone()) {
                    Ok(_) => count += 1,
                    Err(err) => break err,
                }
                assert!(count <= 3);
            };
            assert!(count > 0);
            assert_eq!(error.status_code(), 429);
            assert_eq!(error.error.code, error_code::GROUP_CAPACITY_EXCEEDED);
            assert_eq!(service.batch_log.log.next_offset(), count + 1);
            assert_eq!(
                service.put_policies(RISK.into()).unwrap().replayed_events as u64,
                count + 1
            );
            assert_frozen(&service, "group-a");
            drop(service);
            let reopened = PdpService::open(config).unwrap();
            assert_frozen(&reopened, "group-a");
            assert_eq!(reopened.decide(flood).unwrap_err().status_code(), 429);
        }
    }

    #[test]
    fn startup_and_update_reject_invalid_config_and_long_windows() {
        assert!(
            matches!(PdpService::open(PdpConfig { override_policy: true, ..Default::default() }),
            Err(PdpError::Policy(reason)) if reason.contains("requires initial_policy"))
        );
        for budget in [
            EgressBudgetConfig::new(1, 0),
            EgressBudgetConfig::new(1, 3601),
            EgressBudgetConfig {
                reservation_ttl_ns: 3601 * NANOS_PER_SEC,
                ..EgressBudgetConfig::new(1, 10)
            },
            EgressBudgetConfig {
                reservation_ttl_ns: 0,
                ..EgressBudgetConfig::new(1, 10)
            },
        ] {
            assert!(matches!(
                PdpService::open(PdpConfig {
                    egress_budget: Some(budget),
                    ..Default::default()
                }),
                Err(PdpError::Policy(_))
            ));
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = PdpConfig {
            db_path: Some(dir.path().join("policies.redb")),
            retention: RetentionConfig {
                retention_ns: 60 * NANOS_PER_SEC - 1,
                ..Default::default()
            },
            initial_policy: Some(RISK.into()),
            ..Default::default()
        };
        assert!(matches!(
            PdpService::open(config.clone()),
            Err(PdpError::Policy(_))
        ));
        config.retention.retention_ns += 1;
        let service = PdpService::open(config.clone()).unwrap();
        let before = service.get_policies();
        let err = service
            .put_policies(RISK.replace("60s", "61s"))
            .unwrap_err();
        assert_eq!(err.error.code, error_code::POLICY_RETENTION_TOO_SHORT);
        assert_eq!(before, service.get_policies());
        drop(service);
        config.initial_policy = None;
        config.retention.retention_ns -= 1;
        assert!(matches!(PdpService::open(config), Err(PdpError::Policy(_))));
    }

    #[test]
    fn binding_checks_scope_and_logged_mirrors_before_writing() {
        let service = PdpService::open(PdpConfig::default()).unwrap();
        let bound = NodeIdentity::new("a", "g");
        for (agent, group, mirror) in [
            ("b", "g", None),
            ("a", "h", None),
            ("a", "g", Some("callerPrincipal")),
            ("a", "g", Some("callerResource")),
        ] {
            let raw = |kind| {
                let mut event = fs_read_event_json(agent, group, kind, "id", "~/file");
                if let Some(field) = mirror {
                    let forged = if field == "callerPrincipal" {
                        entity_value("Box::Agent", "b")
                    } else {
                        entity_value("Box::Resource", "h")
                    };
                    let mirrored = Event::builder("fs:read", kind)
                        .principal_for("Box::Agent", agent)
                        .resource_for("Box::Resource", group)
                        .logged_field(field, forged)
                        .build();
                    event = event_to_json(&mirrored);
                }
                event
            };
            let decide = service
                .decide_as(DecideRequest::new(raw(KIND_REQUEST)), Some(&bound))
                .unwrap_err();
            let record = service
                .record_as(RecordRequest::new(raw(KIND_RESPONSE)), Some(&bound))
                .unwrap_err();
            for err in [decide, record] {
                assert_eq!(err.error.code, error_code::FORBIDDEN);
                assert_eq!(err.status_code(), 403);
            }
        }
        assert_eq!(service.batch_log.log.next_offset(), 0);
        assert!(read(&service.shards).is_empty());
    }

    fn http_event(id: &str, kind: &str, bytes: i64) -> serde_json::Value {
        agent_http_event("a", id, kind, bytes)
    }

    fn agent_http_event(agent: &str, id: &str, kind: &str, bytes: i64) -> serde_json::Value {
        event_to_json(&build_event(
            &NodeIdentity::new(agent, "g"),
            ACTION_HTTP_REQUEST,
            kind,
            id,
            &[
                ("host", Value::String("example.org".into())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".into())),
                ("path", Value::String("/".into())),
                ("body_bytes", Value::Int(bytes)),
                ("intercepted", Value::Bool(true)),
            ],
            Some(&[("status", Value::Int(200))]),
        ))
    }

    fn offer(service: &PdpService, id: &str, bytes: i64) -> DecideResponse {
        service
            .decide(DecideRequest::new(http_event(id, KIND_REQUEST, bytes)))
            .unwrap()
    }

    fn budget_config(budget: EgressBudgetConfig) -> PdpConfig {
        PdpConfig {
            initial_policy: Some(
                r#"permit (principal, action == Box::Action::"http:request", resource);"#.into(),
            ),
            egress_budget: Some(budget),
            ..Default::default()
        }
    }

    fn concurrent_offers(service: &PdpService, bytes: i64) -> [DecideResponse; 2] {
        let barrier = Barrier::new(2);
        let mut results = thread::scope(|scope| {
            let barrier = &barrier;
            ["one", "two"]
                .map(|id| {
                    scope.spawn(move || {
                        barrier.wait();
                        offer(service, id, bytes)
                    })
                })
                .map(|handle| handle.join().unwrap())
        });
        if results[0].decision == DecisionKind::Deny {
            results.swap(0, 1);
        }
        results
    }

    #[test]
    fn reservations_settle_once_and_completed_bytes_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("budget.redb")),
            ..budget_config(EgressBudgetConfig::new(10, 60))
        };
        let service = PdpService::open(config.clone()).unwrap();
        let [allowed, denied] = concurrent_offers(&service, 7);
        assert_eq!(allowed.decision, DecisionKind::Allow);
        assert_eq!(denied.decision, DecisionKind::Deny);
        assert!(
            denied
                .determining_policies
                .iter()
                .any(|rule| rule.id == "egress_budget_reservation")
        );
        assert!(!denied.errors.is_empty());
        drop(service);

        let service = PdpService::open(config.clone()).unwrap();
        assert_eq!(offer(&service, "retry", 7).decision, DecisionKind::Deny);
        let response = RecordRequest::new(http_event(&allowed.request_id, KIND_RESPONSE, 3));
        let first = service.record(response.clone()).unwrap();
        assert_eq!(service.record(response.clone()).unwrap(), first);
        assert_eq!(service.batch_log.log.next_offset(), 4);
        drop(service);

        let service = PdpService::open(config.clone()).unwrap();
        assert_eq!(service.record(response).unwrap(), first);
        assert_eq!(offer(&service, "too-big", 8).decision, DecisionKind::Deny);
        assert_eq!(offer(&service, "three", 7).decision, DecisionKind::Allow);
        assert_eq!(offer(&service, "four", 1).decision, DecisionKind::Deny);
        service
            .record(RecordRequest::new(http_event("three", KIND_ERROR, 7)))
            .unwrap();
        assert_eq!(offer(&service, "five", 7).decision, DecisionKind::Allow);
        drop(service);

        let service = PdpService::open(config).unwrap();
        assert_eq!(service.batch_log.log.next_offset(), 9);
        assert_eq!(offer(&service, "six", 0).decision, DecisionKind::Deny);
    }

    #[test]
    fn reservation_write_failure_rolls_back_and_stale_snapshots_settle_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("fail.redb")),
            ..budget_config(EgressBudgetConfig::new(10, 60))
        };
        let service = PdpService::open(config.clone()).unwrap();
        service
            .batch_log
            .fail_next_meta
            .store(true, Ordering::Relaxed);
        let err = service
            .decide(DecideRequest::new(http_event("retry", KIND_REQUEST, 7)))
            .unwrap_err();
        assert_eq!(err.status_code(), 503);
        assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);
        let retry_dec = offer(&service, "retry", 7);
        assert_eq!(retry_dec.decision, DecisionKind::Allow);
        let failed_dec = offer(&service, "failed", 3);
        assert_eq!(failed_dec.decision, DecisionKind::Allow);
        for (id, kind) in [("retry", KIND_RESPONSE), ("failed", KIND_ERROR)] {
            service
                .batch_log
                .fail_next_meta
                .store(true, Ordering::Relaxed);
            // single-txn record settlement fails atomically with 503 on metadata failure
            // instead of silently swallowing the error, and retry commits cleanly in 1 txn.
            let err = service
                .record(RecordRequest::new(http_event(id, kind, 3)))
                .unwrap_err();
            assert_eq!(err.status_code(), 503);
            assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);
            service
                .record(RecordRequest::new(http_event(id, kind, 3)))
                .unwrap();
        }
        // Also simulate a stale persisted reservation snapshot left behind before restart and
        // confirm recovery settles it against the committed outcomes.
        let stale_bytes = serde_json::to_vec(&vec![
            PersistedReservation {
                agent_id: "a".into(),
                request_id: "retry".into(),
                ts_ns: retry_dec.ts_ns,
                bytes: 7,
                task_ids: Vec::new(),
            },
            PersistedReservation {
                agent_id: "a".into(),
                request_id: "failed".into(),
                ts_ns: failed_dec.ts_ns,
                bytes: 3,
                task_ids: Vec::new(),
            },
        ])
        .unwrap();
        service
            .batch_log
            .set_meta(reservation_key("g"), stale_bytes)
            .unwrap();
        drop(service);
        let service = PdpService::open(config).unwrap();
        assert_eq!(offer(&service, "too-big", 8).decision, DecisionKind::Deny);
        assert_eq!(offer(&service, "fits", 7).decision, DecisionKind::Allow);
    }

    #[test]
    fn recovery_ignores_older_outcomes_and_expires_at_the_log_high_water_mark() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("ttl.redb")),
            ..budget_config(EgressBudgetConfig::new(10, 60))
        };
        let service = PdpService::open(config.clone()).unwrap();
        assert_eq!(offer(&service, "id", 7).decision, DecisionKind::Allow);
        let err_rec = service
            .record(RecordRequest::new(http_event("id", KIND_ERROR, 7)))
            .unwrap();
        // reusing a completed `request_id` online is rejected within the retention window.
        let reuse_err = service
            .decide(DecideRequest::new(http_event("id", KIND_REQUEST, 7)))
            .expect_err("reusing completed request_id must fail");
        assert_eq!(reuse_err.error.code, error_code::INVALID_EVENT_PAYLOAD);

        // Simulate a legacy pre- persisted reservation for `"id"` stamped AFTER the older
        // `KIND_ERROR` outcome to verify `GroupEgressBudget::restore` still ignores older outcomes
        // and expires reservations at the persisted log high-water mark.
        let newer_ts = err_rec.ts_ns.saturating_add(1);
        let persisted = serde_json::to_vec(&vec![PersistedReservation {
            agent_id: "a".into(),
            request_id: "id".into(),
            ts_ns: newer_ts,
            bytes: 7,
            task_ids: Vec::new(),
        }])
        .unwrap();
        service
            .batch_log
            .set_meta(reservation_key("g"), persisted)
            .unwrap();
        drop(service);

        let service = PdpService::open(config.clone()).unwrap();
        assert_eq!(offer(&service, "other", 7).decision, DecisionKind::Deny);
        service
            .last_ts_ns
            .fetch_add(61 * NANOS_PER_SEC, Ordering::Relaxed);
        service
            .decide(read_request("g", "later", "~/file"))
            .unwrap();
        drop(service);

        let service = PdpService::open(config).unwrap();
        let shards = service.selected(Some("g"));
        assert!(lock(&shards[0]).egress_budget.in_flight.is_empty());
        assert_eq!(offer(&service, "id-fresh", 7).decision, DecisionKind::Allow);
    }

    #[test]
    fn empty_requests_respect_exhaustion_and_concurrent_header_reservations() {
        let open = |budget| PdpService::open(budget_config(budget)).unwrap();
        let zero = open(EgressBudgetConfig::new(0, 60));
        assert_eq!(offer(&zero, "empty", 0).decision, DecisionKind::Deny);
        let full = open(EgressBudgetConfig::new(10, 60));
        assert_eq!(offer(&full, "full", 10).decision, DecisionKind::Allow);
        assert_eq!(offer(&full, "empty", 0).decision, DecisionKind::Deny);
        let service = open(EgressBudgetConfig::new(299, 60).with_header_overhead(150));
        let [allowed, denied] = concurrent_offers(&service, 0);
        assert_eq!(allowed.decision, DecisionKind::Allow);
        assert_eq!(denied.decision, DecisionKind::Deny);
        assert_eq!(
            lock(&service.selected(Some("g"))[0])
                .egress_budget
                .reserved_bytes,
            150
        );
    }

    #[test]
    fn active_request_ids_are_unique_per_agent_and_duplicates_do_not_append() {
        let service = PdpService::open(budget_config(EgressBudgetConfig::new(10, 60))).unwrap();
        assert_eq!(offer(&service, "shared", 7).decision, DecisionKind::Allow);
        let err = service
            .decide(DecideRequest::new(http_event("shared", KIND_REQUEST, 0)))
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        assert_eq!(service.batch_log.log.next_offset(), 1);
        let other = service
            .decide(DecideRequest::new(agent_http_event(
                "b",
                "shared",
                KIND_REQUEST,
                3,
            )))
            .unwrap();
        assert_eq!(other.decision, DecisionKind::Allow);
        assert_eq!(offer(&service, "extra", 1).decision, DecisionKind::Deny);
        service
            .record(RecordRequest::new(agent_http_event(
                "b", "shared", KIND_ERROR, 3,
            )))
            .unwrap();
        assert_eq!(offer(&service, "large", 4).decision, DecisionKind::Deny);
        assert_eq!(offer(&service, "small", 3).decision, DecisionKind::Allow);
    }

    #[test]
    fn invalid_request_ids_and_body_sizes_fail_before_sharding() {
        let service = PdpService::open(budget_config(EgressBudgetConfig::new(10, 60))).unwrap();
        for kind in [KIND_REQUEST, KIND_RESPONSE] {
            let mut missing_id = http_event("id", kind, 1);
            missing_id["logged"]
                .as_object_mut()
                .unwrap()
                .remove("requestId");
            let mut missing_size = http_event("id", kind, 1);
            missing_size["logged"]["input"][1]
                .as_object_mut()
                .unwrap()
                .remove("body_bytes");
            let mut wrong_type = http_event("id", kind, 1);
            wrong_type["logged"]["input"][1]["body_bytes"] = serde_json::json!(["s", "1"]);
            for event in [
                missing_id,
                http_event("", kind, 1),
                http_event("  ", kind, 1),
                missing_size,
                wrong_type,
                http_event("id", kind, -1),
            ] {
                let err = if kind == KIND_REQUEST {
                    service.decide(DecideRequest::new(event)).unwrap_err()
                } else {
                    service.record(RecordRequest::new(event)).unwrap_err()
                };
                assert_eq!(err.status_code(), 400);
                assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
            }
        }
        assert!(read(&service.shards).is_empty());
        assert_eq!(service.batch_log.log.next_offset(), 0);
    }

    #[test]
    fn byte_totals_do_not_wrap_or_saturate_at_u64_max() {
        let budget = EgressBudgetConfig::new(u64::MAX, 60);
        let service = PdpService::open(budget_config(budget)).unwrap();
        for id in ["one", "two"] {
            assert_eq!(offer(&service, id, i64::MAX).decision, DecisionKind::Allow);
        }
        assert_eq!(offer(&service, "three", 2).decision, DecisionKind::Deny);
        let service =
            PdpService::open(budget_config(budget.with_header_overhead(u64::MAX))).unwrap();
        assert_eq!(offer(&service, "overflow", 1).decision, DecisionKind::Deny);

        let mut usage = GroupEgressBudget::default();
        for ts in 1..=3 {
            usage.complete(ts, i64::MAX as u64);
        }
        usage.expire(budget.window_ns + 2, budget);
        assert_eq!(usage.completed_bytes, u128::from(u64::MAX - 1));
    }

    #[test]
    fn response_dedupe_is_scoped_to_action() {
        let service = PdpService::open(PdpConfig::default()).unwrap();
        let connect = RecordRequest::new(event_to_json(&build_event(
            &NodeIdentity::new("a", "g"),
            ACTION_NET_CONNECT,
            KIND_RESPONSE,
            "shared",
            &[
                ("host", Value::String("example.org".into())),
                ("port", Value::Int(443)),
            ],
            None,
        )));
        let http = RecordRequest::new(http_event("shared", KIND_RESPONSE, 3));
        let first = service.record(connect.clone()).unwrap();
        let second = service.record(http.clone()).unwrap();
        assert_ne!(first.offset, second.offset);
        assert_eq!(service.record(connect).unwrap(), first);
        assert_eq!(service.record(http).unwrap(), second);
        assert_eq!(service.batch_log.log.next_offset(), 2);
    }

    #[test]
    fn reservation_and_completion_expiry_respect_window_boundaries() {
        let mut budget = GroupEgressBudget::default();
        let config = EgressBudgetConfig {
            window_ns: 20,
            reservation_ttl_ns: 10,
            ..EgressBudgetConfig::new(10, 1)
        };
        let key: ReservationKey = ("a".into(), "one".into());
        budget.reserve(key.clone(), 1, 4, Vec::new()).unwrap();
        budget.complete(1, 6);
        budget.expire(11, config);
        assert_eq!(budget.reserved_bytes, 4);
        budget.settle(key.clone(), 11);
        budget.reserve(key.clone(), 11, 4, Vec::new()).unwrap();
        budget.settle(key, 10);
        budget.expire(12, config);
        assert_eq!(budget.reserved_bytes, 4);
        assert_eq!(budget.in_flight_order.len(), 1);
        assert_eq!(budget.completed_bytes, 6);
        budget.expire(22, config);
        assert_eq!(budget.reserved_bytes, 0);
        assert_eq!(budget.completed_bytes, 0);
    }

    #[test]
    fn concurrent_groups_merge_and_page_in_offset_order() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("groups.redb")),
            ..Default::default()
        };
        let service = PdpService::open(config.clone()).unwrap();
        let barrier = Barrier::new(8);
        thread::scope(|scope| {
            for i in 0..8 {
                let barrier = &barrier;
                let service = &service;
                scope.spawn(move || {
                    let group = format!("g{i}");
                    barrier.wait();
                    for j in 0..8 {
                        service
                            .decide(read_request(&group, &j.to_string(), "~/file"))
                            .unwrap();
                    }
                });
            }
        });
        assert_eq!(service.batch_log.log.next_offset(), 64);
        drop(service);
        let service = PdpService::open(config).unwrap();
        let mut cursor = 0;
        while cursor < 64 {
            let page = service
                .query_events(EventsQuery {
                    limit: Some(7),
                    since_offset: Some(cursor),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(page.total_retained, 64);
            assert_eq!(page.events.len() as u64, 7.min(64 - cursor));
            for event in page.events {
                assert_eq!(event.offset, cursor);
                cursor += 1;
            }
            assert_eq!(page.next_offset, cursor);
        }
        let page = service
            .query_events(EventsQuery {
                group_id: Some("g4".into()),
                agent_id: Some("a".into()),
                kind: Some(KIND_REQUEST.into()),
                action: Some(ACTION_FS_READ.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total_retained, 8);
        assert_eq!(page.next_offset, 64);
        assert_eq!(page.events.len(), 8);
        assert!(page.events.iter().all(|event| event.group_id == "g4"));
        let empty = service
            .query_events(EventsQuery {
                limit: Some(0),
                since_offset: Some(17),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(empty.next_offset, 17);
        assert!(empty.events.is_empty());
    }

    #[test]
    fn rollback_restores_metadata_and_poisons_only_after_partial_switch() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("rollback.redb")),
            ..Default::default()
        };
        let service = PdpService::open(config.clone()).unwrap();
        let previous = service.get_policies();
        for partial in [false, true] {
            service.batch_log.commit_policy_meta(RISK, 1, 0).unwrap();
            let err = service.rollback_policy(
                &mut service.policy_swap.write().unwrap(),
                "failed".into(),
                partial,
            );
            assert_eq!(service.health().1.poisoned, partial);
            if partial {
                assert_eq!(err.error.code, error_code::AUTHORIZER_POISONED);
                assert_eq!(
                    service
                        .decide(read_request("g", "req", "~/file"))
                        .unwrap_err()
                        .status_code(),
                    503
                );
            } else {
                assert_eq!(err.error.code, error_code::POLICY_ENGINE_REJECTED);
            }
        }
        drop(service);
        assert_eq!(PdpService::open(config).unwrap().get_policies(), previous);
    }

    #[test]
    fn slow_replay_allows_decisions_and_catches_up_existing_and_new_groups() {
        let mut service = PdpService::open(PdpConfig::default()).unwrap();
        service
            .decide(read_request("existing", "first", "~/file"))
            .unwrap();
        let (started, wait) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        service.before_replay = Some(Box::new(move || {
            started.send(()).unwrap();
            lock(&paused).recv_timeout(Duration::from_secs(10)).unwrap();
        }));
        thread::scope(|scope| {
            let update = scope.spawn(|| service.put_policies(RISK.into()).unwrap());
            wait.recv_timeout(Duration::from_secs(10)).unwrap();
            for group in ["existing", "new"] {
                let result = service
                    .decide(read_request(group, "risk", "~/proj/.env"))
                    .unwrap();
                assert_eq!(result.generation, 0);
            }
            resume.send(()).unwrap();
            let updated = update.join().unwrap();
            assert_eq!(updated.generation, 1);
            assert_eq!(updated.replayed_events, 3);
        });
        assert_frozen(&service, "existing");
        assert_frozen(&service, "new");
        assert_eq!(service.batch_log.log.next_offset(), 5);
    }

    #[test]
    fn open_matches_open_with_default_options() {
        let defaults = RuntimeOptions::default();
        assert_eq!(
            defaults,
            RuntimeOptions {
                max_commit_batch: 256,
                global_serialize: false,
                blocking_policy_replay: false,
                bench_options: SecurityBenchOptions::default(),
            }
        );

        let config = PdpConfig {
            initial_policy: Some(RISK.into()),
            ..Default::default()
        };
        let via_open = PdpService::open(config.clone()).unwrap();
        let via_options = PdpService::open_with_options(config, defaults).unwrap();
        assert_eq!(via_open.metrics(), PdpMetrics::default());
        assert_eq!(via_options.metrics(), PdpMetrics::default());

        let allow_exec = r#"
@id("allow_exec")
permit (principal, action == Box::Action::"shell:exec", resource);
"#;

        for service in [&via_open, &via_options] {
            let read_resp = service
                .decide(read_request("group-1", "r1", "~/proj/.env"))
                .unwrap();
            assert_eq!(read_resp.decision, DecisionKind::Deny);
            assert!(
                read_resp
                    .determining_policies
                    .iter()
                    .any(|rule| rule.id == "no_env")
            );

            let rec = service
                .record(RecordRequest::new(fs_read_event_json(
                    "a",
                    "group-1",
                    KIND_RESPONSE,
                    "r1",
                    "~/proj/.env",
                )))
                .unwrap();
            assert!(rec.recorded);

            assert_frozen(service, "group-1");

            let updated = service.put_policies(allow_exec.into()).unwrap();
            assert_eq!(updated.generation, 1);
            assert_eq!(updated.replayed_events, 3);

            let exec_resp = service
                .decide(DecideRequest::new(shell_exec_event_json(
                    "b", "group-1", "exec-2",
                )))
                .unwrap();
            assert_eq!(exec_resp.decision, DecisionKind::Allow);
        }

        assert_eq!(via_open.metrics(), via_options.metrics());
        assert_eq!(
            via_open.metrics(),
            PdpMetrics {
                commit_txns: 4,
                committed_events: 4,
                max_batch_size: 1,
                replayed_events_total: 3,
                audit_commit_txns: 3,
                audit_committed_records: 3,
                ..PdpMetrics::default()
            }
        );
    }

    #[test]
    fn max_commit_batch_one_forces_per_event_commit_txns() {
        for batch_limit in [0, 1] {
            let service = PdpService::open_with_options(
                PdpConfig::default(),
                RuntimeOptions {
                    max_commit_batch: batch_limit,
                    ..Default::default()
                },
            )
            .unwrap();
            let barrier = Barrier::new(8);
            thread::scope(|scope| {
                for g in 0..8 {
                    let barrier = &barrier;
                    let service = &service;
                    scope.spawn(move || {
                        let group = format!("g{g}");
                        barrier.wait();
                        for i in 0..8 {
                            service
                                .decide(read_request(&group, &i.to_string(), "~/file"))
                                .unwrap();
                        }
                    });
                }
            });
            let metrics = service.metrics();
            assert_eq!(metrics.committed_events, 64);
            assert_eq!(metrics.commit_txns, metrics.committed_events);
            assert_eq!(metrics.max_batch_size, 1);
            assert_eq!(metrics.replayed_events_total, 0);
            assert_eq!(metrics.audit_committed_records, 64);
            assert_eq!(metrics.audit_commit_txns, 64);
        }
    }

    #[test]
    fn global_serialize_and_blocking_policy_replay_preserve_semantics_and_metrics() {
        let mut service = PdpService::open_with_options(
            PdpConfig::default(),
            RuntimeOptions {
                max_commit_batch: 1,
                global_serialize: true,
                blocking_policy_replay: true,
                bench_options: SecurityBenchOptions::default(),
            },
        )
        .unwrap();

        // Exercise concurrent multi-group decide + record + idempotent dedupe under global_serialize.
        let barrier = Barrier::new(4);
        thread::scope(|scope| {
            for g in 0..4 {
                let barrier = &barrier;
                let service = &service;
                scope.spawn(move || {
                    let group = format!("g{g}");
                    barrier.wait();
                    service
                        .decide(read_request(&group, "req-1", "~/file"))
                        .unwrap();
                    let rec = RecordRequest::new(fs_read_event_json(
                        "a",
                        &group,
                        KIND_RESPONSE,
                        "req-1",
                        "~/file",
                    ));
                    let first = service.record(rec.clone()).unwrap();
                    assert_eq!(service.record(rec).unwrap(), first);
                });
            }
        });
        assert_eq!(
            service.metrics(),
            PdpMetrics {
                commit_txns: 8,
                committed_events: 8,
                max_batch_size: 1,
                replayed_events_total: 0,
                audit_commit_txns: 4,
                audit_committed_records: 4,
                ..PdpMetrics::default()
            }
        );

        // Verify blocking_policy_replay holds policy_swap.write() during replay, blocking decide.
        let (started, wait) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        let first_hook = std::sync::atomic::AtomicBool::new(true);
        service.before_replay = Some(Box::new(move || {
            if first_hook.swap(false, Ordering::Relaxed) {
                started.send(()).unwrap();
                lock(&paused).recv_timeout(Duration::from_secs(10)).unwrap();
            }
        }));

        thread::scope(|scope| {
            let service = &service;
            let update = scope.spawn(move || service.put_policies(RISK.into()).unwrap());
            wait.recv_timeout(Duration::from_secs(10)).unwrap();

            let (decide_tx, decide_rx) = mpsc::channel();
            scope.spawn(move || {
                let resp = service
                    .decide(read_request("g0", "risk", "~/proj/.env"))
                    .unwrap();
                decide_tx.send(resp).unwrap();
            });
            assert!(
                decide_rx.recv_timeout(Duration::from_millis(50)).is_err(),
                "blocking_policy_replay must block concurrent decide while replaying"
            );

            resume.send(()).unwrap();
            let updated = update.join().unwrap();
            assert_eq!(updated.generation, 1);
            assert_eq!(updated.replayed_events, 8);

            let blocked_decide = decide_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(blocked_decide.generation, 1);
            assert_eq!(blocked_decide.decision, DecisionKind::Deny);
            assert!(
                blocked_decide
                    .determining_policies
                    .iter()
                    .any(|rule| rule.id == "no_env")
            );
        });
        service.before_replay = None;

        // Risk event in g0 now triggers cross_agent_risk; g1 remains unaffected.
        assert_frozen(&service, "g0");
        let g1_exec = service
            .decide(DecideRequest::new(shell_exec_event_json(
                "b", "g1", "exec-g1",
            )))
            .unwrap();
        assert_eq!(g1_exec.decision, DecisionKind::Allow);

        // Failed policy update must not alter replayed_events_total.
        assert!(service.put_policies("permit (broken".into()).is_err());
        assert_eq!(service.metrics().replayed_events_total, 8);

        // Second successful policy update accumulates replayed_events_total.
        let second = service.put_policies(RISK.into()).unwrap();
        assert_eq!(second.generation, 2);
        assert_eq!(second.replayed_events, 11);
        assert_eq!(
            service.metrics(),
            PdpMetrics {
                commit_txns: 11,
                committed_events: 11,
                max_batch_size: 1,
                replayed_events_total: 19,
                audit_commit_txns: 7,
                audit_committed_records: 7,
                ..PdpMetrics::default()
            }
        );
    }

    const DELEGATION_AND_IFC_EXAMPLE: &str = r#"
@id("shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*"
};

@id("fs_write")
permit (principal, action == Box::Action::"fs:write", resource);

@id("fs_move")
permit (principal, action == Box::Action::"fs:move", resource);

@id("fs_delete")
permit (principal, action == Box::Action::"fs:delete", resource);

@id("net_connect")
permit (principal, action == Box::Action::"net:connect", resource);

@id("http_request")
permit (principal, action == Box::Action::"http:request", resource);

@id("mcp_call")
permit (principal, action == Box::Action::"mcp:call", resource);

@id("agent_handoff")
permit (principal, action == Box::Action::"agent:handoff", resource);

@id("agent_message")
permit (principal, action == Box::Action::"agent:message", resource);

@id("allow_taint_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    (
        context.dbox.transition.approval_verified ||
        (context.dbox.direct_roles.contains("env-redactor") &&
         ["secret:env", "meta:env"].containsAll(context.dbox.transition.from_conf) &&
         context.dbox.transition.to_conf.isEmpty()) ||
        (context.dbox.direct_roles.contains("pii-redactor") &&
         ["secret:pii", "secret:pii:customer"].containsAll(context.dbox.transition.from_conf) &&
         context.dbox.transition.to_conf.isEmpty())
    )
};

@id("allow_taint_endorse")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.transition.approval_verified
};

@id("max_delegation_depth")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    context.dbox.delegation.hop_count > 3
};

@id("delegation_out_of_scope")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    !context.dbox.delegation.in_scope
};

@id("delegation_risky_chain")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    context.dbox.risk >= 2
};

@id("ifc_sink_flow_control")
forbid (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"websocket:connect",
        Box::Action::"mcp:call"
    ],
    resource
)
when {
    context has dbox &&
    !(
        (context.dbox has res_tags &&
         context.dbox.res_tags.contains("res:cleared_sink")) ||
        (context.dbox has res_tags &&
         context.dbox.res_tags.contains("res:vault") &&
         ["secret:env", "meta:env"].containsAll(context.dbox.payload_conf_classes) &&
         context.dbox.payload_integ_classes.isEmpty()) ||
        context.dbox.payload_conf_classes.isEmpty()
    )
};

@id("ifc_block_untrusted_delete")
forbid (
    principal,
    action in [
        Box::Action::"fs:delete",
        Box::Action::"shell:exec"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.integ_classes.isEmpty()
};
"#;

    const REGISTRY_EXAMPLE_TOML: &str = r#"
[[agents]]
id = "agent-b"
workspace = "g2"
endpoint = "agent-b.internal:8443"

[[agents]]
id = "agent-c"
workspace = "g1"
endpoint = "agent-c.internal:8443"

[[agents]]
id = "redactor"
roles = ["env-redactor"]
require_delegation = true

[[agents]]
id = "pii-redactor"
roles = ["pii-redactor"]
require_delegation = true

[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "proj-pii"
match = ["fs:~/proj/pii/*"]
tags = ["secret:pii"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example"]
tags = ["untrusted:web"]

[[resources]]
id = "vault"
match = ["http:vault.internal", "net:vault.internal"]
tags = ["res:vault"]

[[resources]]
id = "issues-mcp"
match = ["mcp:issues-mcp"]
tags = ["untrusted:mcp:issues"]

[[resources]]
id = "docs-mcp"
match = ["mcp:docs-mcp"]
tags = ["untrusted:mcp:docs"]

[[resources]]
id = "kv-internal"
match = ["http:kv.internal"]
shared = true

[[resources]]
id = "git-internal"
match = ["http:git.internal"]
shared = true

[[resources]]
id = "task-status"
match = ["channel:task_status"]
max_enum_size = 3
max_bits = 8.0
"#;

    fn example_registry() -> dbox_proto::RegistryConfig {
        parse_registry_config_toml(REGISTRY_EXAMPLE_TOML).expect("parse example registry")
    }

    fn example_security_config(
        delegation: Option<DelegationConfig>,
        approval_key: Option<Vec<u8>>,
    ) -> SecurityConfig {
        SecurityConfig {
            delegation,
            registry: Some(example_registry()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key,
        }
    }

    fn http_req_json(
        agent: &str,
        group: &str,
        kind: &str,
        req_id: &str,
        host: &str,
        body_bytes: i64,
    ) -> serde_json::Value {
        event_to_json(&build_event(
            &NodeIdentity::new(agent, group),
            ACTION_HTTP_REQUEST,
            kind,
            req_id,
            &[
                ("host", Value::String(host.to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/upload".to_string())),
                ("body_bytes", Value::Int(body_bytes)),
                ("intercepted", Value::Bool(true)),
            ],
            Some(&[("status", Value::Int(200))]),
        ))
    }

    fn handoff_req_json(
        from_agent: &str,
        from_group: &str,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        req_id: &str,
        sha256: Option<&str>,
    ) -> serde_json::Value {
        let mut inputs = vec![
            ("from_agent", Value::String(from_agent.to_string())),
            ("to_agent", Value::String(to_agent.to_string())),
            ("to_group", Value::String(to_group.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("message_id", Value::String(req_id.to_string())),
        ];
        if let Some(digest) = sha256 {
            inputs.push(("content_sha256", Value::String(digest.to_string())));
        }
        event_to_json(&build_event(
            &NodeIdentity::new(from_agent, from_group),
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            req_id,
            &inputs,
            None,
        ))
    }

    #[test]
    fn example_delegation_and_ifc_policy_and_config_load_and_enforce() {
        let reg_cfg = example_registry();
        assert_eq!(reg_cfg.agents.len(), 4);
        assert_eq!(reg_cfg.resources.len(), 9);
        let compiled = reg_cfg.compile().expect("compile example registry");
        assert!(compiled.find_peer("agent-b.internal", Some(8443)).is_some());
        assert_eq!(
            compiled.find_peer("agent-b.internal", Some(8443)).unwrap().agent_id,
            "agent-b"
        );
        assert_eq!(
            compiled
                .find_typed_channel("task_status")
                .unwrap()
                .max_enum_size,
            3
        );

        let deleg_cfg = DelegationConfig::with_key("k1", b"example-hmac-key-0123456789".to_vec())
            .with_non_ambient("redactor");
        let service = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            example_security_config(Some(deleg_cfg), None),
        )
        .expect("open PDP with example delegation_and_ifc policy and registry.toml");

        let root = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-ex".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 3,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .expect("issue root delegation");
        let env_a = RequestEnvelope {
            delegation_permit: Some(root.token.clone()),
            task_id: Some("task-ex".to_string()),
            ..Default::default()
        };

        // Clean read of ~/proj/readme.md -> Allow.
        let r_clean = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "r1", "~/proj/readme.md"),
                env_a.clone(),
            ))
            .expect("clean read decide");
        assert_eq!(r_clean.decision, DecisionKind::Allow);
        assert_eq!(r_clean.taint_version, Some(0));
        assert_eq!(r_clean.delegation_task_id.as_deref(), Some("task-ex"));

        // Reading ~/proj/.env taints agent-a with secret:env on Allow pre-propagation.
        let r_env = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "r2", "~/proj/.env"),
                env_a.clone(),
            ))
            .expect("env read decide");
        assert_eq!(r_env.decision, DecisionKind::Allow);
        assert_eq!(r_env.taint_version, Some(1));

        // Cleared sink vault.internal -> Allow; public internet evil.example -> Deny.
        let r_vault = service
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-a", "g1", KIND_REQUEST, "r3", "vault.internal", 64),
                env_a.clone(),
            ))
            .expect("vault http decide");
        assert_eq!(r_vault.decision, DecisionKind::Allow);

        let r_evil = service
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-a", "g1", KIND_REQUEST, "r4", "evil.example", 64),
                env_a,
            ))
            .expect("evil http decide");
        assert_eq!(r_evil.decision, DecisionKind::Deny);
        assert!(
            r_evil
                .determining_policies
                .iter()
                .any(|p| p.id == "ifc_sink_flow_control")
        );

        // Attenuate token for agent-b in g2 and hand off: registers obligation & propagates taint.
        let child_tok = dbox_proto::DelegationToken::decode(&root.token)
            .expect("decode root")
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "g2".to_string(),
                scopes: vec!["http:request".to_string()],
                expires_at_ns: root.expires_at_ns,
                redelegate: false,
                cross_group_allowed: false,
            })
            .expect("attenuate for agent-b")
            .encode()
            .expect("encode child");
        let handoff = service
            .decide(DecideRequest::with_envelope(
                handoff_req_json("agent-a", "g1", "agent-b", "g2", "task-ex", "r5", None),
                RequestEnvelope {
                    delegation_permit: Some(child_tok),
                    task_id: Some("task-ex".to_string()),
                    ..Default::default()
                },
            ))
            .expect("handoff decide");
        assert_eq!(handoff.decision, DecisionKind::Allow);

        // Even if agent-b drops the token (truncation attempt), obligation + taint block exfil.
        let b_exfil = service
            .decide(DecideRequest::new(http_req_json(
                "agent-b",
                "g2",
                KIND_REQUEST,
                "r6",
                "evil.example",
                64,
            )))
            .expect("agent-b exfil decide");
        assert_eq!(b_exfil.decision, DecisionKind::Deny);
        assert_eq!(b_exfil.delegation_task_id.as_deref(), Some("task-ex"));

        // Sibling agent-c in g1 (untainted, no handoff) can still call evil.example -> Allow.
        let c_ok = service
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-c", "g1", KIND_REQUEST, "r7", "evil.example", 64),
                RequestEnvelope {
                    task_id: Some("task-ex".to_string()),
                    ..Default::default()
                },
            ))
            .expect("untainted sibling decide");
        assert_eq!(c_ok.decision, DecisionKind::Allow);
    }

    #[test]
    fn self_reported_dbox_reserved_actions_and_a2a_spoofing_are_rejected() {
        let service = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key("k1", b"key-123456".to_vec())),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .expect("open service");

        // 1. Self-reported context.dbox must fail with 400 SELF_REPORTED_CONTEXT_FORBIDDEN.
        let empty = BTreeSet::new();
        let dbox_forged = build_dbox_context_value(&DboxContextInput {
            delegation: None,
            direct_roles: &empty,
            conf: &empty,
            integ: &empty,
            payload_conf: &empty,
            payload_integ: &empty,
            res_conf: None,
            res_integ: None,
            res_tags: None,
            transition: None,
            risk: 0,
        });
        let forged_dbox_req = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_READ,
            KIND_REQUEST,
            "forged-1",
            &[
                ("path", Value::String("~/proj/a".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
        .into_builder()
        .request_context_field("dbox", dbox_forged.clone())
        .build();
        let err = service
            .decide_with_envelope(forged_dbox_req, None, None)
            .expect_err("self-reported dbox on decide must fail");
        assert_eq!(err.error.code, error_code::SELF_REPORTED_CONTEXT_FORBIDDEN);
        assert_eq!(err.status_code(), 400);

        let forged_dbox_rec = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            "forged-2",
            &[
                ("path", Value::String("~/proj/a".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
        .into_builder()
        .request_context_field("dbox", dbox_forged)
        .build();
        let err = service
            .record_with_envelope(forged_dbox_rec, None, None)
            .expect_err("self-reported dbox on record must fail");
        assert_eq!(err.error.code, error_code::SELF_REPORTED_CONTEXT_FORBIDDEN);
        assert_eq!(err.status_code(), 400);

        // 2. Direct client submission of taint:declassify / taint:endorse -> 403 DECLASSIFY_FORBIDDEN.
        for action in [ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE] {
            let id = NodeIdentity::new("agent-a", "g1");
            let inputs = [
                ("object_id", Value::String("obj-1".to_string())),
                ("content_sha256", Value::String("abc".to_string())),
                ("requester", Value::String("agent-a".to_string())),
                ("approver", Value::String("admin".to_string())),
                ("reason", Value::String("bypass".to_string())),
            ];
            let req_ev = build_event(&id, action, KIND_REQUEST, "r-dec", &inputs, None);
            let err = service
                .decide_with_envelope(req_ev, None, None)
                .expect_err("server-only action on decide must fail");
            assert_eq!(err.error.code, error_code::DECLASSIFY_FORBIDDEN);
            assert_eq!(err.status_code(), 403);

            let rec_ev = build_event(&id, action, KIND_RESPONSE, "r-dec", &inputs, None);
            let err = service
                .record_with_envelope(rec_ev, None, None)
                .expect_err("server-only action on record must fail");
            assert_eq!(err.error.code, error_code::DECLASSIFY_FORBIDDEN);
            assert_eq!(err.status_code(), 403);
        }

        // 3. Spoofing input.from_agent on agent:handoff / agent:message -> 403 FORBIDDEN.
        for action in [ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE] {
            let spoofed = build_event(
                &NodeIdentity::new("agent-a", "g1"),
                action,
                KIND_REQUEST,
                "r-spoof",
                &[
                    ("from_agent", Value::String("agent-victim".to_string())),
                    ("to_agent", Value::String("agent-b".to_string())),
                    ("to_group", Value::String("g2".to_string())),
                    ("task_id", Value::String("t1".to_string())),
                ],
                None,
            );
            let err = service
                .decide_with_envelope(spoofed, None, None)
                .expect_err("spoofed from_agent must fail");
            assert_eq!(err.error.code, error_code::FORBIDDEN);
            assert_eq!(err.status_code(), 403);
        }
    }

    #[test]
    fn security_state_survives_retention_prune_and_hot_reload_and_fails_closed_on_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sec.redb");
        let deleg_cfg = DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec())
            .with_non_ambient("redactor");

        let mut pdp_cfg = PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            egress_budget: Some(EgressBudgetConfig::new(100, 60)),
            ..PdpConfig::default()
        };
        let sec_cfg = example_security_config(
            Some(deleg_cfg),
            Some(b"approval-secret-key".to_vec()),
        );

        let service = PdpService::open_with_security(
            pdp_cfg.clone(),
            RuntimeOptions::default(),
            sec_cfg.clone(),
        )
        .expect("open persistent security service");

        let root = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "t-persist".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .expect("issue root");
        let env = RequestEnvelope {
            delegation_permit: Some(root.token.clone()),
            task_id: Some("t-persist".to_string()),
            ..Default::default()
        };

        // Taint agent-a by reading .env.
        let r_env = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "p1", "~/proj/.env"),
                env.clone(),
            ))
            .expect("read env");
        assert_eq!(r_env.decision, DecisionKind::Allow);

        // IFC-denied HTTP request must NOT reserve egress budget bytes.
        let r_denied_http = service
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-a", "g1", KIND_REQUEST, "p2", "evil.example", 90),
                env.clone(),
            ))
            .expect("tainted http decide");
        assert_eq!(r_denied_http.decision, DecisionKind::Deny);
        // Untainted sibling in g1 still has the full 100B budget available.
        let r_sibling = service
            .decide(DecideRequest::new(http_req_json(
                "agent-clean",
                "g1",
                KIND_REQUEST,
                "p3",
                "evil.example",
                90,
            )))
            .expect("sibling http decide");
        assert_eq!(r_sibling.decision, DecisionKind::Allow);

        // Hot policy reload must preserve taint state and update Cedar_nt.
        let reloaded = service
            .put_policies(DELEGATION_AND_IFC_EXAMPLE.to_string())
            .expect("hot reload policy");
        assert_eq!(reloaded.generation, 1);
        let state = service
            .taint_state(Some("agent-a"), Some("t-persist"))
            .expect("taint state after reload");
        assert_eq!(state.tainted_principal_count, 1);

        // Declassify an object with approval token -> appends taint:declassify::response audit event.
        let approval = service
            .issue_approval(dbox_proto::IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "msg-1".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: "deadbeef".to_string(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: None,
                ttl_secs: 120,
            })
            .expect("issue approval");
        let dec_resp = service
            .declassify(
                None,
                dbox_proto::DeclassifyRequest {
                    object_id: "msg-1".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: "deadbeef".to_string(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "human approved".to_string(),
                    release_approval: Some(approval.release_approval),
                    delegation_permit: None,
                },
            )
            .expect("declassify with approval");
        assert_eq!(dec_resp.version, 1);
        let audit_events = service
            .query_events(EventsQuery {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                ..Default::default()
            })
            .expect("query declassify audit events");
        assert_eq!(audit_events.events.len(), 2);
        assert_eq!(audit_events.events[0].kind, KIND_REQUEST);
        assert_eq!(audit_events.events[1].kind, KIND_RESPONSE);

        // Advance epoch clears agent-a's active epoch while keeping audit history.
        let epoch_resp = service
            .advance_epoch(
                "agent-a",
                AdvanceEpochRequest {
                    task_id: Some("t-persist".to_string()),
                },
            )
            .expect("advance epoch");
        assert_eq!(epoch_resp.epoch, 1);

        // Re-taint in epoch 1, then close task and reopen with retention_ns = 0 (prunes ALL events).
        let r_env2 = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "p4", "~/proj/.env"),
                env.clone(),
            ))
            .expect("read env in epoch 1");
        assert_eq!(r_env2.decision, DecisionKind::Allow);
        service
            .close_task("t-persist")
            .expect("close task persists revocation");
        drop(service);

        std::thread::sleep(Duration::from_millis(2));
        pdp_cfg.egress_budget = None;
        pdp_cfg.retention.retention_ns = 1;
        let reopened = PdpService::open_with_security(
            pdp_cfg.clone(),
            RuntimeOptions::default(),
            sec_cfg.clone(),
        )
        .expect("reopen after retention pruning");
        assert_eq!(reopened.health().1.retained_events, 0);
        // Revoked token must STILL be rejected after event log retention pruned every event!
        let err = reopened
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "p5", "~/proj/a"),
                env,
            ))
            .expect_err("revoked token must stay rejected after restart + prune");
        assert_eq!(err.error.code, error_code::DELEGATION_REVOKED);

        // Corrupt META_TAINT_STATE and verify fail-closed startup on BOTH open_with_security and open.
        reopened
            .batch_log
            .set_meta(
                crate::taint::META_TAINT_STATE.to_string(),
                b"{corrupt-json".to_vec(),
            )
            .expect("inject corrupt taint state");
        drop(reopened);

        assert!(matches!(
            PdpService::open_with_security(pdp_cfg.clone(), RuntimeOptions::default(), sec_cfg),
            Err(PdpError::Storage(_))
        ));
        assert!(matches!(
            PdpService::open(pdp_cfg),
            Err(PdpError::Storage(_))
        ));
    }

    fn open_example_security_service(egress: Option<EgressBudgetConfig>) -> PdpService {
        let deleg_cfg = DelegationConfig::with_key("k1", b"audit-test-key-0123456789".to_vec())
            .with_non_ambient("redactor");
        PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                egress_budget: egress,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            example_security_config(
                Some(deleg_cfg),
                Some(b"audit-approval-secret-key".to_vec()),
            ),
        )
        .expect("open example security service")
    }

    fn fs_write_req_json(
        agent: &str,
        group: &str,
        kind: &str,
        req_id: &str,
        path: &str,
    ) -> serde_json::Value {
        event_to_json(&build_event(
            &NodeIdentity::new(agent, group),
            dbox_proto::ACTION_FS_WRITE,
            kind,
            req_id,
            &[
                ("path", Value::String(path.to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            None,
        ))
    }

    fn fs_delete_req_json(
        agent: &str,
        group: &str,
        kind: &str,
        req_id: &str,
        path: &str,
    ) -> serde_json::Value {
        let outs = [(
            "result",
            entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
        )];
        event_to_json(&build_event(
            &NodeIdentity::new(agent, group),
            ACTION_FS_DELETE,
            kind,
            req_id,
            &[
                ("path", Value::String(path.to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file"),
                ),
            ],
            (kind == KIND_RESPONSE).then_some(outs.as_slice()),
        ))
    }

    fn msg_req_json(
        from_agent: &str,
        from_group: &str,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        req_id: &str,
    ) -> serde_json::Value {
        event_to_json(&build_event(
            &NodeIdentity::new(from_agent, from_group),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            req_id,
            &[
                ("from_agent", Value::String(from_agent.to_string())),
                ("to_agent", Value::String(to_agent.to_string())),
                ("to_group", Value::String(to_group.to_string())),
                ("task_id", Value::String(task_id.to_string())),
                ("message_id", Value::String(req_id.to_string())),
            ],
            None,
        ))
    }

    #[test]
    fn task_id_consistency_forged_record_token_and_multi_obligation_merge() {
        let service = open_example_security_service(None);
        let root1 = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-1".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();
        let _root2 = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-2".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();

        // 1. Mismatched envelope.task_id vs verified token task_id -> 403 DELEGATION_INVALID.
        let err_env = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "m1", "~/proj/a"),
                RequestEnvelope {
                    delegation_permit: Some(root1.token.clone()),
                    task_id: Some("task-2".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_env.error.code, error_code::DELEGATION_INVALID);
        assert_eq!(err_env.status_code(), 403);

        // 2. Mismatched event input.task_id vs verified token task_id -> 403 DELEGATION_INVALID.
        let err_in = service
            .decide(DecideRequest::with_envelope(
                msg_req_json("agent-a", "g1", "agent-b", "g2", "task-2", "m2"),
                RequestEnvelope {
                    delegation_permit: Some(root1.token.clone()),
                    task_id: Some("task-1".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_in.error.code, error_code::DELEGATION_INVALID);

        // 3. Unauthenticated unknown non-default task_id when delegation enabled -> 403.
        let err_unk = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-c", "g1", KIND_REQUEST, "m3", "~/proj/a"),
                RequestEnvelope {
                    task_id: Some("task-unknown".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_unk.error.code, error_code::DELEGATION_INVALID);

        // 4. Conflicting envelope.task_id vs event input.task_id without token -> 403.
        let err_conf = service
            .decide(DecideRequest::with_envelope(
                msg_req_json("agent-c", "g1", "agent-b", "g2", "task-1", "m4"),
                RequestEnvelope {
                    task_id: Some("task-2".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_conf.error.code, error_code::DELEGATION_INVALID);

        // 5. Forged / tampered delegation token on `/v1/record` -> 403 DELEGATION_INVALID.
        let err_rec_forge = service
            .record(RecordRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_RESPONSE, "m5", "~/proj/a"),
                RequestEnvelope {
                    delegation_permit: Some(format!("{}tamper", root1.token)),
                    task_id: Some("task-1".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_rec_forge.error.code, error_code::DELEGATION_INVALID);

        // 6. Multi-obligation merge: agent-a reads `.env` under task-1, then drops token while
        // holding obligations for both task-1 and task-2 -> taint is NEVER overwritten or dropped!
        let r_env = service
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "m6", "~/proj/.env"),
                RequestEnvelope {
                    delegation_permit: Some(root1.token),
                    task_id: Some("task-1".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(r_env.decision, DecisionKind::Allow);
        let exfil_drop = service
            .decide(DecideRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "m7",
                "evil.example",
                16,
            )))
            .unwrap();
        assert_eq!(exfil_drop.decision, DecisionKind::Deny);
    }

    #[test]
    fn concurrent_read_and_exfil_serialized_without_toctou() {
        let service = Arc::new(open_example_security_service(None));
        let barrier = Arc::new(Barrier::new(2));

        // Run parallel fs:read(.env) + http:request(evil.example) pairs across separate agents:
        // once `fs:read` returns Allow, `prepropagate_on_allow` has ALREADY committed under
        // `security_eval_lock`, so any subsequent `http:request` MUST be Denied (zero TOCTOU).
        for round in 0..8 {
            let agent = format!("agent-race-{round}");
            let svc_r = Arc::clone(&service);
            let svc_w = Arc::clone(&service);
            let b_r = Arc::clone(&barrier);
            let b_w = Arc::clone(&barrier);
            let agent_r = agent.clone();
            let agent_w = agent.clone();

            let (read_done_tx, read_done_rx) = mpsc::channel();
            thread::scope(|s| {
                let h1 = s.spawn(move || {
                    b_r.wait();
                    let resp = svc_r
                        .decide(DecideRequest::new(fs_read_event_json(
                            &agent_r,
                            "g1",
                            KIND_REQUEST,
                            &format!("race-r-{round}"),
                            "~/proj/.env",
                        )))
                        .unwrap();
                    assert_eq!(resp.decision, DecisionKind::Allow);
                    read_done_tx.send(()).unwrap();
                });
                let h2 = s.spawn(move || {
                    b_w.wait();
                    let _ = svc_w
                        .decide(DecideRequest::new(http_req_json(
                            &agent_w,
                            "g1",
                            KIND_REQUEST,
                            &format!("race-h-{round}"),
                            "evil.example",
                            16,
                        )))
                        .unwrap();
                });
                h1.join().unwrap();
                h2.join().unwrap();
            });
            read_done_rx.recv().unwrap();

            // Immediately after `fs:read` returns Allow, exfil MUST be Denied.
            let after = service
                .decide(DecideRequest::new(http_req_json(
                    &agent,
                    "g1",
                    KIND_REQUEST,
                    &format!("race-after-{round}"),
                    "evil.example",
                    16,
                )))
                .unwrap();
            assert_eq!(after.decision, DecisionKind::Deny);
        }
    }

    #[test]
    fn forged_fs_delete_record_rejected_and_admitted_delete_cleans_up() {
        let service = open_example_security_service(None);

        // Agent A reads `.env` and writes `~/proj/secret.txt`.
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "d1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_write_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "d2",
                    "~/proj/secret.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );

        // 1. Forged `fs:delete::response` without prior `decide(Allow)` -> 403 FORBIDDEN!
        let err_forged = service
            .record(RecordRequest::new(fs_delete_req_json(
                "agent-evil",
                "g2",
                KIND_RESPONSE,
                "forged-del-1",
                "~/proj/secret.txt",
            )))
            .unwrap_err();
        assert_eq!(err_forged.error.code, error_code::FORBIDDEN);
        assert_eq!(err_forged.status_code(), 403);

        // 2. Prior `decide(Allow)` on a DIFFERENT path (`~/proj/other.txt`) cannot authorize
        // deleting `~/proj/secret.txt` -> 403 FORBIDDEN!
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_delete_req_json(
                    "agent-b",
                    "g2",
                    KIND_REQUEST,
                    "del-mismatch",
                    "~/proj/other.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let err_path = service
            .record(RecordRequest::new(fs_delete_req_json(
                "agent-b",
                "g2",
                KIND_RESPONSE,
                "del-mismatch",
                "~/proj/secret.txt",
            )))
            .unwrap_err();
        assert_eq!(err_path.error.code, error_code::FORBIDDEN);

        // Confirm `~/proj/secret.txt` is STILL tainted after both forged delete attempts!
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-check1",
                    "g2",
                    KIND_REQUEST,
                    "chk-1",
                    "~/proj/secret.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            service
                .decide(DecideRequest::new(http_req_json(
                    "agent-check1",
                    "g2",
                    KIND_REQUEST,
                    "chk-exfil-1",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );

        // 3. Legitimate `decide(Allow)` + matching `record(fs:delete::response)` cleans up taint!
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "del-real",
                    "~/proj/secret.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        service
            .record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "del-real",
                "~/proj/secret.txt",
            )))
            .unwrap();
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-check2",
                    "g2",
                    KIND_REQUEST,
                    "chk-2",
                    "~/proj/secret.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            service
                .decide(DecideRequest::new(http_req_json(
                    "agent-check2",
                    "g2",
                    KIND_REQUEST,
                    "chk-exfil-2",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
    }

    #[test]
    fn unauthenticated_handoff_blocked_and_message_and_peer_http_propagate_obligations() {
        let service = open_example_security_service(None);
        let root = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-f05-pdp".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "agent:message".to_string(),
                    "http:request:host=agent-b.internal".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["public".to_string()],
            })
            .unwrap();

        // 1. Delegated agent-a trying unauthenticated `agent:handoff` -> 403 DELEGATION_INVALID.
        let err_unauth = service
            .decide(DecideRequest::new(handoff_req_json(
                "agent-a",
                "g1",
                "agent-b",
                "g2",
                "task-f05-pdp",
                "ho-unauth",
                None,
            )))
            .unwrap_err();
        assert_eq!(err_unauth.error.code, error_code::DELEGATION_INVALID);

        // 2. Passing caller's own un-attenuated root token on `agent:handoff` -> 403.
        let err_own_tok = service
            .decide(DecideRequest::with_envelope(
                handoff_req_json(
                    "agent-a",
                    "g1",
                    "agent-b",
                    "g2",
                    "task-f05-pdp",
                    "ho-own",
                    None,
                ),
                RequestEnvelope {
                    delegation_permit: Some(root.token.clone()),
                    task_id: Some("task-f05-pdp".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_own_tok.error.code, error_code::DELEGATION_INVALID);

        // 3. `agent:message` propagates obligations from agent-a to ambient agent-msg-peer,
        // blocking out-of-scope HTTP to evil.example!
        let msg_allow = service
            .decide(DecideRequest::with_envelope(
                msg_req_json(
                    "agent-a",
                    "g1",
                    "agent-msg-peer",
                    "g2",
                    "task-f05-pdp",
                    "msg-prop-1",
                ),
                RequestEnvelope {
                    delegation_permit: Some(root.token.clone()),
                    task_id: Some("task-f05-pdp".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(msg_allow.decision, DecisionKind::Allow);
        let msg_peer_exfil = service
            .decide(DecideRequest::new(http_req_json(
                "agent-msg-peer",
                "g2",
                KIND_REQUEST,
                "msg-peer-exfil",
                "evil.example",
                16,
            )))
            .unwrap();
        assert_eq!(
            msg_peer_exfil.decision,
            DecisionKind::Deny,
            "propagated obligation from agent:message must constrain ambient peer"
        );

        // 4. `peers` HTTP (`agent-b.internal:8443`) also propagates obligations to agent-b!
        let peer_http = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "peer-http-1",
            &[
                ("host", Value::String("agent-b.internal".to_string())),
                ("port", Value::Int(8443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/rpc".to_string())),
                ("body_bytes", Value::Int(16)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        ));
        let peer_allow = service
            .decide(DecideRequest::with_envelope(
                peer_http,
                RequestEnvelope {
                    delegation_permit: Some(root.token),
                    task_id: Some("task-f05-pdp".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(peer_allow.decision, DecisionKind::Allow);
        let b_out_of_scope = service
            .decide(DecideRequest::new(http_req_json(
                "agent-b",
                "g2",
                KIND_REQUEST,
                "b-exfil-after-peer",
                "evil.example",
                16,
            )))
            .unwrap();
        assert_eq!(
            b_out_of_scope.decision,
            DecisionKind::Deny,
            "propagated obligation from peers HTTP must constrain ambient peer agent-b"
        );
    }

    #[test]
    fn close_task_handles_taint_only_task_and_admin_approval_redeem() {
        let service = open_example_security_service(None);

        // closing an unknown task when both delegation and taint are enabled -> 403.
        let err_unk = service.close_task("task-never-existed").unwrap_err();
        assert_eq!(err_unk.error.code, error_code::DELEGATION_INVALID);

        // Taint-only task ("default" has taint state after agent-a reads .env, never in delegation)
        // can be closed via `close_task` without failing on unknown delegation task.
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "t-only-1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let closed_taint_only = service
            .close_task("default")
            .expect("taint-only task must close cleanly even when delegation is enabled");
        assert!(closed_taint_only.closed);

        // real task TTL expiry in taint mirrors quarantine into DelegationManager (`risk = 100`).
        let mut sec_ttl = example_security_config(
            Some(DelegationConfig::with_key(
                "k1",
                b"ttl-mirror-key-0123456789".to_vec(),
            )),
            None,
        );
        sec_ttl.runtime_controls = Some(dbox_proto::RuntimeControlsConfig {
            max_task_ttl_secs: 60,
            ..dbox_proto::RuntimeControlsConfig::default()
        });
        let svc_ttl = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            sec_ttl,
        )
        .unwrap();
        let root_ttl = svc_ttl
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-ttl-mirror".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();
        let env_ttl = RequestEnvelope {
            delegation_permit: Some(root_ttl.token.clone()),
            task_id: Some("task-ttl-mirror".to_string()),
            ..Default::default()
        };
        assert_eq!(
            svc_ttl
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json("agent-a", "g1", KIND_REQUEST, "ttl-1", "~/proj/.env"),
                    env_ttl.clone(),
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Advance PDP high-water clock past `max_task_ttl_secs` (60s) without sleeping.
        svc_ttl
            .last_ts_ns
            .fetch_add(120 * NANOS_PER_SEC, Ordering::Relaxed);
        let expired_resp = svc_ttl
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-a", "g1", KIND_REQUEST, "ttl-2", "vault.internal", 16),
                env_ttl,
            ))
            .unwrap();
        assert_eq!(expired_resp.decision, DecisionKind::Deny);
        // Clear taint epoch so ONLY delegation's mirrored `quarantine_agent` (`risk = 100`)
        // remains active; even on a brand-new delegation task, `agent-a` is still denied!
        svc_ttl
            .advance_epoch("agent-a", AdvanceEpochRequest { task_id: None })
            .unwrap();
        let fresh_root = svc_ttl
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-after-quarantine".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["fs:read:path=~/proj/*".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["public".to_string()],
            })
            .unwrap();
        let mirrored_deny = svc_ttl
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "ttl-3", "~/proj/readme.md"),
                RequestEnvelope {
                    delegation_permit: Some(fresh_root.token),
                    task_id: Some("task-after-quarantine".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(mirrored_deny.decision, DecisionKind::Deny);
        assert!(
            mirrored_deny
                .determining_policies
                .iter()
                .any(|p| p.id == "delegation_risky_chain" || p.id == "delegation_enforcement"),
            "expected delegation risk denial after taint epoch reset, got {:?}",
            mirrored_deny.determining_policies
        );

        // object holder `agent-a` (clean integrity) redeeming admin `approval_token` bound
        // to `requester: Some("agent-a")` succeeds (no false self-declassify).
        let sha = dbox_proto::sha256_hex(b"holder-redeemed-summary");
        let appr = service
            .issue_approval(IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "msg-holder".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let redeemed = service
            .declassify(
                Some("agent-a"),
                DeclassifyRequest {
                    object_id: "msg-holder".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: sha,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-a".to_string(),
                    reason: "admin approved".to_string(),
                    release_approval: Some(appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect("clean object holder redeeming admin release_approval must succeed");
        assert_eq!(redeemed.version, 1);

        // Verify `close_task("default")` did NOT blind future taint on `"default"`: `agent-a`
        // STILL holds `secret:env` and is denied sending to `untrusted.example`.
        assert_eq!(
            service
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "still-tainted-after-close-default",
                    "untrusted.example",
                    0,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );

        // Once a clean submitter (`agent-sub`) acquires `untrusted:web`, redeeming an admin
        // `release_approval` MUST fail with 403 DECLASSIFY_FORBIDDEN!
        assert_eq!(
            service
                .decide(DecideRequest::new(http_req_json(
                    "agent-sub",
                    "g1",
                    KIND_REQUEST,
                    "get-untrusted",
                    "untrusted.example",
                    0,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let sha2 = dbox_proto::sha256_hex(b"holder-injected");
        let appr2 = service
            .issue_approval(IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "msg-holder-2".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: sha2.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-clean".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err_sub_defect = service
            .declassify(
                Some("agent-sub"),
                DeclassifyRequest {
                    object_id: "msg-holder-2".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: sha2,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "submitter tainted".to_string(),
                    release_approval: Some(appr2.release_approval),
                    delegation_permit: None,
                },
            )
            .unwrap_err();
        assert_eq!(err_sub_defect.error.code, error_code::DECLASSIFY_FORBIDDEN);
    }

    #[test]
    fn record_storage_failure_retryable_and_egress_rollback_failure_poisons_service() {
        let service = open_example_security_service(Some(EgressBudgetConfig::new(100, 60)));

        // 1. Storage failure during `record`'s `apply_on_record` returns 503 WITHOUT marking
        // `record_dedupe`, so retrying `/v1/record` succeeds and applies `untrusted:web` taint!
        service
            .batch_log
            .fail_next_meta
            .store(true, Ordering::Relaxed);
        let rec_req = RecordRequest::new(http_req_json(
            "agent-rec",
            "g-rec",
            KIND_RESPONSE,
            "rec-retry-1",
            "untrusted.example",
            10,
        ));
        let err_503 = service.record(rec_req.clone()).unwrap_err();
        assert_eq!(err_503.error.code, error_code::STORAGE_UNAVAILABLE);
        assert_eq!(err_503.status_code(), 503);

        // Retry succeeds and attaches `untrusted:web`, blocking destructive `fs:delete`.
        let ok_retry = service.record(rec_req).expect("retry record succeeds");
        assert!(ok_retry.recorded);
        let del_after = service
            .decide(DecideRequest::new(fs_delete_req_json(
                "agent-rec",
                "g-rec",
                KIND_REQUEST,
                "del-after-retry",
                "~/proj/a",
            )))
            .unwrap();
        assert_eq!(
            del_after.decision,
            DecisionKind::Deny,
            "retry after 503 must apply untrusted:web taint"
        );

        // 2. Post-decision `prepropagate_on_allow` failure rolls back egress budget (`in_flight` +
        // `in_flight_order`) cleanly when rollback persist succeeds.
        let mut sec_cap = example_security_config(None, None);
        sec_cap.runtime_controls = Some(dbox_proto::RuntimeControlsConfig {
            max_objects: 1,
            ..dbox_proto::RuntimeControlsConfig::default()
        });
        let svc_cap = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                egress_budget: Some(EgressBudgetConfig::new(100, 60)),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            sec_cap,
        )
        .unwrap();
        // Taint `agent-a` with `untrusted:web` (0 objects) and fill the 1 object slot via fs:write.
        assert_eq!(
            svc_cap
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "cap-0",
                    "untrusted.example",
                    10,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        svc_cap
            .record(RecordRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "cap-0",
                "untrusted.example",
                10,
            )))
            .unwrap();
        assert_eq!(
            svc_cap
                .decide(DecideRequest::new(fs_write_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "cap-obj1",
                    "~/proj/f1",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Now PUT to `kv.internal` (80B) reserves egress budget, then `prepropagate_on_allow`
        // hits 429 TAINT_CAPACITY_EXCEEDED -> rolls back BOTH `in_flight` and `in_flight_order`!
        let make_put_kv = |req_id: &str| {
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_HTTP_REQUEST,
                KIND_REQUEST,
                req_id,
                &[
                    ("host", Value::String("kv.internal".to_string())),
                    ("port", Value::Int(443)),
                    ("method", Value::String("PUT".to_string())),
                    ("path", Value::String("/k2".to_string())),
                    ("body_bytes", Value::Int(80)),
                    ("intercepted", Value::Bool(true)),
                ],
                None,
            ))
        };
        let err_cap = svc_cap
            .decide(DecideRequest::new(make_put_kv("cap-kv-1")))
            .unwrap_err();
        assert_eq!(err_cap.error.code, error_code::TAINT_CAPACITY_EXCEEDED);
        assert!(!svc_cap.health().1.poisoned);
        // Confirm reservation was fully rolled back: a fresh 85B request still fits in remaining 90B!
        assert_eq!(
            svc_cap
                .decide(DecideRequest::new(http_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "cap-after-rb",
                    "evil.example",
                    85,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );

        // 3. Hardening: Single-transaction egress + security metadata commit eliminates half-commits
        // under (a) TAINT_CAPACITY_EXCEEDED + meta fault, (b) set_meta_batch fault, and
        // (c) real AUTHORIZER_POISONED via put_policies partial shard swap failure.
        let make_put_kv_50 = |req_id: &str| {
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_HTTP_REQUEST,
                KIND_REQUEST,
                req_id,
                &[
                    ("host", Value::String("kv.internal".to_string())),
                    ("port", Value::Int(443)),
                    ("method", Value::String("PUT".to_string())),
                    ("path", Value::String("/k2".to_string())),
                    ("body_bytes", Value::Int(50)),
                    ("intercepted", Value::Bool(true)),
                ],
                None,
            ))
        };

        // (a) Experiment A: 100B budget, 10B used, max_objects = 1 full, 50B PUT hits
        // 429 TAINT_CAPACITY_EXCEEDED even with next meta failure armed -> zero disk leak!
        let dir_a = tempfile::tempdir().unwrap();
        let db_a = dir_a.path().join("poison_exp_a.redb");
        let open_exp = |db: PathBuf, max_objects: usize| {
            let mut sec = example_security_config(None, None);
            sec.runtime_controls = Some(dbox_proto::RuntimeControlsConfig {
                max_objects,
                ..dbox_proto::RuntimeControlsConfig::default()
            });
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    egress_budget: Some(EgressBudgetConfig::new(100, 60)),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                sec,
            )
            .unwrap()
        };
        {
            let svc = open_exp(db_a.clone(), 1);
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "a-0",
                    "untrusted.example",
                    10,
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            svc.record(RecordRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "a-0",
                "untrusted.example",
                10,
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(fs_write_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "a-obj1",
                    "~/proj/f1",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            // Arm a meta failure alongside capacity exhaustion: must NOT poison or leak budget!
            svc.inject_next_meta_failure();
            let err_cap = svc
                .decide(DecideRequest::new(make_put_kv_50("a-cap-50")))
                .unwrap_err();
            assert_eq!(err_cap.error.code, error_code::TAINT_CAPACITY_EXCEEDED);
            assert_eq!(err_cap.status_code(), 429);
            assert!(!svc.health().1.poisoned);
            // Clear unused armed meta fault before dropping.
            svc.batch_log.fail_next_meta.store(false, Ordering::Relaxed);
        }
        {
            let raw = DurableLog::open(&db_a).unwrap();
            let persisted: Vec<PersistedReservation> = raw
                .get_meta(&reservation_key("g1"))
                .unwrap()
                .map(|b| serde_json::from_slice(&b).unwrap())
                .unwrap_or_default();
            assert!(
                persisted.is_empty(),
                "disk dbox.egress.in_flight.g1 must be empty after TAINT_CAPACITY_EXCEEDED, got: {persisted:?}"
            );
        }
        {
            let reopened = open_exp(db_a, 1);
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-clean",
                        "g1",
                        KIND_REQUEST,
                        "a-clean-60",
                        "evil.example",
                        60,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
        }

        // (b) set_meta_batch failure via `inject_next_meta_failure()` also leaves zero in-flight
        // reservation on disk and allows a 60B clean request after cold restart.
        let dir_b = tempfile::tempdir().unwrap();
        let db_b = dir_b.path().join("poison_meta_fail.redb");
        {
            let svc = open_exp(db_b.clone(), 16);
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b-0",
                    "untrusted.example",
                    10,
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            svc.record(RecordRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "b-0",
                "untrusted.example",
                10,
            )))
            .unwrap();
            svc.inject_next_meta_failure();
            let err_meta = svc
                .decide(DecideRequest::new(make_put_kv_50("b-fail-50")))
                .unwrap_err();
            assert_eq!(err_meta.error.code, error_code::STORAGE_UNAVAILABLE);
            assert_eq!(err_meta.status_code(), 503);
            assert!(!svc.health().1.poisoned);
        }
        {
            let raw = DurableLog::open(&db_b).unwrap();
            let persisted: Vec<PersistedReservation> = raw
                .get_meta(&reservation_key("g1"))
                .unwrap()
                .map(|b| serde_json::from_slice(&b).unwrap())
                .unwrap_or_default();
            assert!(
                persisted.is_empty(),
                "disk dbox.egress.in_flight.g1 must be empty after set_meta_batch failure, got: {persisted:?}"
            );
        }
        {
            let reopened = open_exp(db_b, 16);
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-clean",
                        "g1",
                        KIND_REQUEST,
                        "b-clean-60",
                        "evil.example",
                        60,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
        }

        // (c) Real AUTHORIZER_POISONED via `put_policies` partial shard swap failure cleanly rolls
        // back persisted policy metadata while poisoning all subsequent decide/record calls.
        let dir_c = tempfile::tempdir().unwrap();
        let db_c = dir_c.path().join("poison_rollback.redb");
        let prev_policy;
        {
            let svc_poison = open_exp(db_c.clone(), 16);
            prev_policy = svc_poison.get_policies();
            for group in ["g1", "g2"] {
                svc_poison
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-clean",
                        group,
                        KIND_REQUEST,
                        &format!("seed-{group}"),
                        "~/proj/readme.md",
                    )))
                    .unwrap();
            }
            svc_poison.inject_next_policy_swap_partial_failure();
            let new_policy = format!(
                "{DELEGATION_AND_IFC_EXAMPLE}\n@id(\"extra_allow\")\npermit (principal, action == Box::Action::\"shell:exec\", resource);\n"
            );
            let err_poison = svc_poison.put_policies(new_policy).unwrap_err();
            assert_eq!(err_poison.error.code, error_code::AUTHORIZER_POISONED);
            assert_eq!(err_poison.status_code(), 503);
            assert!(svc_poison.health().1.poisoned);

            let err_after_decide = svc_poison
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "post-poison-1",
                    "~/proj/readme.md",
                )))
                .unwrap_err();
            assert_eq!(err_after_decide.error.code, error_code::AUTHORIZER_POISONED);
            let err_after_record = svc_poison
                .record(RecordRequest::new(fs_read_event_json(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    "post-poison-1",
                    "~/proj/readme.md",
                )))
                .unwrap_err();
            assert_eq!(err_after_record.error.code, error_code::AUTHORIZER_POISONED);
        }
        {
            let reopened = open_exp(db_c, 16);
            assert!(!reopened.health().1.poisoned);
            assert_eq!(reopened.get_policies(), prev_policy);
        }
    }

    #[test]
    fn pdp_multi_obligation_close_order_and_ifc_only_closed_task_rejection() {
        // agent holds two active obligations T1 and T2; reading `.env` without an explicit
        // token writes `secret:env` to BOTH T1 and T2 so closing T1 preserves taint on T2!
        let service = open_example_security_service(None);
        for tid in ["task-a01-1", "task-a01-2"] {
            service
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: tid.to_string(),
                    to_agent: "agent-a".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec![
                        "fs:read:path=~/proj/*".to_string(),
                        "http:request".to_string(),
                        "fs:delete".to_string(),
                    ],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec!["secret:env:*".to_string()],
                })
                .unwrap();
        }
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "a01-read-env",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Also record an untrusted HTTP response under both obligations -> writes `untrusted:web` to both.
        service
            .record(RecordRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "a01-rec-untrusted",
                "untrusted.example",
                10,
            )))
            .unwrap();

        // Close T1: T2 MUST keep BOTH `secret:env` (blocking evil.example) and `untrusted:web`
        // (blocking destructive fs:delete)!
        service.close_task("task-a01-1").unwrap();
        assert_eq!(
            service
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "a01-exfil-after-close-t1",
                    "evil.example",
                    10,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny,
            "closing T1 must not drop secret:env from active obligation T2"
        );
        assert_eq!(
            service
                .decide(DecideRequest::new(fs_delete_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "a01-del-after-close-t1",
                    "~/proj/tmp",
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny,
            "closing T1 must not drop untrusted:web recorded under T1+T2"
        );

        // IFC-only server (delegation disabled) closes non-default task `t-ifc` ->
        // subsequent `/v1/decide` and `/v1/record` targeting `t-ifc` MUST return 403 DELEGATION_REVOKED!
        let ifc_only = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(example_registry()),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        assert_eq!(
            ifc_only
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json("agent-a", "g1", KIND_REQUEST, "ifc-1", "~/proj/.env"),
                    RequestEnvelope {
                        task_id: Some("t-ifc".to_string()),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        ifc_only.close_task("t-ifc").unwrap();
        let err_dec = ifc_only
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "ifc-2", "~/proj/a"),
                RequestEnvelope {
                    task_id: Some("t-ifc".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_dec.error.code, error_code::DELEGATION_REVOKED);
        assert_eq!(err_dec.status_code(), 403);

        let err_rec = ifc_only
            .record(RecordRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_RESPONSE, "ifc-2", "~/proj/a"),
                RequestEnvelope {
                    task_id: Some("t-ifc".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_rec.error.code, error_code::DELEGATION_REVOKED);
        assert_eq!(err_rec.status_code(), 403);
    }

    #[test]
    fn persisted_delete_permits_survive_restart_and_block_delayed_delete_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("delete_permits.redb");
        let open_svc = |path: &std::path::Path| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(path.to_path_buf()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: Some(example_registry()),
                    ifc_enabled: true,
                    ..SecurityConfig::default()
                },
            )
        };

        // Step 1: create tainted files, admit deletes, then RESTART before record!
        {
            let svc = open_svc(&db_path).unwrap();
            // Taint agent-a with secret:env, agent-p with secret:pii.
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r-env",
                "~/proj/.env",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-p",
                "g1",
                KIND_REQUEST,
                "r-pii",
                "~/proj/pii/users.csv",
            )))
            .unwrap();

            // Target 1: `~/proj/normal.txt` -> normal clean delete across restart.
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "w-norm",
                "~/proj/normal.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "del-norm",
                    "~/proj/normal.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );

            // Target 2 ( case 1): `~/proj/untracked_then_created.txt` untracked at decide time,
            // then created by tainted `agent-a` BEFORE delayed delete record arrives!
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "del-untracked",
                    "~/proj/untracked_then_created.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "w-after-del-decide",
                "~/proj/untracked_then_created.txt",
            )))
            .unwrap();

            // Target 3 ( case 2): `~/proj/version_bumped.txt` tracked at v1 during decide,
            // then overwritten by `agent-p` (version bumps to v2) BEFORE delayed delete record!
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "w-v1",
                "~/proj/version_bumped.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "del-v1",
                    "~/proj/version_bumped.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-p",
                "g1",
                KIND_REQUEST,
                "w-v2",
                "~/proj/version_bumped.txt",
            )))
            .unwrap();

            // Non-delete requests must NOT populate `admitted_requests` (only 3 delete permits).
            for i in 0..10 {
                svc.decide(DecideRequest::new(fs_read_event_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    &format!("non-del-{i}"),
                    "~/proj/readme.md",
                )))
                .unwrap();
            }
            assert_eq!(lock(&svc.admitted_requests).entries.len(), 3);
        }

        // Step 2: restart PDP and redeem all 3 permits (missing `file_meta`)!
        {
            let svc = open_svc(&db_path).unwrap();
            assert_eq!(
                lock(&svc.admitted_requests).entries.len(),
                3,
                "admitted delete permits must survive restart"
            );

            // 1) Normal delete succeeds across restart and cleans up `~/proj/normal.txt`.
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "del-norm",
                "~/proj/normal.txt",
            )))
            .expect("persisted delete permit allows record after restart");
            let r_norm = svc
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-r1",
                    "g2",
                    KIND_REQUEST,
                    "read-norm-after",
                    "~/proj/normal.txt",
                )))
                .unwrap();
            assert_eq!(r_norm.decision, DecisionKind::Allow);
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-r1",
                    "g2",
                    KIND_REQUEST,
                    "exfil-r1",
                    "evil.example",
                    10,
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow,
                "normal deleted file taint should be cleared"
            );

            // 2) Delayed delete for previously untracked path MUST NOT erase newly written object!
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "del-untracked",
                "~/proj/untracked_then_created.txt",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-r2",
                "g2",
                KIND_REQUEST,
                "read-untracked-after",
                "~/proj/untracked_then_created.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-r2",
                    "g2",
                    KIND_REQUEST,
                    "exfil-r2",
                    "evil.example",
                    10,
                )))
                .unwrap()
                .decision,
                DecisionKind::Deny,
                "delayed delete without file_meta must not wipe newly created object"
            );

            // 3) Delayed delete for version-bumped path MUST NOT erase v2 object!
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "del-v1",
                "~/proj/version_bumped.txt",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-r3",
                "g2",
                KIND_REQUEST,
                "read-v2-after",
                "~/proj/version_bumped.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-r3",
                    "g2",
                    KIND_REQUEST,
                    "exfil-r3",
                    "evil.example",
                    10,
                )))
                .unwrap()
                .decision,
                DecisionKind::Deny,
                "delayed delete without file_meta must not wipe version-bumped object"
            );
            assert_eq!(lock(&svc.admitted_requests).entries.len(), 0);
        }

        // Step 3: Corrupt META_ADMITTED_DELETES fails closed on startup!
        {
            let log = DurableLog::open(&db_path).unwrap();
            log.commit(&[dogwood_local_engine::Write::Meta {
                key: META_ADMITTED_DELETES,
                value: b"corrupt-json",
            }])
            .unwrap();
        }
        assert!(
            matches!(open_svc(&db_path), Err(PdpError::Storage(_))),
            "corrupt META_ADMITTED_DELETES must fail closed at startup"
        );
    }

    #[test]
    fn record_atomic_commit_zero_half_commit_on_429_and_503() {
        // 1. 429 GROUP_CAPACITY_EXCEEDED: zero IFC state mutation, zero permit consumption!
        let svc_cap = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                retention: RetentionConfig {
                    max_retained_events: 1,
                    ..RetentionConfig::default()
                },
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(example_registry()),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        // Fill the single retained event slot in group `g-cap`.
        svc_cap
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-fill",
                "g-cap",
                KIND_REQUEST,
                "fill-1",
                "~/proj/readme.md",
            )))
            .unwrap();
        let err_429 = svc_cap
            .record(RecordRequest::new(http_req_json(
                "agent-clean",
                "g-cap",
                KIND_RESPONSE,
                "rec-cap-1",
                "untrusted.example",
                10,
            )))
            .unwrap_err();
        assert_eq!(err_429.error.code, error_code::GROUP_CAPACITY_EXCEEDED);
        assert_eq!(err_429.status_code(), 429);
        // Confirm IFC did NOT attach `untrusted:web` (in memory OR on disk)!
        assert!(
            !svc_cap
                .taint
                .has_any_active_integrity_defect("agent-clean"),
            "429 record rejection must leave IFC state completely unchanged"
        );
        assert!(
            svc_cap
                .batch_log
                .log
                .get_meta(crate::taint::META_TAINT_STATE)
                .unwrap()
                .is_none(),
            "429 record rejection must not persist taint metadata"
        );

        // 2. 503 STORAGE_UNAVAILABLE (both fail_next_append and fail_next_meta) on `fs:delete`
        // leaves log offset, IFC object, and admitted delete permit completely intact!
        let svc = open_example_security_service(None);
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "a04-env",
            "~/proj/.env",
        )))
        .unwrap();
        svc.decide(DecideRequest::new(fs_write_req_json(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "a04-w",
            "~/proj/tainted.txt",
        )))
        .unwrap();
        svc.decide(DecideRequest::new(fs_delete_req_json(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            "a04-del",
            "~/proj/tainted.txt",
        )))
        .unwrap();
        let offset_before = svc.batch_log.log.next_offset();
        let del_rec = RecordRequest::new(fs_delete_req_json(
            "agent-clean",
            "g1",
            KIND_RESPONSE,
            "a04-del",
            "~/proj/tainted.txt",
        ));

        for inject_append in [true, false] {
            if inject_append {
                svc.batch_log
                    .fail_next_append
                    .store(true, Ordering::Relaxed);
            } else {
                svc.batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            }
            let err_503 = svc.record(del_rec.clone()).unwrap_err();
            assert_eq!(err_503.error.code, error_code::STORAGE_UNAVAILABLE);
            assert_eq!(svc.batch_log.log.next_offset(), offset_before);
            assert_eq!(
                lock(&svc.admitted_requests).entries.len(),
                1,
                "failed atomic record must preserve delete permit for retry"
            );
            assert!(
                svc.taint
                    .snapshot_fs_path_object("~/proj/tainted.txt")
                    .is_some(),
                "failed atomic record must preserve tainted file object"
            );
        }

        // Retry succeeds atomically: appends event, removes tainted object, consumes delete permit.
        let ok = svc.record(del_rec).expect("retry atomic record succeeds");
        assert!(ok.recorded);
        assert_eq!(svc.batch_log.log.next_offset(), offset_before + 1);
        assert_eq!(lock(&svc.admitted_requests).entries.len(), 0);
        assert!(
            svc.taint
                .snapshot_fs_path_object("~/proj/tainted.txt")
                .is_none()
        );
    }

    #[test]
    fn poisoned_blocks_concurrent_waiters_and_all_admin_write_apis() {
        let svc = Arc::new(open_example_security_service(None));

        // 1. Concurrent waiter blocked on `security_eval_lock` sees `poisoned_flag` immediately
        // upon wakeup (before inspecting/mutating any security state)!
        let guard = write(&svc.security_eval_lock);
        let svc_dec = Arc::clone(&svc);
        let t_dec = thread::spawn(move || {
            svc_dec.decide(DecideRequest::new(fs_read_event_json(
                "agent-w",
                "g1",
                KIND_REQUEST,
                "waiter-dec",
                "~/proj/readme.md",
            )))
        });
        let svc_rec = Arc::clone(&svc);
        let t_rec = thread::spawn(move || {
            svc_rec.record(RecordRequest::new(fs_read_event_json(
                "agent-w",
                "g1",
                KIND_RESPONSE,
                "waiter-rec",
                "~/proj/readme.md",
            )))
        });
        // Give both threads a brief moment to pass the pre-lock check and queue on `security_eval_lock`.
        thread::sleep(Duration::from_millis(20));
        svc.poisoned_flag.store(true, Ordering::Release);
        drop(guard);

        let err_dec = t_dec.join().unwrap().unwrap_err();
        assert_eq!(err_dec.error.code, error_code::AUTHORIZER_POISONED);
        let err_rec = t_rec.join().unwrap().unwrap_err();
        assert_eq!(err_rec.error.code, error_code::AUTHORIZER_POISONED);

        // 2. All 7 administrative write APIs fail closed with 503 AUTHORIZER_POISONED!
        assert_eq!(
            svc.issue_delegation_root(IssueDelegationRequest {
                origin: "u".to_string(),
                origin_group: None,
                task_id: "t-p".to_string(),
                to_agent: "a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["fs:read".to_string()],
                max_hops: 1,
                max_fanout: 1,
                max_total: 1,
                ttl_secs: 60,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec![],
            })
            .unwrap_err()
            .error
            .code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.quarantine_agent("a").unwrap_err().error.code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.close_task("t-p").unwrap_err().error.code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.advance_epoch("a", AdvanceEpochRequest { task_id: None })
                .unwrap_err()
                .error
                .code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.issue_approval(IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "o".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: "00".to_string(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: None,
                ttl_secs: 60,
            })
            .unwrap_err()
            .error
            .code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.declassify(
                Some("redactor"),
                DeclassifyRequest {
                    object_id: "o".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: "00".to_string(),
                    from_label: dbox_proto::TaintLabel::empty(),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "a".to_string(),
                    reason: "r".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .unwrap_err()
            .error
            .code,
            error_code::AUTHORIZER_POISONED
        );
        assert_eq!(
            svc.endorse(
                Some("redactor"),
                EndorseRequest {
                    object_id: "o".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: "00".to_string(),
                    remove_defects: vec!["untrusted:*".to_string()],
                    requester: "a".to_string(),
                    reason: "r".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .unwrap_err()
            .error
            .code,
            error_code::AUTHORIZER_POISONED
        );
    }

    #[test]
    fn ttl_quarantine_and_close_task_atomic_cross_module_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("a06.redb");
        let make_svc = |path: &std::path::Path| {
            let deleg = DelegationConfig::with_key("k1", b"a06-key-0123456789".to_vec());
            let mut sec = example_security_config(Some(deleg), None);
            sec.runtime_controls = Some(dbox_proto::RuntimeControlsConfig {
                max_task_ttl_secs: 60,
                ..dbox_proto::RuntimeControlsConfig::default()
            });
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(path.to_path_buf()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                sec,
            )
            .unwrap()
        };

        // 1. Atomic `close_task`: single failed `set_meta_batch` leaves BOTH delegation & taint open.
        {
            let svc = make_svc(&db_path);
            let root = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "t-close-atomic".to_string(),
                    to_agent: "agent-a".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec!["secret:env:*".to_string()],
                })
                .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::with_envelope(
                    fs_read_event_json("agent-a", "g1", KIND_REQUEST, "c1", "~/proj/.env"),
                    RequestEnvelope {
                        delegation_permit: Some(root.token.clone()),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );

            svc.batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let err = svc.close_task("t-close-atomic").unwrap_err();
            assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);
            // Both delegation AND taint MUST remain open (zero split state)!
            assert!(
                svc.delegation
                    .as_ref()
                    .unwrap()
                    .is_task_open("t-close-atomic", now_ns().max(svc.high_water())),
                "failed close_task batch must not close delegation task"
            );
            assert!(
                svc.taint
                    .ensure_tasks_not_closed("t-close-atomic")
                    .is_ok(),
                "failed close_task batch must not close taint task"
            );

            // Retry commits BOTH atomically in one transaction.
            svc.close_task("t-close-atomic").unwrap();
            assert!(
                !svc.delegation
                    .as_ref()
                    .unwrap()
                    .is_task_open("t-close-atomic", now_ns().max(svc.high_water()))
            );
            assert!(
                svc.taint
                    .ensure_tasks_not_closed("t-close-atomic")
                    .is_err()
            );

            // 2. Atomic TTL quarantine: failed `set_meta_batch` leaves BOTH taint & delegation unquarantined.
            let root_q = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "t-ttl-atomic".to_string(),
                    to_agent: "agent-q".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec!["secret:env:*".to_string()],
                })
                .unwrap();
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-q", "g1", KIND_REQUEST, "q1", "~/proj/.env"),
                RequestEnvelope {
                    delegation_permit: Some(root_q.token.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            // Advance high-water clock past 60s TTL (still within 600s token expiry).
            let past_ttl = svc.high_water() + 120 * NANOS_PER_SEC;
            svc.last_ts_ns.store(past_ttl, Ordering::Relaxed);

            svc.batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let err_q = svc
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json("agent-q", "g1", KIND_REQUEST, "q2", "~/proj/a"),
                    RequestEnvelope {
                        delegation_permit: Some(root_q.token.clone()),
                        ..Default::default()
                    },
                ))
                .unwrap_err();
            assert_eq!(err_q.error.code, error_code::STORAGE_UNAVAILABLE);
            // Neither taint nor delegation should be quarantined yet!
            assert!(
                !svc.taint_state(Some("agent-q"), Some("t-ttl-atomic"))
                    .unwrap()
                    .principals
                    .iter()
                    .any(|p| p.quarantined),
                "failed TTL quarantine batch must not quarantine taint"
            );

            // Retry commits BOTH taint quarantine AND delegation quarantine atomically.
            let denied_q = svc
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json("agent-q", "g1", KIND_REQUEST, "q3", "~/proj/a"),
                    RequestEnvelope {
                        delegation_permit: Some(root_q.token),
                        ..Default::default()
                    },
                ))
                .unwrap();
            assert_eq!(denied_q.decision, DecisionKind::Deny);
            assert!(
                svc.taint_state(Some("agent-q"), Some("t-ttl-atomic"))
                    .unwrap()
                    .principals
                    .iter()
                    .any(|p| p.quarantined)
            );
        }

        // Restart verifies both atomic close and atomic TTL quarantine persisted cleanly.
        let reopened = make_svc(&db_path);
        assert!(
            !reopened
                .delegation
                .as_ref()
                .unwrap()
                .is_task_open("t-close-atomic", now_ns().max(reopened.high_water()))
        );
        assert!(
            reopened
                .taint
                .ensure_tasks_not_closed("t-close-atomic")
                .is_err()
        );
        assert!(
            reopened
                .taint_state(Some("agent-q"), Some("t-ttl-atomic"))
                .unwrap()
                .principals
                .iter()
                .any(|p| p.quarantined)
        );
    }

    #[test]
    fn pdp_unauthenticated_handoff_contract_and_multi_hop_obligation_conflict() {
        let svc = open_example_security_service(None);

        // 1. Non-ambient principal (`redactor`) cannot perform tokenless `agent:handoff`.
        let err_non_amb = svc
            .decide(DecideRequest::new(handoff_req_json(
                "redactor", "g1", "agent-b", "g2", "default", "ho-na", None,
            )))
            .unwrap_err();
        assert_eq!(err_non_amb.error.code, error_code::DELEGATION_INVALID);

        // 2. Ambient principal with NO active obligations CAN perform tokenless `agent:handoff`
        // under pure IFC context and propagates its taint to the target!
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-free",
            "g1",
            KIND_REQUEST,
            "free-env",
            "~/proj/.env",
        )))
        .unwrap();
        assert_eq!(
            svc.decide(DecideRequest::new(handoff_req_json(
                "agent-free",
                "g1",
                "agent-recv",
                "g2",
                "default",
                "ho-free",
                None,
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc.decide(DecideRequest::new(http_req_json(
                "agent-recv",
                "g2",
                KIND_REQUEST,
                "recv-exfil",
                "evil.example",
                10,
            )))
            .unwrap()
            .decision,
            DecisionKind::Deny,
            "pure-IFC tokenless handoff must still propagate secret:env to target"
        );

        // 3. Ambient principal WITH an active obligation is blocked from tokenless handoff.
        let root_a = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "t-ho-1".to_string(),
                to_agent: "agent-ob".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["fs:read:path=~/proj/**".to_string()],
                max_hops: 3,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();
        let err_ob = svc
            .decide(DecideRequest::new(handoff_req_json(
                "agent-ob", "g1", "agent-b", "g2", "t-ho-1", "ho-ob", None,
            )))
            .unwrap_err();
        assert_eq!(err_ob.error.code, error_code::DELEGATION_INVALID);

        // 4. Multi-hop handoff conflicting with a second stricter obligation on `agent-ob` -> 403!
        svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "t-ho-strict".to_string(),
            to_agent: "agent-ob".to_string(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/public/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["public".to_string()],
        })
        .unwrap();
        let child_tok = dbox_proto::DelegationToken::decode(&root_a.token)
            .unwrap()
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "g2".to_string(),
                scopes: vec!["fs:read:path=~/proj/.env".to_string()],
                expires_at_ns: root_a.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let err_multi = svc
            .decide(DecideRequest::with_envelope(
                handoff_req_json(
                    "agent-ob",
                    "g1",
                    "agent-b",
                    "g2",
                    "t-ho-1",
                    "ho-multi-conflict",
                    None,
                ),
                RequestEnvelope {
                    delegation_permit: Some(child_tok),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_multi.error.code, error_code::DELEGATION_INVALID);
    }

    #[test]
    fn parse_legacy_ifc_config_toml_supports_ipv6_shorthand_and_rejects_malformed() {
        let mig = parse_legacy_ifc_config_toml(
            r#"
[[peers]]
host = "[::1]:443"
agent_id = "peer-v6-port"

[[peers]]
host = "::2"
agent_id = "peer-v6-bare"

[[peers]]
host = "[2001:db8::1]"
port = 8443
agent_id = "peer-v6-separate-port"

[[peers]]
host = "Agent-B.Internal.:8080"
agent_id = "peer-v4-host"
"#,
        )
        .expect("valid IPv6 and host:port peers should parse");
        let compiled = mig.registry.compile().expect("compile migrated registry");
        assert_eq!(
            compiled.find_peer("::1", Some(443)).unwrap().agent_id,
            "peer-v6-port"
        );
        assert_eq!(
            compiled.find_peer("::2", Some(9999)).unwrap().agent_id,
            "peer-v6-bare"
        );
        assert_eq!(
            compiled
                .find_peer("2001:db8::1", Some(8443))
                .unwrap()
                .agent_id,
            "peer-v6-separate-port"
        );
        assert_eq!(
            compiled
                .find_peer("agent-b.internal", Some(8080))
                .unwrap()
                .agent_id,
            "peer-v4-host"
        );

        // Overlapping endpoint ownership across distinct agents fails closed at compile time.
        assert!(
            parse_legacy_ifc_config_toml(
                r#"
[[peers]]
host = "[::1]:443"
agent_id = "peer-v6-port"

[[peers]]
host = "::1"
agent_id = "peer-v6-bare"
"#,
            )
            .is_err(),
            "overlapping IPv6 peer endpoints across distinct agents must fail closed"
        );

        // Verify malformed peer hosts fail closed.
        for bad in [
            "[[peers]]\nhost = \"[::1:443\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"api.internal:0\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"api.internal:99999\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"a:b:c\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"[::1]:443\"\nport = 443\nagent_id = \"p\"",
        ] {
            assert!(
                parse_legacy_ifc_config_toml(bad).is_err(),
                "expected malformed peer config to fail: {bad}"
            );
        }
    }

    #[test]
    fn explicit_token_with_multi_obligations_retains_taint_after_closing_primary_task() {
        let svc = open_example_security_service(None);
        let mk_root = |task_id: &str| IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: task_id.to_string(),
            to_agent: "agent-a".to_string(),
            to_group: "g1".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
                "fs:delete".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string(), "public".to_string()],
        };
        let t1 = svc.issue_delegation_root(mk_root("multi-ob-t1")).unwrap();
        let t2 = svc.issue_delegation_root(mk_root("multi-ob-t2")).unwrap();

        // With both T1 and T2 active, read `.env` and record untrusted HTTP response using EXPLICIT T1 token.
        let env_t1 = RequestEnvelope {
            delegation_permit: Some(t1.token.clone()),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-a", "g1", KIND_REQUEST, "r301-read", "~/proj/.env"),
                env_t1.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        svc.record(RecordRequest::with_envelope(
            http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "r301-rec-untrusted",
                "untrusted.example",
                10,
            ),
            env_t1,
        ))
        .unwrap();

        // Close T1: T2 MUST retain BOTH `secret:env` (from decide) and `untrusted:web` (from record)!
        svc.close_task("multi-ob-t1").unwrap();
        let st_t2 = svc
            .taint_state(Some("agent-a"), Some("multi-ob-t2"))
            .unwrap();
        assert_eq!(st_t2.principals.len(), 1);
        assert!(
            st_t2.principals[0].label.conf.contains("secret:env"),
            "closing T1 must not drop secret:env from active obligation T2"
        );
        assert!(
            st_t2.principals[0].label.integ.contains("untrusted:web"),
            "closing T1 must not drop untrusted:web recorded with explicit T1 token from T2"
        );

        let env_t2 = RequestEnvelope {
            delegation_permit: Some(t2.token),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "r301-exfil-t2",
                    "evil.example",
                    10,
                ),
                env_t2.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Deny,
            "T2 must continue blocking exfiltration after T1 closes"
        );
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_delete_req_json("agent-a", "g1", KIND_REQUEST, "r301-del-t2", "~/proj/tmp"),
                env_t2,
            ))
            .unwrap()
            .decision,
            DecisionKind::Deny,
            "T2 must continue blocking integrity-sensitive fs:delete after T1 closes"
        );
    }

    #[test]
    fn pdp_double_obligations_explicit_input_task_id_message_consistency() {
        let mut reg = example_registry();
        reg.resources.push(dbox_proto::ResourceRegistryEntry {
            id: "status-2bit-pdp".to_string(),
            enabled: true,
            description: String::new(),
            matchers: vec!["channel:status-2bit-pdp".to_string()],
            tags: Vec::new(),
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: Some(4),
            max_bits: Some(2.0),
        });
        let mut deleg = DelegationConfig::with_key("k1", b"r302-key-0123456789".to_vec());
        deleg.risk_threshold = 10;
        let policy =
            DELEGATION_AND_IFC_EXAMPLE.replace("context.dbox.risk >= 2", "context.dbox.risk >= 10");
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg),
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        let mk_root = |task_id: &str| IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: task_id.to_string(),
            to_agent: "agent-a".to_string(),
            to_group: "g1".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
                "agent:message".to_string(),
                "fs:delete".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string(), "public".to_string()],
        };
        let t1 = svc.issue_delegation_root(mk_root("msg-ob-t1")).unwrap();
        let _t2 = svc.issue_delegation_root(mk_root("msg-ob-t2")).unwrap();

        // Taint `agent-a` with both `secret:env` and `untrusted:web`.
        svc.decide(DecideRequest::with_envelope(
            fs_read_event_json("agent-a", "g1", KIND_REQUEST, "r302-env", "~/proj/.env"),
            RequestEnvelope {
                delegation_permit: Some(t1.token.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        svc.record(RecordRequest::with_envelope(
            http_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "r302-web",
                "untrusted.example",
                10,
            ),
            RequestEnvelope {
                delegation_permit: Some(t1.token.clone()),
                ..Default::default()
            },
        ))
        .unwrap();

        // Send `agent:message` to `agent-b` carrying EXPLICIT `input.task_id = "msg-ob-t1"` over
        // 2-bit typed channel (`enum_size = 4` -> 2.0 bits).
        let msg_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "r302-msg",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g2".to_string())),
                ("task_id", Value::String("msg-ob-t1".to_string())),
                ("message_id", Value::String("m-r302".to_string())),
                ("channel", Value::String("status-2bit-pdp".to_string())),
            ],
            None,
        ));
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                msg_ev,
                RequestEnvelope {
                    delegation_permit: Some(t1.token),
                    typed_channel: Some("status-2bit-pdp".to_string()),
                    typed_enum_size: Some(4),
                    ..Default::default()
                },
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );

        // Delegation obligations propagated to `agent-b` must match `[msg-ob-t1, msg-ob-t2]`.
        let b_obs = svc
            .delegation
            .as_ref()
            .unwrap()
            .active_obligation_task_ids("agent-b", now_ns().max(svc.high_water()));
        assert!(b_obs.contains(&"msg-ob-t1".to_string()));
        assert!(b_obs.contains(&"msg-ob-t2".to_string()));

        // Close T1: `agent-b` must still keep `untrusted:web` under T2 (while `secret:env` was
        // omitted because the 2-bit typed channel was metered only once)!
        svc.close_task("msg-ob-t1").unwrap();
        let b_t2 = svc.taint_state(Some("agent-b"), Some("msg-ob-t2")).unwrap();
        assert_eq!(b_t2.principals.len(), 1);
        assert!(
            b_t2.principals[0].label.conf.is_empty(),
            "typed channel metered once must omit conf"
        );
        assert!(
            b_t2.principals[0].label.integ.contains("untrusted:web"),
            "closing T1 must keep untrusted:web on receiver under T2"
        );
        assert_eq!(
            svc.decide(DecideRequest::new(fs_delete_req_json(
                "agent-b",
                "g2",
                KIND_REQUEST,
                "r302-b-del",
                "~/proj/tmp",
            )))
            .unwrap()
            .decision,
            DecisionKind::Deny,
            "receiver under T2 must remain blocked from destructive fs:delete"
        );
    }

    #[test]
    fn monotonic_object_version_blocks_delayed_delete_after_same_label_overwrite_and_recreate_across_restart()
     {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("r303.redb");
        let open_svc = |path: &std::path::Path| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(path.to_path_buf()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: Some(example_registry()),
                    ifc_enabled: true,
                    ..SecurityConfig::default()
                },
            )
            .unwrap()
        };

        let (v_same_1, v_same_2, v_rec_1);
        {
            let svc = open_svc(&db_path);
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r303-env",
                "~/proj/.env",
            )))
            .unwrap();

            // Scenario A: same-label overwrite before delayed delete record.
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r303-same-w1",
                "~/proj/same_label.txt",
            )))
            .unwrap();
            v_same_1 = svc
                .taint
                .snapshot_fs_path_object("~/proj/same_label.txt")
                .unwrap()
                .1;
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "r303-same-del",
                    "~/proj/same_label.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            // Overwrite with IDENTICAL label (`secret:env`) -> MUST bump monotonic global version!
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r303-same-w2",
                "~/proj/same_label.txt",
            )))
            .unwrap();
            v_same_2 = svc
                .taint
                .snapshot_fs_path_object("~/proj/same_label.txt")
                .unwrap()
                .1;
            assert!(
                v_same_2 > v_same_1,
                "same-label overwrite must allocate a strictly newer monotonic version"
            );

            // Scenario B: delete then recreate at same path across restart.
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r303-rec-w1",
                "~/proj/recreate.txt",
            )))
            .unwrap();
            v_rec_1 = svc
                .taint
                .snapshot_fs_path_object("~/proj/recreate.txt")
                .unwrap()
                .1;
            for req_id in ["r303-rec-del-1", "r303-rec-del-2"] {
                assert_eq!(
                    svc.decide(DecideRequest::new(fs_delete_req_json(
                        "agent-clean",
                        "g1",
                        KIND_REQUEST,
                        req_id,
                        "~/proj/recreate.txt",
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Allow
                );
            }
            // First delete genuinely removes the original object (`v_rec_1`).
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "r303-rec-del-1",
                "~/proj/recreate.txt",
            )))
            .unwrap();
            assert!(
                svc.taint
                    .snapshot_fs_path_object("~/proj/recreate.txt")
                    .is_none()
            );
        }

        // Restart PDP: persisted `next_object_version` prevents version reuse after deletion!
        {
            let svc = open_svc(&db_path);

            // Delayed delete for Scenario A MUST NOT wipe same-label overwritten object (`v_same_2`)!
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "r303-same-del",
                "~/proj/same_label.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.taint
                    .snapshot_fs_path_object("~/proj/same_label.txt")
                    .map(|(_, v)| v),
                Some(v_same_2),
                "delayed delete must not clear same-label overwritten object"
            );

            // Recreate `~/proj/recreate.txt` after restart -> MUST allocate strictly newer global version!
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r303-rec-w2",
                "~/proj/recreate.txt",
            )))
            .unwrap();
            let v_rec_2 = svc
                .taint
                .snapshot_fs_path_object("~/proj/recreate.txt")
                .unwrap()
                .1;
            assert!(
                v_rec_2 > v_rec_1,
                "recreated object after delete + restart must never reuse prior version"
            );

            // Delayed second delete permit (`r303-rec-del-2`, bound to `v_rec_1`) MUST NOT clear `v_rec_2`!
            svc.record(RecordRequest::new(fs_delete_req_json(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                "r303-rec-del-2",
                "~/proj/recreate.txt",
            )))
            .unwrap();
            assert_eq!(
                svc.taint
                    .snapshot_fs_path_object("~/proj/recreate.txt")
                    .map(|(_, v)| v),
                Some(v_rec_2),
                "delayed delete must not clear recreated object at same path"
            );

            // Verify clean reader still picks up `secret:env` from both preserved objects!
            for (agent, req_r, req_h, path) in [
                ("agent-r-same", "r-same", "h-same", "~/proj/same_label.txt"),
                ("agent-r-rec", "r-rec", "h-rec", "~/proj/recreate.txt"),
            ] {
                svc.decide(DecideRequest::new(fs_read_event_json(
                    agent,
                    "g2",
                    KIND_REQUEST,
                    req_r,
                    path,
                )))
                .unwrap();
                assert_eq!(
                    svc.decide(DecideRequest::new(http_req_json(
                        agent,
                        "g2",
                        KIND_REQUEST,
                        req_h,
                        "evil.example",
                        10,
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Deny,
                    "preserved object at {path} must continue blocking exfiltration"
                );
            }
        }
    }

    #[test]
    fn reconciled_delete_permits_persist_before_prune_and_consume_without_ifc() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("r304.redb");
        let open_with = |path: &std::path::Path, ifc_on: bool, retention_ns: i64| {
            let security = if ifc_on {
                SecurityConfig {
                    delegation: None,
                    registry: Some(example_registry()),
                    ifc_enabled: true,
                    ..SecurityConfig::default()
                }
            } else {
                SecurityConfig::default()
            };
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(path.to_path_buf()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    retention: RetentionConfig {
                        retention_ns,
                        ..RetentionConfig::default()
                    },
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                security,
            )
            .unwrap()
        };

        // 1. Sub-case A: Startup reconciliation persists pruned permit table BEFORE history pruning
        // so consumed permits never resurrect after retention trims historical delete records!
        let stale_permit_bytes;
        let del_ts_ns;
        {
            let svc = open_with(&db_path, true, 3_600 * NANOS_PER_SEC);
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "r304-reconcile",
                    "~/proj/f1.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            stale_permit_bytes = svc
                .batch_log
                .log
                .get_meta(META_ADMITTED_DELETES)
                .unwrap()
                .expect("persisted delete permit");
            let rec = svc
                .record(RecordRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    "r304-reconcile",
                    "~/proj/f1.txt",
                )))
                .unwrap();
            del_ts_ns = rec.ts_ns;
        }
        // Inject stale `META_ADMITTED_DELETES` containing the already-recorded delete permit to
        // simulate pre-reconciliation crash state while the delete record is still in the log.
        {
            let log = DurableLog::open(&db_path).unwrap();
            log.commit(&[dogwood_local_engine::Write::Meta {
                key: META_ADMITTED_DELETES,
                value: &stale_permit_bytes,
            }])
            .unwrap();
        }
        // Restart 1: startup reconciles `r304-reconcile` against retained log AND persists it!
        {
            let svc = open_with(&db_path, true, 3_600 * NANOS_PER_SEC);
            assert!(
                lock(&svc.admitted_requests).entries.is_empty(),
                "startup reconciliation must clear recorded delete permit"
            );
            let persisted_after = AdmittedDeleteStore::from_persisted(
                svc.batch_log.log.get_meta(META_ADMITTED_DELETES).unwrap(),
            )
            .unwrap();
            assert!(
                persisted_after.entries.is_empty(),
                "startup reconciliation must persist updated META_ADMITTED_DELETES to disk"
            );
            // Trigger history pruning past `del_ts_ns` so the historical `fs:delete::response` is removed!
            svc.batch_log
                .prune_expired(
                    del_ts_ns + 1,
                    del_ts_ns + 1,
                    RetentionConfig::default().prune_batch,
                    true,
                )
                .unwrap();
        }
        // Restart 2 (after history pruning): permit MUST stay gone and replay must return 403!
        {
            let svc = open_with(&db_path, true, 3_600 * NANOS_PER_SEC);
            assert!(
                lock(&svc.admitted_requests).entries.is_empty(),
                "reconciled permit must never resurrect after history pruning + restart"
            );
            let err = svc
                .record(RecordRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    "r304-reconcile",
                    "~/proj/f1.txt",
                )))
                .unwrap_err();
            assert_eq!(err.error.code, error_code::FORBIDDEN);
        }

        // 2. Sub-case B: Delete permit created with IFC on is still consumed & persisted on
        // `record` even when the server restarts with IFC disabled!
        let noifc_ts_ns;
        {
            let svc = open_with(&db_path, true, 3_600 * NANOS_PER_SEC);
            assert_eq!(
                svc.decide(DecideRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    "r304-noifc",
                    "~/proj/f2.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            assert_eq!(lock(&svc.admitted_requests).entries.len(), 1);
        }
        // Restart with IFC disabled, record the `fs:delete::response`, and prune history.
        {
            let svc_noifc = open_with(&db_path, false, 3_600 * NANOS_PER_SEC);
            assert_eq!(lock(&svc_noifc.admitted_requests).entries.len(), 1);
            let rec = svc_noifc
                .record(RecordRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    "r304-noifc",
                    "~/proj/f2.txt",
                )))
                .unwrap();
            noifc_ts_ns = rec.ts_ns;
            assert!(
                lock(&svc_noifc.admitted_requests).entries.is_empty(),
                "fs:delete record with IFC disabled must still consume existing delete permit"
            );
            svc_noifc
                .batch_log
                .prune_expired(
                    noifc_ts_ns + 1,
                    noifc_ts_ns + 1,
                    RetentionConfig::default().prune_batch,
                    true,
                )
                .unwrap();
        }
        // Re-enable IFC on restart: consumed permit must NOT resurrect!
        {
            let svc_ifc = open_with(&db_path, true, 3_600 * NANOS_PER_SEC);
            assert!(
                lock(&svc_ifc.admitted_requests).entries.is_empty(),
                "permit consumed while IFC was disabled must stay gone when IFC re-enables"
            );
            let err = svc_ifc
                .record(RecordRequest::new(fs_delete_req_json(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    "r304-noifc",
                    "~/proj/f2.txt",
                )))
                .unwrap_err();
            assert_eq!(err.error.code, error_code::FORBIDDEN);
        }
    }

    #[test]
    fn first_fanout_merges_into_single_set_meta_batch_and_denied_does_not_persist() {
        let dir = tempfile::tempdir().unwrap();
        let ifc_cfg = example_registry();
        let deleg_cfg = DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec());
        let svc = PdpService::open_with_security(
            PdpConfig {
                db_path: Some(dir.path().join("fanout_merge.redb")),
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg_cfg),
                registry: Some(ifc_cfg),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: Some(b"approval-secret-key".to_vec()),
            },
        )
        .expect("open service");

        let root = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "t-fanout-merge".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "agent:handoff".to_string(),
                ],
                max_hops: 2,
                max_fanout: 1,
                max_total: 2,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })
            .expect("issue root");

        // 1. Denied child token (out-of-scope http:request) must NOT commit metadata or consume fanout.
        let denied_child = dbox_proto::DelegationToken::decode(&root.token)
            .unwrap()
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "agent-c".to_string(),
                to_group: "g2".to_string(),
                scopes: vec!["fs:read:path=~/proj/*".to_string()],
                expires_at_ns: root.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let meta_before_deny = svc.metrics().meta_commit_txns;
        let denied_res = svc
            .decide(DecideRequest::with_envelope(
                http_req_json("agent-c", "g2", KIND_REQUEST, "r-den", "evil.example", 16),
                RequestEnvelope {
                    delegation_permit: Some(denied_child),
                    task_id: Some("t-fanout-merge".to_string()),
                    ..Default::default()
                },
            ))
            .expect("denied child decide");
        assert_eq!(denied_res.decision, DecisionKind::Deny);
        assert_eq!(
            svc.metrics().meta_commit_txns,
            meta_before_deny,
            "denied first-presentation request must not commit staged fanout metadata"
        );

        // 2. First-time allowed handoff carrying a fresh child token + taint prepropagation merges
        // fanout edge + handoff obligation + taint update into a SINGLE set_meta_batch txn.
        let ok_child = dbox_proto::DelegationToken::decode(&root.token)
            .unwrap()
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "g2".to_string(),
                scopes: vec!["fs:read:path=~/proj/*".to_string()],
                expires_at_ns: root.expires_at_ns - 20,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let commit_before_allow = svc.metrics().commit_txns;
        let meta_before_allow = svc.metrics().meta_commit_txns;
        let allow_res = svc
            .decide(DecideRequest::with_envelope(
                handoff_req_json(
                    "agent-a",
                    "g1",
                    "agent-b",
                    "g2",
                    "t-fanout-merge",
                    "r-ho-merge",
                    Some(&dbox_proto::sha256_hex(b"handoff-body")),
                ),
                RequestEnvelope {
                    delegation_permit: Some(ok_child),
                    task_id: Some("t-fanout-merge".to_string()),
                    ..Default::default()
                },
            ))
            .expect("allowed handoff decide");
        assert_eq!(allow_res.decision, DecisionKind::Allow);
        let m = svc.metrics();
        assert_eq!(
            m.commit_txns,
            commit_before_allow + 1,
            "event + fanout edge + obligation + taint must commit in 1 single redb txn"
        );
        assert_eq!(
            m.meta_commit_txns, meta_before_allow,
            "decide must not perform a separate standalone meta_commit_txns fsync"
        );
        assert!(m.deleg_state_bytes > 0);
        assert!(m.taint_state_bytes > 0);
    }

    #[test]
    fn ablation_switches_fault_injection_and_eng04_lockfree_taint_state() {
        let ifc_cfg = example_registry();

        let open_sec = |db: PathBuf,
                        policy: &str,
                        retention: RetentionConfig,
                        bench_options: SecurityBenchOptions| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(policy.to_string()),
                    retention,
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    bench_options,
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: Some(
                        DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec())
                            .with_non_ambient("redactor"),
                    ),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .expect("open security service")
        };

        // 1. `disable_obligations`: skips root obligation so tokenless out-of-scope action is allowed,
        // while explicit out-of-scope token is still rejected.
        let dir1 = tempfile::tempdir().unwrap();
        let prod = open_sec(
            dir1.path().join("prod.redb"),
            DELEGATION_AND_IFC_EXAMPLE,
            RetentionConfig::default(),
            SecurityBenchOptions::default(),
        );
        let no_ob = open_sec(
            dir1.path().join("no_ob.redb"),
            DELEGATION_AND_IFC_EXAMPLE,
            RetentionConfig::default(),
            SecurityBenchOptions {
                disable_obligations: true,
                ..SecurityBenchOptions::default()
            },
        );
        for (svc, expect_tokenless) in [(&prod, DecisionKind::Deny), (&no_ob, DecisionKind::Allow)]
        {
            let root = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "t-ob".to_string(),
                    to_agent: "agent-a".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec![],
                })
                .unwrap();
            let tokenless = svc
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "r-ob-1",
                    "public.example",
                    16,
                )))
                .unwrap();
            assert_eq!(tokenless.decision, expect_tokenless);
            let explicit = svc
                .decide(DecideRequest::with_envelope(
                    http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "r-ob-2",
                        "public.example",
                        16,
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(root.token),
                        task_id: Some("t-ob".to_string()),
                        ..Default::default()
                    },
                ))
                .unwrap();
            assert_eq!(explicit.decision, DecisionKind::Deny);
        }

        // 2. `disable_cedar_nt`: skips upstream non-temporal policy re-check.
        let upstream_deny_policy = format!(
            "{DELEGATION_AND_IFC_EXAMPLE}\n@id(\"deny_g1_http\")\nforbid (principal, action == Box::Action::\"http:request\", resource == Box::Resource::\"g1\");\n"
        );
        let dir2 = tempfile::tempdir().unwrap();
        let prod_nt = open_sec(
            dir2.path().join("prod_nt.redb"),
            &upstream_deny_policy,
            RetentionConfig::default(),
            SecurityBenchOptions::default(),
        );
        let no_nt = open_sec(
            dir2.path().join("no_nt.redb"),
            &upstream_deny_policy,
            RetentionConfig::default(),
            SecurityBenchOptions {
                disable_cedar_nt: true,
                ..SecurityBenchOptions::default()
            },
        );
        for (svc, expected) in [
            (&prod_nt, DecisionKind::Deny),
            (&no_nt, DecisionKind::Allow),
        ] {
            let root = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "t-nt".to_string(),
                    to_agent: "agent-a".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec!["http:request".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec![],
                })
                .unwrap();
            let child = dbox_proto::DelegationToken::decode(&root.token)
                .unwrap()
                .attenuate(dbox_proto::DelegationCaveat {
                    to_agent: "agent-b".to_string(),
                    to_group: "g2".to_string(),
                    scopes: vec!["http:request".to_string()],
                    expires_at_ns: root.expires_at_ns - 10,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .unwrap()
                .encode()
                .unwrap();
            let res = svc
                .decide(DecideRequest::with_envelope(
                    http_req_json(
                        "agent-b",
                        "g2",
                        KIND_REQUEST,
                        "r-nt-1",
                        "public.example",
                        16,
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(child),
                        task_id: Some("t-nt".to_string()),
                        ..Default::default()
                    },
                ))
                .unwrap();
            assert_eq!(res.decision, expected);
        }

        // 3. `post_record_propagation`: skips pre-propagation on decide, propagates on record,
        // and clears in-memory + persisted taint on time-based log pruning.
        let dir3 = tempfile::tempdir().unwrap();
        let pr_db = dir3.path().join("post_record.redb");
        let pr_ret = RetentionConfig {
            retention_ns: 1_000_000_000,
            ..RetentionConfig::default()
        };
        let pr_opts = SecurityBenchOptions {
            post_record_propagation: true,
            ..SecurityBenchOptions::default()
        };
        {
            let pr_svc = open_sec(pr_db.clone(), DELEGATION_AND_IFC_EXAMPLE, pr_ret, pr_opts);
            assert_eq!(
                pr_svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "r-pr-1",
                        "~/proj/.env",
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            // Before `/v1/record`: TOCTOU window allows exfiltration.
            assert_eq!(
                pr_svc
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "r-pr-2",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            // Record response -> now taint propagates and subsequent exfiltration is denied.
            pr_svc
                .record(RecordRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "r-pr-1",
                    "~/proj/.env",
                )))
                .unwrap();
            assert_eq!(
                pr_svc
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "r-pr-3",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Deny
            );
            // Advance watermark past retention window -> pruning clears in-memory and on-disk taint.
            pr_svc
                .last_ts_ns
                .fetch_add(pr_ret.retention_ns + 10, Ordering::Relaxed);
            assert_eq!(
                pr_svc
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "r-pr-4",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
        }
        {
            let reopened = open_sec(pr_db, DELEGATION_AND_IFC_EXAMPLE, pr_ret, pr_opts);
            assert_eq!(
                reopened
                    .taint_state(Some("agent-a"), None)
                    .unwrap()
                    .tainted_principal_count,
                0
            );
        }

        // 4. `disable_boundary_controls`: metadata reads taint with full content label,
        // typed_channels disabled, authorized sinks treated as strict public (clear=[], tol=[]),
        // and advance_epoch/declassify rejected.
        let dir4 = tempfile::tempdir().unwrap();
        let naive = open_sec(
            dir4.path().join("naive.redb"),
            DELEGATION_AND_IFC_EXAMPLE,
            RetentionConfig::default(),
            SecurityBenchOptions {
                disable_boundary_controls: true,
                ..SecurityBenchOptions::default()
            },
        );
        let meta_read = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_READ,
            KIND_REQUEST,
            "r-naive-meta",
            &[
                ("path", Value::String("~/proj/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_metadata"),
                ),
            ],
            None,
        ));
        assert_eq!(
            naive
                .decide(DecideRequest::new(meta_read))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Vault is normally authorized for `secret:env`, but naive mode denies it.
        assert_eq!(
            naive
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "r-naive-vault",
                    "vault.internal",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );
        // Typed channel `task_status` no longer strips `conf`; `agent-b` inherits `secret:env`.
        let typed_msg = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "r-naive-typed",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g2".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("m-naive-1".to_string())),
                ("channel", Value::String("task_status".to_string())),
            ],
            None,
        ));
        assert_eq!(
            naive
                .decide(DecideRequest::with_envelope(
                    typed_msg,
                    RequestEnvelope {
                        typed_channel: Some("task_status".to_string()),
                        typed_enum_size: Some(3),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            naive
                .decide(DecideRequest::new(http_req_json(
                    "agent-b",
                    "g2",
                    KIND_REQUEST,
                    "r-naive-b",
                    "vault.internal",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );
        let epoch_err = naive
            .advance_epoch("agent-a", dbox_proto::AdvanceEpochRequest { task_id: None })
            .expect_err("advance_epoch must fail when boundary controls disabled");
        assert_eq!(epoch_err.error.code, error_code::FORBIDDEN);
        let decl_err = naive
            .declassify(
                None,
                dbox_proto::DeclassifyRequest {
                    object_id: "m-naive-1".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: "deadbeef".to_string(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "try".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("declassify must fail when boundary controls disabled");
        assert_eq!(decl_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 5. Public fault injection hooks (`inject_next_meta_failure`, `inject_meta_failure_on_nth`,
        // `inject_next_append_failure`) +  lock-free `taint_state`.
        let dir5 = tempfile::tempdir().unwrap();
        let fault_svc = open_sec(
            dir5.path().join("fault.redb"),
            DELEGATION_AND_IFC_EXAMPLE,
            RetentionConfig::default(),
            SecurityBenchOptions::default(),
        );
        // `taint_state` must succeed while `security_eval_lock` is held on the same thread.
        {
            let _held = write(&fault_svc.security_eval_lock);
            let ts = fault_svc
                .taint_state(None, None)
                .expect("lock-free taint_state");
            assert_eq!(ts.tainted_principal_count, 0);
        }

        fault_svc.inject_next_meta_failure();
        let err = fault_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-f1",
                "g1",
                KIND_REQUEST,
                "r-f-meta1",
                "~/proj/.env",
            )))
            .expect_err("injected meta failure must fail closed");
        assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);

        fault_svc.inject_meta_failure_on_nth(2);
        assert_eq!(
            fault_svc
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-f2",
                    "g1",
                    KIND_REQUEST,
                    "r-f-meta2a",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let err2 = fault_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-f3",
                "g1",
                KIND_REQUEST,
                "r-f-meta2b",
                "~/proj/.env",
            )))
            .expect_err("2nd meta commit must fail");
        assert_eq!(err2.error.code, error_code::STORAGE_UNAVAILABLE);

        fault_svc.inject_next_append_failure();
        let err3 = fault_svc
            .decide(DecideRequest::new(http_req_json(
                "agent-clean",
                "g1",
                KIND_REQUEST,
                "r-f-app",
                "public.example",
                16,
            )))
            .expect_err("injected append failure must fail closed");
        assert_eq!(err3.error.code, error_code::STORAGE_UNAVAILABLE);

        // Poisoned service must still fail closed on `taint_state`.
        fault_svc.poisoned_flag.store(true, Ordering::Release);
        let poisoned_err = fault_svc
            .taint_state(None, None)
            .expect_err("poisoned service must reject taint_state");
        assert_eq!(poisoned_err.error.code, error_code::AUTHORIZER_POISONED);
    }

    #[test]
    fn pdp_rejects_monolithic_on_sharded_and_migrates_legacy_to_sharded() {
        let ifc_cfg = example_registry();
        let open_with_mode = |db: PathBuf, monolithic: bool| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    bench_options: SecurityBenchOptions {
                        monolithic_taint_meta: monolithic,
                        ..SecurityBenchOptions::default()
                    },
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"secret-k1-0123456789".to_vec(),
                    )),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
        };

        // 1. Existing sharded DB must fail closed when reopened with `monolithic_taint_meta = true`.
        let dir1 = tempfile::tempdir().unwrap();
        let sharded_db = dir1.path().join("sharded.redb");
        {
            let svc = open_with_mode(sharded_db.clone(), false).expect("open sharded");
            assert_eq!(
                svc.decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "r-s1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            assert_eq!(
                svc.decide(DecideRequest::new(fs_write_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "r-s2",
                    "~/proj/sharded_out.txt",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
        }
        let err = match open_with_mode(sharded_db, true) {
            Ok(_) => panic!("opening sharded DB in monolithic mode must fail closed"),
            Err(err) => err,
        };
        assert!(
            matches!(&err, PdpError::Storage(msg) if msg.contains("cannot open sharded taint database in monolithic_taint_meta mode")),
            "expected PdpError::Storage for mode mismatch, got: {err:?}"
        );

        // 2. Legacy monolithic DB migrates losslessly to sharded on first commit and survives restart.
        let dir2 = tempfile::tempdir().unwrap();
        let mig_db = dir2.path().join("legacy_mig.redb");
        {
            let mono_svc = open_with_mode(mig_db.clone(), true).expect("open legacy monolithic");
            mono_svc
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-legacy",
                    "g1",
                    KIND_REQUEST,
                    "r-l1",
                    "~/proj/.env",
                )))
                .unwrap();
            mono_svc
                .decide(DecideRequest::new(fs_write_req_json(
                    "agent-legacy",
                    "g1",
                    KIND_REQUEST,
                    "r-l2",
                    "~/proj/legacy_a.txt",
                )))
                .unwrap();
            mono_svc
                .decide(DecideRequest::with_envelope(
                    fs_write_req_json(
                        "agent-legacy",
                        "g1",
                        KIND_REQUEST,
                        "r-l3",
                        "~/proj/legacy_b.txt",
                    ),
                    RequestEnvelope {
                        file_meta: Some(dbox_proto::FileObjectMeta::new(3, 303, 1)),
                        ..Default::default()
                    },
                ))
                .unwrap();
        }
        let snap_after_mig;
        {
            let sharded_svc = open_with_mode(mig_db.clone(), false).expect("migrate to sharded");
            assert_eq!(
                sharded_svc
                    .decide(DecideRequest::new(fs_write_req_json(
                        "agent-legacy",
                        "g1",
                        KIND_REQUEST,
                        "r-l4",
                        "~/proj/post_mig.txt",
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            snap_after_mig = sharded_svc.debug_security_snapshot();
        }
        {
            let reopened = open_with_mode(mig_db.clone(), false).expect("reopen migrated sharded");
            assert_eq!(reopened.debug_security_snapshot(), snap_after_mig);
            assert!(
                reopened
                    .debug_security_snapshot()
                    .objects
                    .contains_key("path:~/proj/legacy_a.txt")
            );
            assert!(
                reopened
                    .debug_security_snapshot()
                    .objects
                    .contains_key("inode:3:303:1")
            );
            assert!(
                reopened
                    .debug_security_snapshot()
                    .objects
                    .contains_key("path:~/proj/post_mig.txt")
            );
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-legacy",
                        "g1",
                        KIND_REQUEST,
                        "r-l-exfil",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Deny
            );
        }
        assert!(matches!(
            open_with_mode(mig_db, true),
            Err(PdpError::Storage(msg)) if msg.contains("cannot open sharded taint database in monolithic_taint_meta mode")
        ));
    }

    #[test]
    fn pdp_rejects_missing_nonempty_taint_bucket_on_restart() {
        let ifc_cfg = example_registry();
        let open_sharded = |db: PathBuf| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: None,
                },
            )
        };

        let dir = tempfile::tempdir().unwrap();
        let db1 = dir.path().join("source.redb");
        {
            let svc = open_sharded(db1.clone()).expect("open sharded pdp");
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r-a2-1",
                "~/proj/.env",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r-a2-2",
                "~/proj/single_bucket.txt",
            )))
            .unwrap();
        }

        // Copy only `dbox.taint.core` (and policy metadata) into a second DB without the
        // non-empty object bucket, replicating deletion of the bucket key.
        let db_missing_bucket = dir.path().join("missing_bucket.redb");
        let bucket_idx;
        {
            let src = DurableLog::open(&db1).unwrap();
            let core_bytes = src
                .get_meta(crate::taint::META_TAINT_CORE)
                .unwrap()
                .expect("dbox.taint.core exists");
            let mut present_idx = Vec::new();
            for i in 0..crate::taint::TAINT_BUCKET_COUNT {
                if src
                    .get_meta(&crate::taint::taint_bucket_key(i))
                    .unwrap()
                    .is_some()
                {
                    present_idx.push(i);
                }
            }
            assert!(
                !present_idx.is_empty() && present_idx.len() <= 2,
                "expected 1-2 non-empty buckets (principal + object), got {}",
                present_idx.len()
            );
            bucket_idx = present_idx[0];

            let dst = DurableLog::open(&db_missing_bucket).unwrap();
            dst.commit(&[dogwood_local_engine::Write::Meta {
                key: crate::taint::META_TAINT_CORE,
                value: &core_bytes,
            }])
            .unwrap();
        }

        let err_missing = match open_sharded(db_missing_bucket) {
            Ok(_) => panic!("reopening PdpService with missing non-empty bucket must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(&err_missing, PdpError::Storage(msg) if msg.contains("missing non-empty taint bucket")),
            "expected storage error for missing bucket, got: {err_missing:?}"
        );

        // Overwriting the non-empty bucket with an empty bucket payload must also fail closed.
        {
            let log = DurableLog::open(&db1).unwrap();
            let empty_bucket = br#"{"v":1,"bucket":{"objects":[],"declassified_hashes":[],"path_index":{},"object_index":{}}}"#;
            let key = crate::taint::taint_bucket_key(bucket_idx);
            log.commit(&[dogwood_local_engine::Write::Meta {
                key: &key,
                value: empty_bucket,
            }])
            .unwrap();
        }
        let err_empty = match open_sharded(db1) {
            Ok(_) => panic!("reopening PdpService with emptied non-empty bucket must fail"),
            Err(err) => err,
        };
        assert!(
            matches!(&err_empty, PdpError::Storage(msg) if msg.contains("missing non-empty taint bucket")),
            "expected storage error for emptied bucket, got: {err_empty:?}"
        );
    }

    #[test]
    fn issue_delegation_root_rejects_reclaimed_ifc_closed_task() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hardening.redb");
        let ifc_cfg = example_registry();
        let retention = RetentionConfig {
            retention_ns: 5 * NANOS_PER_SEC,
            ..RetentionConfig::default()
        };
        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db.clone()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    retention,
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"secret-k1-0123456789".to_vec(),
                    )),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .expect("open service")
        };

        let make_root_req = |task_id: &str, ttl_secs: u64| IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: task_id.to_string(),
            to_agent: "agent-a".to_string(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        };

        {
            let svc = open_svc();
            let root_one = svc
                .issue_delegation_root(make_root_req("one", 1))
                .expect("issue task one");
            svc.close_task("one").expect("close task one");

            // Advance server watermark beyond `expires_at_ns + retention_ns` so delegation prunes `one`.
            let past_reclaim = root_one
                .expires_at_ns
                .saturating_add(retention.retention_ns)
                .saturating_add(5 * NANOS_PER_SEC);
            svc.last_ts_ns.store(past_reclaim, Ordering::Relaxed);

            // Issuing another task triggers `prune_expired_temp_state`, reclaiming `one` from delegation.
            svc.issue_delegation_root(make_root_req("two", 60))
                .expect("issue task two triggers reclaim");
            let snap = svc.debug_security_snapshot();
            assert!(
                !snap.open_tasks.contains(&"one".to_string())
                    && !snap.closed_tasks.contains(&"one".to_string()),
                "task 'one' must be reclaimed from delegation metadata"
            );
            assert!(
                snap.taint_closed_tasks.contains(&"one".to_string()),
                "task 'one' must remain in taint_closed_tasks"
            );

            // Re-issuing permanently IFC-closed task `one` must be rejected with 403 DELEGATION_REVOKED.
            let err = svc
                .issue_delegation_root(make_root_req("one", 60))
                .expect_err("re-issuing IFC-closed task must fail");
            assert_eq!(err.status_code(), 403);
            assert_eq!(err.error.code, error_code::DELEGATION_REVOKED);
        }

        // Rejection persists across restart.
        {
            let reopened = open_svc();
            let err = reopened
                .issue_delegation_root(make_root_req("one", 60))
                .expect_err("re-issuing IFC-closed task must stay rejected after restart");
            assert_eq!(err.status_code(), 403);
            assert_eq!(err.error.code, error_code::DELEGATION_REVOKED);
        }
    }

    #[test]
    fn taint_state_bytes_vs_meta_written_bytes_at_500_objects() {
        let reg_cfg = example_registry();

        let open_mode = |db: PathBuf, monolithic: bool| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    bench_options: SecurityBenchOptions {
                        monolithic_taint_meta: monolithic,
                        ..SecurityBenchOptions::default()
                    },
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: None,
                    registry: Some(reg_cfg.clone()),
                    legacy_sources: Vec::new(),
                    runtime_controls: Some(dbox_proto::RuntimeControlsConfig {
                        max_objects: 2_000,
                        ..dbox_proto::RuntimeControlsConfig::default()
                    }),
                    ifc_enabled: true,
                    approval_key: None,
                },
            )
            .expect("open service")
        };

        let dir = tempfile::tempdir().unwrap();
        let sharded_db = dir.path().join("sharded_500.redb");
        let mono_db = dir.path().join("mono_500.redb");
        let sharded = open_mode(sharded_db.clone(), false);
        let mono = open_mode(mono_db, true);

        // Taint `agent-w` and populate N = 500 tracked objects in both modes.
        for svc in [&sharded, &mono] {
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-w",
                "g1",
                KIND_REQUEST,
                "seed-env",
                "~/proj/.env",
            )))
            .unwrap();
            for i in 0..500usize {
                let p = format!("~/proj/obj_{i:04}.txt");
                svc.decide(DecideRequest::new(fs_write_req_json(
                    "agent-w",
                    "g1",
                    KIND_REQUEST,
                    &format!("seed-w-{i}"),
                    &p,
                )))
                .unwrap();
            }
        }

        // Fastpath: already-tainted agent repeating read of a tainted object -> 0 clones, 0 written bytes.
        let before_fast = sharded.metrics();
        assert_eq!(
            sharded
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-w",
                    "g1",
                    KIND_REQUEST,
                    "fast-read-1",
                    "~/proj/obj_0000.txt",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let after_fast = sharded.metrics();
        assert_eq!(
            after_fast.taint_clone_count, before_fast.taint_clone_count,
            "fastpath must perform zero taint clones"
        );
        assert_eq!(
            after_fast.taint_meta_written_bytes, before_fast.taint_meta_written_bytes,
            "fastpath must write strictly 0 taint metadata bytes"
        );

        // Single mutate: compare incremental `taint_meta_written_bytes` vs full `taint_state_bytes`.
        let sharded_before = sharded.metrics();
        let mono_before = mono.metrics();
        sharded
            .decide(DecideRequest::new(fs_write_req_json(
                "agent-w",
                "g1",
                KIND_REQUEST,
                "mut-probe",
                "~/proj/mut_probe.txt",
            )))
            .unwrap();
        mono.decide(DecideRequest::new(fs_write_req_json(
            "agent-w",
            "g1",
            KIND_REQUEST,
            "mut-probe",
            "~/proj/mut_probe.txt",
        )))
        .unwrap();
        let sharded_after = sharded.metrics();
        let mono_after = mono.metrics();

        let sharded_written_delta =
            sharded_after.taint_meta_written_bytes - sharded_before.taint_meta_written_bytes;
        let mono_written_delta =
            mono_after.taint_meta_written_bytes - mono_before.taint_meta_written_bytes;

        assert!(sharded_written_delta > 0);
        // Full persisted size scales with all 500 objects across all 64 buckets, not 1 dirty bucket.
        assert!(
            sharded_after.taint_state_bytes >= mono_after.taint_state_bytes / 2,
            "sharded taint_state_bytes ({}) must reflect full 500-object persisted state (mono={})",
            sharded_after.taint_state_bytes,
            mono_after.taint_state_bytes
        );
        assert!(
            sharded_after.taint_state_bytes >= sharded_written_delta.saturating_mul(15),
            "full taint_state_bytes ({}) must far exceed single-mutate written delta ({})",
            sharded_after.taint_state_bytes,
            sharded_written_delta
        );
        assert!(
            mono_written_delta >= sharded_written_delta.saturating_mul(15),
            "monolithic write delta ({mono_written_delta} B) must be >= 15x sharded write delta ({sharded_written_delta} B)"
        );

        // Restart preserves exact full `taint_state_bytes` and resets cumulative `taint_meta_written_bytes` to 0.
        let expected_full_bytes = sharded_after.taint_state_bytes;
        drop(sharded);
        let reopened = open_mode(sharded_db, false);
        let m_reopened = reopened.metrics();
        assert_eq!(m_reopened.taint_state_bytes, expected_full_bytes);
        assert_eq!(m_reopened.taint_meta_written_bytes, 0);
    }

    #[test]
    fn debug_security_snapshot_captures_all_keys_delegation_and_lock_safety() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hardening.redb");
        let mut ifc_cfg = example_registry();
        if let Some(kv) = ifc_cfg.resources.iter_mut().find(|r| r.id == "kv-internal") {
            kv.tags.push("res:cleared_sink".to_string());
        }
        let snap_policy = format!(
            "{DELEGATION_AND_IFC_EXAMPLE}\n@id(\"shell_spawn\")\npermit (principal, action == Box::Action::\"shell:spawn\", resource);\n"
        );
        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db.clone()),
                    initial_policy: Some(snap_policy.clone()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(
                        DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec())
                            .with_non_ambient("redactor"),
                    ),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .expect("open service")
        };

        let snap_before_restart;
        {
            let svc = open_svc();
            // Open two delegation tasks, close one so open/closed/obligations/revoked/taint_closed
            // are all populated with concrete values.
            let t_open = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: Some("org-root".to_string()),
                    task_id: "t-open".to_string(),
                    to_agent: "agent-b".to_string(),
                    to_group: "g2".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 3,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec![
                        "secret:db".to_string(),
                        "pii:*".to_string(),
                        "secret:db".to_string(),
                    ],
                })
                .unwrap();
            let t_close = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "t-closed".to_string(),
                    to_agent: "agent-c".to_string(),
                    to_group: "g2".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec![],
                })
                .unwrap();
            svc.close_task("t-closed").unwrap();
            svc.quarantine_agent("agent-b").unwrap();

            // Taint `agent-a` and create Path, Inode, Message, External, Mount objects +
            // declassified hash + typed channel bits.
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "s-env",
                "~/proj/.env",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "s-path",
                "~/proj/plain.txt",
            )))
            .unwrap();
            svc.decide(DecideRequest::with_envelope(
                fs_write_req_json("agent-a", "g1", KIND_REQUEST, "s-inode", "~/proj/ino.txt"),
                RequestEnvelope {
                    file_meta: Some(dbox_proto::FileObjectMeta::new(9, 909, 2)),
                    ..Default::default()
                },
            ))
            .unwrap();
            let msg_sha = dbox_proto::sha256_hex(b"typed-msg");
            let typed_msg = event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_AGENT_MESSAGE,
                KIND_REQUEST,
                "s-msg",
                &[
                    ("from_agent", Value::String("agent-a".to_string())),
                    ("to_agent", Value::String("agent-d".to_string())),
                    ("to_group", Value::String("g2".to_string())),
                    ("task_id", Value::String("default".to_string())),
                    ("message_id", Value::String("m-snap-1".to_string())),
                    ("channel", Value::String("task_status".to_string())),
                ],
                None,
            ));
            assert_eq!(
                svc.decide(DecideRequest::with_envelope(
                    typed_msg,
                    RequestEnvelope {
                        content_sha256: Some(msg_sha.clone()),
                        typed_channel: Some("task_status".to_string()),
                        typed_enum_size: Some(2),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            let ext_put = event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_HTTP_REQUEST,
                KIND_REQUEST,
                "s-ext",
                &[
                    ("host", Value::String("kv.internal".to_string())),
                    ("port", Value::Int(443)),
                    ("method", Value::String("PUT".to_string())),
                    ("path", Value::String("/snap/k1".to_string())),
                    ("body_bytes", Value::Int(16)),
                    ("intercepted", Value::Bool(true)),
                ],
                None,
            ));
            assert_eq!(
                svc.decide(DecideRequest::new(ext_put)).unwrap().decision,
                DecisionKind::Allow
            );
            let sh_spawn = event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                dbox_proto::ACTION_SHELL_SPAWN,
                KIND_REQUEST,
                "s-mount",
                &[
                    ("command", Value::String("echo x".to_string())),
                    ("program", Value::String("echo".to_string())),
                    ("program_path", Value::String("/bin/echo".to_string())),
                    ("credential_reads", Value::Array(vec![])),
                    ("arg_count", Value::Int(1)),
                    ("cwd", Value::String("/mnt/snap".to_string())),
                ],
                None,
            ));
            let spawn_res = svc
                .decide(DecideRequest::with_envelope(
                    sh_spawn,
                    RequestEnvelope {
                        writable_mounts: Some(vec!["/mnt/snap".to_string()]),
                        ..Default::default()
                    },
                ))
                .unwrap();
            assert_eq!(
                spawn_res.decision,
                DecisionKind::Allow,
                "shell:spawn denied: {spawn_res:?}"
            );

            // Declassify file hash on `~/proj/plain.txt`.
            let file_sha = dbox_proto::sha256_hex(b"redacted-plain");
            let approval = svc
                .issue_approval(IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "~/proj/plain.txt".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: file_sha.clone(),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: Some("agent-clean".to_string()),
                    ttl_secs: 120,
                })
                .unwrap();
            svc.declassify(
                None,
                DeclassifyRequest {
                    object_id: "~/proj/plain.txt".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: file_sha.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "snapshot-check".to_string(),
                    release_approval: Some(approval.release_approval),
                    delegation_permit: None,
                },
            )
            .unwrap();

            // Must be callable while `security_eval_lock` is held (acyclic lock order).
            {
                let _held = write(&svc.security_eval_lock);
                snap_before_restart = svc.debug_security_snapshot();
            }

            assert!(
                snap_before_restart
                    .objects
                    .contains_key("path:~/proj/plain.txt")
            );
            assert!(snap_before_restart.objects.contains_key("inode:9:909:2"));
            assert!(
                snap_before_restart
                    .objects
                    .contains_key(&format!("msg:{msg_sha}"))
            );
            assert!(
                snap_before_restart
                    .objects
                    .contains_key("ext:kv.internal:/snap/k1")
            );
            assert!(snap_before_restart.objects.contains_key("mount:/mnt/snap"));
            assert_eq!(
                snap_before_restart.path_index.get("~/proj/ino.txt"),
                Some(&"inode:9:909:2".to_string())
            );
            assert_eq!(
                snap_before_restart
                    .declassified_hashes
                    .get("path:~/proj/plain.txt"),
                Some(&(file_sha, Vec::new(), Vec::new()))
            );
            assert_eq!(
                snap_before_restart
                    .typed_channel_bits
                    .get("agent-a:0:task_status"),
                Some(&1_000_000)
            );
            assert_eq!(
                snap_before_restart.taint_closed_tasks,
                vec!["t-closed".to_string()]
            );
            assert_eq!(snap_before_restart.open_tasks, vec!["t-open".to_string()]);
            assert_eq!(
                snap_before_restart.closed_tasks,
                vec!["t-closed".to_string()]
            );
            assert_eq!(
                snap_before_restart.active_obligations.get("agent-b"),
                Some(&vec![ObligationSnapshot {
                    task_id: "t-open".to_string(),
                    root_nonce: t_open.nonce.clone(),
                    origin_agent: "user-alice".to_string(),
                    origin_group: "org-root".to_string(),
                    clearance_patterns: vec!["pii:*".to_string(), "secret:db".to_string()],
                    max_remaining_hops: 2,
                    risk_score: 100,
                    expires_at_ns: t_open.expires_at_ns,
                }])
            );
            assert!(
                !snap_before_restart
                    .active_obligations
                    .contains_key("agent-c")
            );
            assert_eq!(snap_before_restart.revoked_nonces, vec![t_close.nonce]);
        }

        let reopened = open_svc();
        assert_eq!(reopened.debug_security_snapshot(), snap_before_restart);
    }

    #[test]
    fn pdp_rejects_out_of_range_and_malformed_bucket_keys_in_both_modes() {
        let ifc_cfg = example_registry();
        let dir = tempfile::tempdir().unwrap();

        for bad_key in [
            "dbox.taint.bucket.64",
            "dbox.taint.bucket.bad",
            "dbox.taint.bucket.0",
        ] {
            let db_path = dir.path().join(format!("{bad_key}.redb"));
            {
                let log = DurableLog::open(&db_path).unwrap();
                log.commit(&[dogwood_local_engine::Write::Meta {
                    key: bad_key,
                    value: br#"{"v":1,"bucket":{"objects":[],"declassified_hashes":[],"path_index":{},"object_index":{}}}"#,
                }])
                .unwrap();
            }
            for monolithic in [false, true] {
                let err = match PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_path.clone()),
                        initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                        ..PdpConfig::default()
                    },
                    RuntimeOptions {
                        bench_options: SecurityBenchOptions {
                            monolithic_taint_meta: monolithic,
                            ..SecurityBenchOptions::default()
                        },
                        ..RuntimeOptions::default()
                    },
                    SecurityConfig {
                        delegation: None,
                        registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                        approval_key: None,
                    },
                ) {
                    Ok(_) => panic!(
                        "DB containing `{bad_key}` must fail closed (monolithic={monolithic})"
                    ),
                    Err(err) => err,
                };
                assert!(
                    matches!(&err, PdpError::Storage(msg) if msg.contains(bad_key)),
                    "expected PdpError::Storage mentioning `{bad_key}` (monolithic={monolithic}), got: {err:?}"
                );
            }
        }
    }

    #[test]
    fn pdp_rejects_legacy_dangling_path_and_core_missing_nonempty_buckets() {
        let ifc_cfg = example_registry();
        let dir = tempfile::tempdir().unwrap();
        let open_mode = |db: PathBuf, monolithic: bool| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    bench_options: SecurityBenchOptions {
                        monolithic_taint_meta: monolithic,
                        ..SecurityBenchOptions::default()
                    },
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: None,
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: None,
                },
            )
        };

        // (a) Legacy single-key DB carrying orphan `/a -> path:/b` fails closed in both modes.
        let legacy_db = dir.path().join("legacy_orphan.redb");
        {
            let log = DurableLog::open(&legacy_db).unwrap();
            let orphan_json = br#"{"v":1,"state":{"path_index":{"/a":{"Path":"/b"}}}}"#;
            log.commit(&[dogwood_local_engine::Write::Meta {
                key: crate::taint::META_TAINT_STATE,
                value: orphan_json,
            }])
            .unwrap();
        }
        for monolithic in [false, true] {
            let err = match open_mode(legacy_db.clone(), monolithic) {
                Ok(_) => panic!(
                    "legacy DB with orphan path_index must fail closed (monolithic={monolithic})"
                ),
                Err(err) => err,
            };
            assert!(
                matches!(&err, PdpError::Storage(msg) if msg.contains("dangling path_index")),
                "expected dangling path_index storage error, got: {err:?}"
            );
        }

        // (b) `dbox.taint.core` JSON missing `nonempty_buckets` fails closed on startup.
        let missing_mask_db = dir.path().join("missing_nonempty.redb");
        {
            let log = DurableLog::open(&missing_mask_db).unwrap();
            let bad_core = br#"{"v":1,"state":{"bucket_count":64}}"#;
            log.commit(&[dogwood_local_engine::Write::Meta {
                key: crate::taint::META_TAINT_CORE,
                value: bad_core,
            }])
            .unwrap();
        }
        let err_missing = match open_mode(missing_mask_db, false) {
            Ok(_) => panic!("core missing nonempty_buckets must fail closed"),
            Err(err) => err,
        };
        assert!(
            matches!(&err_missing, PdpError::Storage(msg) if msg.contains("nonempty_buckets")),
            "expected nonempty_buckets deserialization error, got: {err_missing:?}"
        );
    }

    #[test]
    fn pdp_metrics_taint_state_bytes_excludes_emptied_buckets_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hardening.redb");
        let ifc_cfg = example_registry();
        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db.clone()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: None,
                },
            )
            .expect("open service")
        };

        let expected_active_bytes: u64;
        {
            let svc = open_svc();
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "a4-env",
                "~/proj/.env",
            )))
            .unwrap();
            svc.decide(DecideRequest::new(fs_write_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "a4-write",
                "~/proj/tmp_a4.txt",
            )))
            .unwrap();
            let written_before_delete = svc.metrics().taint_meta_written_bytes;

            let del_req =
                fs_delete_req_json("agent-a", "g1", KIND_REQUEST, "a4-del", "~/proj/tmp_a4.txt");
            assert_eq!(
                svc.decide(DecideRequest::new(del_req)).unwrap().decision,
                DecisionKind::Allow
            );
            let del_resp = fs_delete_req_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "a4-del",
                "~/proj/tmp_a4.txt",
            );
            svc.record(RecordRequest::new(del_resp)).unwrap();

            let m_hot = svc.metrics();
            assert!(
                m_hot.taint_meta_written_bytes > written_before_delete,
                "taint_meta_written_bytes must count emptied bucket write"
            );
            let core_raw = svc
                .batch_log
                .log
                .get_meta(crate::taint::META_TAINT_CORE)
                .unwrap()
                .expect("dbox.taint.core exists");
            let core_bytes = core_raw.len() as u64;
            let core_json: serde_json::Value = serde_json::from_slice(&core_raw).unwrap();
            let nonempty_mask = core_json["state"]["nonempty_buckets"]
                .as_u64()
                .expect("nonempty_buckets mask");
            let seq_bytes = svc
                .batch_log
                .log
                .get_meta(crate::taint::META_TAINT_SEQ)
                .unwrap()
                .expect("dbox.taint.seq exists")
                .len() as u64;
            let mut active_bucket_bytes = 0u64;
            let mut emptied_bucket_bytes = 0u64;
            for idx in 0..crate::taint::TAINT_BUCKET_COUNT {
                if let Some(b) = svc
                    .batch_log
                    .log
                    .get_meta(&crate::taint::taint_bucket_key(idx))
                    .unwrap()
                {
                    if (nonempty_mask & (1u64 << idx)) != 0 {
                        active_bucket_bytes += b.len() as u64;
                    } else {
                        emptied_bucket_bytes += b.len() as u64;
                    }
                }
            }
            assert!(
                emptied_bucket_bytes > 0,
                "emptied object bucket key must exist on disk"
            );
            expected_active_bytes = core_bytes + seq_bytes + active_bucket_bytes;
            assert_eq!(m_hot.taint_state_bytes, expected_active_bytes);
            assert_ne!(
                m_hot.taint_state_bytes,
                expected_active_bytes + emptied_bucket_bytes
            );
        }

        let reopened = open_svc();
        assert_eq!(reopened.metrics().taint_state_bytes, expected_active_bytes);
    }

    #[test]
    fn pre_poison_sync_hook_catches_three_concurrent_waiters_with_zero_half_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("poison_waiters.redb");
        let ifc_cfg = example_registry();
        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db.clone()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    egress_budget: Some(EgressBudgetConfig::new(200, 60)),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"secret-k1-0123456789".to_vec(),
                    )),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .expect("open service")
        };

        let prev_policy;
        let snap_before;
        {
            let svc = Arc::new(open_svc());
            prev_policy = svc.get_policies();
            for group in ["g1", "g2"] {
                assert_eq!(
                    svc.decide(DecideRequest::new(fs_read_event_json(
                        "agent-seed",
                        group,
                        KIND_REQUEST,
                        &format!("seed-{group}"),
                        "~/proj/readme.md",
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Allow
                );
            }
            snap_before = svc.debug_security_snapshot();

            let (hook_entered_tx, hook_entered_rx) = mpsc::channel::<()>();
            let svc_hook = Arc::clone(&svc);
            svc.set_pre_poison_sync_hook(Some(Arc::new(move || {
                assert!(!svc_hook.poisoned_flag.load(Ordering::Acquire));
                let _ = hook_entered_tx.send(());
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !(svc_hook.debug_policy_lock_contentions() >= 3
                    && svc_hook.debug_policy_lock_waiters() == 3)
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "timed out waiting for 3 policy_swap contenders (contentions={}, waiters={})",
                        svc_hook.debug_policy_lock_contentions(),
                        svc_hook.debug_policy_lock_waiters()
                    );
                    thread::yield_now();
                }
            })));
            svc.inject_next_policy_swap_partial_failure();

            let svc_put = Arc::clone(&svc);
            let put_handle = thread::spawn(move || {
                let updated = format!(
                    "{DELEGATION_AND_IFC_EXAMPLE}\n@id(\"swap_candidate\")\npermit (principal, action == Box::Action::\"shell:exec\", resource);\n"
                );
                svc_put.put_policies(updated)
            });

            hook_entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("put_policies must reach pre_poison_sync_hook");

            let mut waiters = Vec::with_capacity(3);
            for i in 0..3 {
                let svc_w = Arc::clone(&svc);
                waiters.push(thread::spawn(move || {
                    if i < 2 {
                        svc_w
                            .decide(DecideRequest::new(fs_read_event_json(
                                "agent-waiter",
                                "g1",
                                KIND_REQUEST,
                                &format!("w-dec-{i}"),
                                "~/proj/.env",
                            )))
                            .map(|_| ())
                    } else {
                        svc_w
                            .record(RecordRequest::new(fs_read_event_json(
                                "agent-waiter",
                                "g1",
                                KIND_RESPONSE,
                                "w-rec-2",
                                "~/proj/readme.md",
                            )))
                            .map(|_| ())
                    }
                }));
            }

            let put_err = put_handle
                .join()
                .unwrap()
                .expect_err("partial swap failure must poison");
            assert_eq!(put_err.error.code, error_code::AUTHORIZER_POISONED);
            assert_eq!(put_err.status_code(), 503);

            for (i, h) in waiters.into_iter().enumerate() {
                let err = h
                    .join()
                    .unwrap()
                    .expect_err("concurrent waiter must receive AUTHORIZER_POISONED");
                assert_eq!(
                    err.error.code,
                    error_code::AUTHORIZER_POISONED,
                    "waiter {i} got unexpected error: {err:?}"
                );
                assert_eq!(err.status_code(), 503);
            }
            assert_eq!(svc.debug_policy_lock_contentions(), 3);
            assert_eq!(svc.debug_policy_lock_waiters(), 0);
            assert!(svc.health().1.poisoned);
            svc.set_pre_poison_sync_hook(None);
        }

        // Cold restart verifies zero half-commit across policy, budget, and taint state.
        let reopened = open_svc();
        assert!(!reopened.health().1.poisoned);
        assert_eq!(reopened.get_policies(), prev_policy);
        assert_eq!(reopened.debug_security_snapshot(), snap_before);
    }

    #[test]
    fn declassify_audit_event_and_taint_meta_commit_atomically() {
        let ifc_cfg = example_registry();
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                retention: RetentionConfig {
                    max_retained_events: 1,
                    ..RetentionConfig::default()
                },
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(ifc_cfg),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: Some(b"f01-approval-secret-key".to_vec()),
            },
        )
        .expect("open service");

        // Fill default group capacity (max_retained_events = 1) so audit event append fails.
        let r = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-fill",
                DEFAULT_GROUP_ID,
                KIND_REQUEST,
                "fill-1",
                "~/proj/readme.md",
            )))
            .unwrap();
        assert_eq!(r.decision, DecisionKind::Allow);

        let sha = dbox_proto::sha256_hex(b"f01-payload");
        let appr = svc
            .issue_approval(IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "obj-f01".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err = svc
            .declassify(
                None,
                DeclassifyRequest {
                    object_id: "obj-f01".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: sha.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-a".to_string(),
                    reason: "test atomicity".to_string(),
                    release_approval: Some(appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect_err("declassify must fail when audit event cannot be appended");
        assert_eq!(err.error.code, error_code::GROUP_CAPACITY_EXCEEDED);
        assert!(
            !svc.debug_security_snapshot()
                .objects
                .contains_key(&format!("msg:{sha}")),
            "failed declassify must NOT publish object into taint memory"
        );
    }

    #[test]
    fn fs_traversal_and_relative_paths_fail_closed_when_ifc_enabled() {
        let svc = open_example_security_service(None);
        for bad_path in [
            "/../proj/.env",
            "../proj/.env",
            "proj/.env",
            "a/../../.env",
            "   ",
            "/proj/\0.env",
        ] {
            let err = svc
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "bad-path-req",
                    bad_path,
                )))
                .expect_err(&format!("bad path `{bad_path:?}` must be rejected"));
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
    }

    #[test]
    fn closed_task_inflight_egress_record_settles_while_forged_rejected() {
        let svc = open_example_security_service(Some(EgressBudgetConfig::new(100, 60)));
        let root = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-f12".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["http:request".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 3_600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec![],
            })
            .unwrap();
        let env = RequestEnvelope {
            delegation_permit: Some(root.token.clone()),
            task_id: Some("task-f12".to_string()),
            ..Default::default()
        };

        // Reserve 80 of 100 bytes on g1 while task-f12 is open.
        let dec = svc
            .decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "f12-req",
                    "public.example",
                    80,
                ),
                env.clone(),
            ))
            .unwrap();
        assert_eq!(dec.decision, DecisionKind::Allow);

        // Close task-f12 before the HTTP response arrives.
        svc.close_task("task-f12").unwrap();

        // A forged record for a non-in-flight request on the closed task MUST still be rejected.
        let forged_err = svc
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "f12-forged",
                    "public.example",
                    10,
                ),
                env.clone(),
            ))
            .expect_err("forged record on closed task must stay rejected");
        assert_eq!(forged_err.error.code, error_code::DELEGATION_REVOKED);

        // The genuine in-flight reservation's response MUST succeed, log the event, and settle budget!
        let rec = svc
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "f12-req",
                    "public.example",
                    10,
                ),
                env,
            ))
            .expect("genuine in-flight response on closed task must settle");
        assert!(rec.recorded);

        // 80 bytes reserved settled to 10 bytes actual -> 90 bytes remain available on g1!
        let next = svc
            .decide(DecideRequest::new(http_req_json(
                "agent-b",
                "g1",
                KIND_REQUEST,
                "f12-after",
                "public.example",
                85,
            )))
            .unwrap();
        assert_eq!(
            next.decision,
            DecisionKind::Allow,
            "settled reservation must free up egress budget for group g1"
        );
    }

    #[test]
    fn pure_dogwood_egress_decide_and_record_use_single_fsync_each() {
        let dir = tempfile::tempdir().unwrap();
        let config = PdpConfig {
            db_path: Some(dir.path().join("egress_single_txn.redb")),
            ..budget_config(EgressBudgetConfig::new(100, 60))
        };
        let service = PdpService::open(config).unwrap();

        let m0 = service.metrics();
        let dec = offer(&service, "f02-1", 40);
        assert_eq!(dec.decision, DecisionKind::Allow);
        let m1 = service.metrics();
        assert_eq!(
            m1.commit_txns,
            m0.commit_txns + 1,
            "pure Dogwood HTTP decide must commit event + reservation in 1 fsync"
        );
        assert_eq!(
            m1.meta_commit_txns, m0.meta_commit_txns,
            "pure Dogwood HTTP decide must not issue a second standalone meta fsync"
        );

        let rec = service
            .record(RecordRequest::new(http_event("f02-1", KIND_RESPONSE, 25)))
            .unwrap();
        assert!(rec.recorded);
        let m2 = service.metrics();
        assert_eq!(
            m2.commit_txns,
            m1.commit_txns + 1,
            "pure Dogwood HTTP record must commit event + settled reservation in 1 fsync"
        );
        assert_eq!(
            m2.meta_commit_txns, m1.meta_commit_txns,
            "pure Dogwood HTTP record must not issue a second standalone meta fsync"
        );
    }

    #[test]
    fn security_read_fast_path_unlocks_group_commit_and_write_path_single_fsync() {
        let dir = tempfile::tempdir().unwrap();
        let ifc_cfg = example_registry();
        let deleg_cfg = DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec());
        let svc = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(dir.path().join("read_fastpath.redb")),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    max_commit_batch: 16,
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: Some(deleg_cfg),
                    registry: Some(ifc_cfg),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .unwrap(),
        );

        // 1. Mutating security `decide` (tainting principal via ~/proj/.env) commits event +
        // taint metadata in ONE single redb transaction (0 standalone meta_commit_txns).
        let m0 = svc.metrics();
        let taint_dec = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-mut",
                "g-mut",
                KIND_REQUEST,
                "f04-mut-1",
                "~/proj/.env",
            )))
            .unwrap();
        assert_eq!(taint_dec.decision, DecisionKind::Allow);
        let m1 = svc.metrics();
        assert_eq!(
            m1.commit_txns,
            m0.commit_txns + 1,
            "mutating decide must commit event + security meta in 1 fsync"
        );
        assert_eq!(
            m1.meta_commit_txns, m0.meta_commit_txns,
            "mutating decide must not issue a separate standalone meta fsync"
        );

        // 2. Concurrent clean fast-path `decide` calls across 8 groups hold
        // `security_eval_lock.read()` concurrently and batch into `BatchLog` (`max_batch_size > 1`).
        let threads = 8usize;
        let rounds = 8usize;
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let svc_c = Arc::clone(&svc);
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let agent = format!("agent-fast-{tid}");
                let group = format!("g-fast-{tid}");
                for r in 0..rounds {
                    bar.wait();
                    let resp = svc_c
                        .decide(DecideRequest::new(fs_read_event_json(
                            &agent,
                            &group,
                            KIND_REQUEST,
                            &format!("f04-r-{tid}-{r}"),
                            "~/proj/public.txt",
                        )))
                        .unwrap();
                    assert_eq!(resp.decision, DecisionKind::Allow);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let m2 = svc.metrics();
        assert!(
            m2.max_batch_size > 1,
            "concurrent read-lock fast-path requests must batch in BatchLog (got max_batch_size={})",
            m2.max_batch_size
        );
    }

    #[test]
    fn health_fast_is_nonblocking_while_shard_locked_and_no_prune() {
        let svc = PdpService::open(PdpConfig {
            initial_policy: Some(
                r#"@id("allow_fs") permit (principal, action == Box::Action::"fs:read", resource);"#
                    .to_string(),
            ),
            ..PdpConfig::default()
        })
        .unwrap();
        let dec = svc
            .decide(read_request("g-lock", "h1", "~/proj/a"))
            .unwrap();
        assert_eq!(dec.decision, DecisionKind::Allow);

        // Hold the GroupShard mutex on the current thread: `health_fast` MUST NOT block or
        // deadlock and MUST return healthy with approximate live events >= 1.
        let shard_arc = svc.selected(Some("g-lock")).pop().unwrap();
        let _held_shard = lock(&shard_arc);
        let (ok, resp) = svc.health_fast();
        assert!(ok);
        assert_eq!(resp.status, "ok");
        assert!(!resp.poisoned);
        assert!(resp.retained_events >= 1);
    }

    #[test]
    fn risk_hit_fastpath_failure_has_zero_half_commit() {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("forbid_risky_file")
@risk("true")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/proj/risky.txt" };
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key(
                    "k1",
                    b"secret-k1-0123456789".to_vec(),
                )),
                registry: None,
                    ifc_enabled: false,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: None,
            },
        )
        .unwrap();

        // 1. Metadata write failure on a fast-path `@risk` hit must roll back completely (zero
        // event committed AND zero risk score recorded).
        svc.inject_next_meta_failure();
        let err_meta = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-risk",
                "g1",
                KIND_REQUEST,
                "risk-fail-meta",
                "~/proj/risky.txt",
            )))
            .expect_err("meta failure on @risk hit must return 503");
        assert_eq!(err_meta.status_code(), 503);
        assert_eq!(err_meta.error.code, error_code::STORAGE_UNAVAILABLE);
        assert_eq!(
            svc.health().1.retained_events,
            0,
            "failed @risk decide must not commit event"
        );
        assert!(
            !svc.reset_agent_risk("agent-risk").unwrap(),
            "failed @risk decide must not record risk"
        );

        // 2. Append failure on a fast-path `@risk` hit must also leave zero half-commit.
        svc.inject_next_append_failure();
        let err_append = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-risk",
                "g1",
                KIND_REQUEST,
                "risk-fail-append",
                "~/proj/risky.txt",
            )))
            .expect_err("append failure on @risk hit must return 503");
        assert_eq!(err_append.status_code(), 503);
        assert_eq!(err_append.error.code, error_code::STORAGE_UNAVAILABLE);
        assert_eq!(svc.health().1.retained_events, 0);
        assert!(!svc.reset_agent_risk("agent-risk").unwrap());

        // 3. Successful `@risk` hit commits event + risk metadata in a SINGLE redb transaction.
        let m0 = svc.metrics();
        let denied = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-risk",
                "g1",
                KIND_REQUEST,
                "risk-ok",
                "~/proj/risky.txt",
            )))
            .unwrap();
        assert_eq!(denied.decision, DecisionKind::Deny);
        let m1 = svc.metrics();
        assert_eq!(m1.commit_txns, m0.commit_txns + 1);
        assert_eq!(m1.meta_commit_txns, m0.meta_commit_txns);
        assert_eq!(svc.health().1.retained_events, 1);
        assert!(svc.reset_agent_risk("agent-risk").unwrap());
    }

    #[test]
    fn delegation_only_closed_task_rejects_non_inflight_record() {
        let policy = r#"
@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);
"#;
        for egress_budget in [None, Some(EgressBudgetConfig::new(100, 60))] {
            let svc = PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    egress_budget,
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"secret-k1-0123456789".to_vec(),
                    )),
                    registry: None,
                    ifc_enabled: false,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: None,
                },
            )
            .unwrap();
            let root = svc
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: "task-p104".to_string(),
                    to_agent: "agent-a".to_string(),
                    to_group: "g1".to_string(),
                    scopes: vec!["http:request".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 3_600,
                    redelegate: false,
                    cross_group_allowed: false,
                    clearance: vec![],
                })
                .unwrap();
            svc.close_task("task-p104").unwrap();

            let err_tok = svc
                .record(RecordRequest::with_envelope(
                    http_req_json(
                        "agent-a",
                        "g1",
                        KIND_RESPONSE,
                        "p104-non-inflight",
                        "public.example",
                        10,
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(root.token.clone()),
                        task_id: Some("task-p104".to_string()),
                        ..Default::default()
                    },
                ))
                .expect_err("delegation-only closed task must reject non-in-flight record");
            assert_eq!(err_tok.status_code(), 403);
            assert_eq!(err_tok.error.code, error_code::DELEGATION_REVOKED);

            let err_unauth = svc
                .record(RecordRequest::with_envelope(
                    http_req_json(
                        "agent-a",
                        "g1",
                        KIND_RESPONSE,
                        "p104-non-inflight-unauth",
                        "public.example",
                        10,
                    ),
                    RequestEnvelope {
                        task_id: Some("task-p104".to_string()),
                        ..Default::default()
                    },
                ))
                .expect_err("delegation-only closed unauthenticated task_id must reject");
            assert_eq!(err_unauth.status_code(), 403);
            assert_eq!(err_unauth.error.code, error_code::DELEGATION_REVOKED);
        }
    }

    #[test]
    fn closed_task_settlement_enforces_ttl_and_task_binding() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("p105_settlement.redb");
        let ifc_cfg = example_registry();
        let budget_cfg = EgressBudgetConfig {
            max_bytes: 200,
            window_ns: 60 * NANOS_PER_SEC,
            reservation_ttl_ns: 5 * NANOS_PER_SEC,
            header_overhead_bytes: 0,
        };
        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db.clone()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    egress_budget: Some(budget_cfg),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"secret-k1-0123456789".to_vec(),
                    )),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .unwrap()
        };
        let issue = |svc: &PdpService, task_id: &str| {
            svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: task_id.to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["http:request".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 3_600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec![],
            })
            .unwrap()
        };

        // (a) Reservation expired past TTL: closing task and sending /v1/record returns 403 DELEGATION_REVOKED.
        let svc = open_svc();
        let tok_ttl = issue(&svc, "task-ttl");
        let env_ttl = RequestEnvelope {
            delegation_permit: Some(tok_ttl.token.clone()),
            task_id: Some("task-ttl".to_string()),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "req-ttl",
                    "public.example",
                    40
                ),
                env_ttl.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        // Advance monotonic server clock past the 5s reservation TTL (while the 3600s token is valid).
        svc.last_ts_ns
            .fetch_add(10 * NANOS_PER_SEC, Ordering::Relaxed);
        svc.close_task("task-ttl").unwrap();
        let err_expired = svc
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "req-ttl",
                    "public.example",
                    10,
                ),
                env_ttl,
            ))
            .expect_err("(a): expired in-flight reservation on closed task must be rejected");
        assert_eq!(err_expired.status_code(), 403);
        assert_eq!(err_expired.error.code, error_code::DELEGATION_REVOKED);

        // (b) Cross-task reservation borrowing: reserve `req-t2` under T2, then issue & close T1,
        // and try to settle `req-t2` claiming closed task T1 -> MUST return 403 DELEGATION_REVOKED!
        let tok_t2 = issue(&svc, "task-t2");
        let env_t2 = RequestEnvelope {
            delegation_permit: Some(tok_t2.token.clone()),
            task_id: Some("task-t2".to_string()),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "req-t2",
                    "public.example",
                    60
                ),
                env_t2.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let tok_t1 = issue(&svc, "task-t1");
        let env_t1 = RequestEnvelope {
            delegation_permit: Some(tok_t1.token.clone()),
            task_id: Some("task-t1".to_string()),
            ..Default::default()
        };
        svc.close_task("task-t1").unwrap();
        let err_borrow = svc
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "req-t2",
                    "public.example",
                    10,
                ),
                env_t1,
            ))
            .expect_err(
                "(b): borrowing another task's in-flight reservation for closed T1 must fail",
            );
        assert_eq!(err_borrow.status_code(), 403);
        assert_eq!(err_borrow.error.code, error_code::DELEGATION_REVOKED);

        // (c) Genuine unexpired reservation belonging to T3 settles normally after closing T3,
        // including across cold restart (persisted `task_ids`), and frees reserved budget.
        let tok_t3 = issue(&svc, "task-t3");
        let env_t3 = RequestEnvelope {
            delegation_permit: Some(tok_t3.token.clone()),
            task_id: Some("task-t3".to_string()),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "req-t3",
                    "public.example",
                    80
                ),
                env_t3.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        svc.close_task("task-t3").unwrap();
        drop(svc);

        let reopened = open_svc();
        let settled = reopened
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "req-t3",
                    "public.example",
                    10,
                ),
                env_t3.clone(),
            ))
            .expect("(c): genuine unexpired reservation bound to T3 must settle after close");
        assert!(settled.recorded);

        // Re-submitting after the reservation has been consumed MUST fail closed.
        let err_reused = reopened
            .record(RecordRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "req-t3",
                    "public.example",
                    10,
                ),
                env_t3,
            ))
            .expect_err("(c): consumed reservation on closed task must reject repeat record");
        assert_eq!(err_reused.error.code, error_code::DELEGATION_REVOKED);

        // Legitimate open T2 reservation is still intact and settles cleanly.
        assert!(
            reopened
                .record(RecordRequest::with_envelope(
                    http_req_json(
                        "agent-a",
                        "g1",
                        KIND_RESPONSE,
                        "req-t2",
                        "public.example",
                        10,
                    ),
                    env_t2,
                ))
                .unwrap()
                .recorded
        );
    }

    #[test]
    fn reusing_completed_request_id_rejected_and_no_restart_leak() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("p201_reuse.redb");
        let config = PdpConfig {
            db_path: Some(db),
            ..budget_config(EgressBudgetConfig::new(100, 60))
        };
        {
            let svc = PdpService::open(config.clone()).unwrap();
            assert_eq!(offer(&svc, "reuse-1", 60).decision, DecisionKind::Allow);
            assert!(
                svc.record(RecordRequest::new(http_event("reuse-1", KIND_RESPONSE, 20)))
                    .unwrap()
                    .recorded
            );
            let err = svc
                .decide(DecideRequest::new(http_event("reuse-1", KIND_REQUEST, 60)))
                .expect_err("reusing completed request_id must return 400");
            assert_eq!(err.status_code(), 400);
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
            assert!(
                err.error
                    .message
                    .contains("request_id already completed within retention window"),
                "unexpected message: {}",
                err.error.message
            );
        }
        // Cold restart: only the 20 completed bytes occupy the 100-byte budget (80 bytes free).
        let reopened = PdpService::open(config).unwrap();
        assert_eq!(
            offer(&reopened, "after-restart", 80).decision,
            DecisionKind::Allow
        );
    }

    #[test]
    fn relative_tilde_paths_fail_closed_when_ifc_enabled() {
        let svc = open_example_security_service(None);
        for bad_path in ["./~/doc", "a/../~/doc", "~evil/doc", "./~"] {
            let err = svc
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "p202-bad-path",
                    bad_path,
                )))
                .expect_err(&format!("`{bad_path}` must return 400"));
            assert_eq!(err.status_code(), 400);
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
    }

    #[test]
    fn log_writer_meta_failure_updates_storage_ok_and_recovers() {
        let svc = PdpService::open(PdpConfig {
            initial_policy: Some(
                r#"@id("allow_fs") permit (principal, action == Box::Action::"fs:read", resource);"#
                    .to_string(),
            ),
            ..PdpConfig::default()
        })
        .unwrap();
        assert!(svc.health_fast().0);
        assert_eq!(svc.health_fast().1.status, "ok");

        // 1. Real writer-thread `LogCmd::Meta` failure (reserved DurableLog key) flips storage_ok=false.
        assert!(
            svc.batch_log
                .set_meta("snapshot".to_string(), b"bad".to_vec())
                .is_err()
        );
        let (ok_after_meta_err, resp_meta_err) = svc.health_fast();
        assert!(!ok_after_meta_err);
        assert_eq!(resp_meta_err.status, "storage_error");

        // 2. Empty no-op `LogCmd::Prune` MUST NOT overwrite `storage_ok = false`.
        assert_eq!(svc.batch_log.prune_expired(0, 0, 16, false).unwrap(), 0);
        assert!(!svc.health_fast().0);

        // 3. Subsequent successful write restores `storage_ok = true`.
        svc.batch_log
            .set_meta("dbox.test.ok".to_string(), b"ok".to_vec())
            .unwrap();
        let (ok_recovered, resp_recovered) = svc.health_fast();
        assert!(ok_recovered);
        assert_eq!(resp_recovered.status, "ok");

        // 4. Real writer-thread `LogCmd::MetaBatch` failure flips storage_ok=false and append recovers it.
        assert!(
            svc.batch_log
                .set_meta_batch(vec![("next_offset".to_string(), b"bad".to_vec())])
                .is_err()
        );
        assert!(!svc.health_fast().0);
        assert_eq!(svc.health_fast().1.status, "storage_error");
        assert_eq!(
            svc.decide(read_request("g1", "p203-recover", "~/proj/a"))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert!(svc.health_fast().0);
        assert_eq!(svc.health_fast().1.status, "ok");
    }

    #[test]
    fn rollback_authorizer_failure_poisons_service() {
        let svc = PdpService::open(budget_config(EgressBudgetConfig::new(100, 60))).unwrap();
        svc.inject_next_append_failure();
        svc.fail_next_authorizer_rollback
            .store(true, Ordering::Release);

        let err = svc
            .decide(DecideRequest::new(http_event(
                "rb-fail-1",
                KIND_REQUEST,
                10,
            )))
            .expect_err("rollback_authorizer failure must poison service");
        assert_eq!(err.status_code(), 503);
        assert_eq!(err.error.code, error_code::AUTHORIZER_POISONED);
        assert!(svc.poisoned_flag.load(Ordering::Acquire));
        assert!(read(&svc.policy_swap).poisoned.is_some());

        let (ok_fast, health_fast) = svc.health_fast();
        assert!(!ok_fast);
        assert!(health_fast.poisoned);
        assert_eq!(health_fast.status, "poisoned");

        let next_err = svc
            .decide(DecideRequest::new(http_event(
                "rb-fail-2",
                KIND_REQUEST,
                10,
            )))
            .expect_err("subsequent requests on poisoned service must return 503");
        assert_eq!(next_err.status_code(), 503);
        assert_eq!(next_err.error.code, error_code::AUTHORIZER_POISONED);
    }

    #[test]
    fn pure_dogwood_concurrent_shard_waiter_blocked_after_rollback_poison() {
        for round in 0..10 {
            let svc = Arc::new(
                PdpService::open(budget_config(EgressBudgetConfig::new(100, 60))).unwrap(),
            );
            let shard_arc = svc.shard("g", &read(&svc.policy_swap)).unwrap();

            let (tx_a_in_shard, rx_a_in_shard) = std::sync::mpsc::channel::<()>();
            let (tx_release_a, rx_release_a) = std::sync::mpsc::channel::<()>();
            let rx_release_a = Arc::new(Mutex::new(rx_release_a));
            *lock(&svc.before_authorizer_rollback) = Some(Arc::new(move || {
                let _ = tx_a_in_shard.send(());
                let _ = lock(&rx_release_a).recv();
            }));

            svc.inject_next_append_failure();
            svc.fail_next_authorizer_rollback
                .store(true, Ordering::Release);

            let svc_a = Arc::clone(&svc);
            let handle_a = thread::spawn(move || {
                svc_a.decide(DecideRequest::new(agent_http_event(
                    "agent-a",
                    &format!("r3-pure-a-{round}"),
                    KIND_REQUEST,
                    10,
                )))
            });

            rx_a_in_shard
                .recv_timeout(Duration::from_secs(5))
                .expect("request A must reach rollback_shard_or_poison while holding GroupShard");

            let base_strong = Arc::strong_count(&shard_arc);
            let svc_b = Arc::clone(&svc);
            let handle_b = thread::spawn(move || {
                svc_b.decide(DecideRequest::new(agent_http_event(
                    "agent-b",
                    &format!("r3-pure-b-{round}"),
                    KIND_REQUEST,
                    10,
                )))
            });

            let wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&shard_arc) <= base_strong {
                assert!(
                    std::time::Instant::now() < wait_deadline,
                    "round {round}: request B did not reach GroupShard lock wait"
                );
                thread::yield_now();
            }
            thread::sleep(Duration::from_millis(2));

            tx_release_a.send(()).expect("release request A");

            let err_a = handle_a
                .join()
                .expect("request A thread should not panic")
                .expect_err("round A must fail with AUTHORIZER_POISONED");
            let err_b = handle_b
                .join()
                .expect("request B thread should not panic")
                .expect_err("concurrent shard waiter B must fail with AUTHORIZER_POISONED");

            assert_eq!(err_a.status_code(), 503, "round {round}: err_a={err_a:?}");
            assert_eq!(err_a.error.code, error_code::AUTHORIZER_POISONED);
            assert_eq!(err_b.status_code(), 503, "round {round}: err_b={err_b:?}");
            assert_eq!(err_b.error.code, error_code::AUTHORIZER_POISONED);

            assert!(svc.poisoned_flag.load(Ordering::Acquire));
            assert!(read(&svc.policy_swap).poisoned.is_some());
            assert_eq!(
                svc.health().1.retained_events,
                0,
                "round {round}: poisoned service must commit zero events"
            );
            let shard = lock(&shard_arc);
            assert!(
                shard.egress_budget.in_flight.is_empty() && shard.egress_budget.reserved_bytes == 0,
                "round {round}: poisoned service must leave zero egress reservations"
            );
            assert_eq!(svc.metrics().committed_events, 0);
        }
    }

    #[test]
    fn security_read_fastpath_concurrent_shard_waiter_blocked_after_rollback_poison() {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("forbid_risky_file")
@risk("true")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/proj/risky.txt" };
"#;
        for round in 0..10 {
            let svc = Arc::new(
                PdpService::open_with_security(
                    PdpConfig {
                        initial_policy: Some(policy.to_string()),
                        ..PdpConfig::default()
                    },
                    RuntimeOptions::default(),
                    SecurityConfig {
                        delegation: Some(DelegationConfig::with_key(
                            "k1",
                            b"secret-k1-0123456789".to_vec(),
                        )),
                        registry: None,
                    ifc_enabled: false,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                        approval_key: None,
                    },
                )
                .unwrap(),
            );
            let shard_arc = svc.shard("g1", &read(&svc.policy_swap)).unwrap();

            let (tx_a_in_shard, rx_a_in_shard) = std::sync::mpsc::channel::<()>();
            let (tx_release_a, rx_release_a) = std::sync::mpsc::channel::<()>();
            let rx_release_a = Arc::new(Mutex::new(rx_release_a));
            *lock(&svc.before_authorizer_rollback) = Some(Arc::new(move || {
                let _ = tx_a_in_shard.send(());
                let _ = lock(&rx_release_a).recv();
            }));

            svc.fail_next_authorizer_rollback
                .store(true, Ordering::Release);

            // Request A enters `try_decide_security_readonly`, hits the `@risk` rule, and triggers
            // `rollback_shard_or_poison` under the GroupShard lock.
            let svc_a = Arc::clone(&svc);
            let handle_a = thread::spawn(move || {
                svc_a.decide(DecideRequest::new(fs_read_event_json(
                    "agent-risk-a",
                    "g1",
                    KIND_REQUEST,
                    &format!("r3-sec-a-{round}"),
                    "~/proj/risky.txt",
                )))
            });

            rx_a_in_shard
                .recv_timeout(Duration::from_secs(5))
                .expect("request A must reach rollback_shard_or_poison while holding GroupShard");

            // Request B passes all outer poison checks on the same `try_decide_security_readonly`
            // path and waits on the same GroupShard mutex.
            let base_strong = Arc::strong_count(&shard_arc);
            let svc_b = Arc::clone(&svc);
            let handle_b = thread::spawn(move || {
                svc_b.decide(DecideRequest::new(fs_read_event_json(
                    "agent-clean-b",
                    "g1",
                    KIND_REQUEST,
                    &format!("r3-sec-b-{round}"),
                    "~/proj/public.txt",
                )))
            });

            let wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&shard_arc) <= base_strong {
                assert!(
                    std::time::Instant::now() < wait_deadline,
                    "round {round}: request B did not reach GroupShard lock wait"
                );
                thread::yield_now();
            }
            thread::sleep(Duration::from_millis(2));

            tx_release_a.send(()).expect("release request A");

            let err_a = handle_a
                .join()
                .expect("request A thread should not panic")
                .expect_err("request A must fail with AUTHORIZER_POISONED");
            let err_b = handle_b
                .join()
                .expect("request B thread should not panic")
                .expect_err("concurrent shard waiter B must fail with AUTHORIZER_POISONED");

            assert_eq!(err_a.status_code(), 503, "round {round}: err_a={err_a:?}");
            assert_eq!(err_a.error.code, error_code::AUTHORIZER_POISONED);
            assert_eq!(err_b.status_code(), 503, "round {round}: err_b={err_b:?}");
            assert_eq!(err_b.error.code, error_code::AUTHORIZER_POISONED);

            assert!(svc.poisoned_flag.load(Ordering::Acquire));
            assert!(read(&svc.policy_swap).poisoned.is_some());
            assert_eq!(
                svc.health().1.retained_events,
                0,
                "round {round}: poisoned service must commit zero events"
            );
            let dm = svc.delegation.as_ref().unwrap();
            assert!(
                !dm.reset_agent_risk("agent-risk-a").unwrap(),
                "round {round}: no risk score may be recorded for agent-risk-a"
            );
            assert!(
                !dm.reset_agent_risk("agent-clean-b").unwrap(),
                "round {round}: no risk score may be recorded for agent-clean-b"
            );
            let m = svc.metrics();
            assert_eq!(m.committed_events, 0);
            assert_eq!(m.meta_commit_txns, 0);
            assert_eq!(m.deleg_state_bytes, 0);
            assert_eq!(svc.debug_security_snapshot(), SecuritySnapshot::default());
        }
    }

    #[test]
    fn split_ablation_switches_b2c_and_b2d_and_helpers() {
        let def = SecurityBenchOptions::default();
        assert!(!def.skip_pre_allow_taint());
        assert!(!def.omit_durable_taint());
        assert!(!def.disable_declassify());
        assert!(!def.disable_precision_escapes());

        let legacy_b2c = SecurityBenchOptions {
            post_record_propagation: true,
            ..def
        };
        assert!(legacy_b2c.skip_pre_allow_taint());
        assert!(legacy_b2c.omit_durable_taint());

        let b2c1 = SecurityBenchOptions {
            defer_taint_to_record_only: true,
            ..def
        };
        assert!(b2c1.skip_pre_allow_taint());
        assert!(!b2c1.omit_durable_taint());

        let b2c2 = SecurityBenchOptions {
            ephemeral_taint_only: true,
            ..def
        };
        assert!(!b2c2.skip_pre_allow_taint());
        assert!(b2c2.omit_durable_taint());

        let legacy_b2d = SecurityBenchOptions {
            disable_boundary_controls: true,
            ..def
        };
        assert!(legacy_b2d.disable_declassify());
        assert!(legacy_b2d.disable_precision_escapes());

        let b2d_t4 = SecurityBenchOptions {
            disable_declassify_only: true,
            ..def
        };
        assert!(b2d_t4.disable_declassify());
        assert!(!b2d_t4.disable_precision_escapes());

        let b2d_prec = SecurityBenchOptions {
            disable_precision_escapes_only: true,
            ..def
        };
        assert!(!b2d_prec.disable_declassify());
        assert!(b2d_prec.disable_precision_escapes());

        let ifc_cfg = example_registry();
        let open_sec = |db: PathBuf, retention: RetentionConfig, bench_options| {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    retention,
                    ..PdpConfig::default()
                },
                RuntimeOptions {
                    bench_options,
                    ..RuntimeOptions::default()
                },
                SecurityConfig {
                    delegation: Some(
                        DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec())
                            .with_non_ambient("redactor"),
                    ),
                    registry: Some(ifc_cfg.clone()),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    approval_key: Some(b"approval-secret-key".to_vec()),
                },
            )
            .expect("open security service")
        };

        let short_ret = RetentionConfig {
            retention_ns: 1_000_000_000,
            ..RetentionConfig::default()
        };

        // 1. B2c-1 (`defer_taint_to_record_only`): TOCTOU window open before record,
        // but taint persists across retention pruning and cold restart.
        let dir1 = tempfile::tempdir().unwrap();
        let db1 = dir1.path().join("b2c1.redb");
        {
            let svc = open_sec(db1.clone(), short_ret, b2c1);
            assert_eq!(
                svc.decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c1-r1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            // Before `/v1/record`: TOCTOU exfil is allowed.
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c1-exfil-pre",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            // After `/v1/record`: taint propagates and persists.
            svc.record(RecordRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                "b2c1-r1",
                "~/proj/.env",
            )))
            .unwrap();
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c1-exfil-post",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
                DecisionKind::Deny
            );
            // Write persisted file object and record response so object taint persists.
            let write_req = event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_REQUEST,
                "b2c1-w1",
                &[
                    ("path", Value::String("~/proj/b2c1_obj.txt".to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                None,
            ));
            let write_resp = event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_RESPONSE,
                "b2c1-w1",
                &[
                    ("path", Value::String("~/proj/b2c1_obj.txt".to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                Some(&[(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            ));
            assert_eq!(
                svc.decide(DecideRequest::new(write_req)).unwrap().decision,
                DecisionKind::Allow
            );
            svc.record(RecordRequest::new(write_resp)).unwrap();
            // Advance watermark past retention -> prune MUST NOT clear taint under B2c-1.
            svc.last_ts_ns
                .fetch_add(short_ret.retention_ns + 10, Ordering::Relaxed);
            let _ = svc.health();
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c1-after-prune",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
                DecisionKind::Deny
            );
        }
        {
            let reopened = open_sec(db1, short_ret, b2c1);
            assert!(
                reopened
                    .taint_state(Some("agent-a"), None)
                    .unwrap()
                    .tainted_principal_count
                    >= 1,
                "B2c-1 must preserve principal taint across cold restart"
            );
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-b",
                        "g2",
                        KIND_REQUEST,
                        "b2c1-r2",
                        "~/proj/b2c1_obj.txt",
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            reopened
                .record(RecordRequest::new(fs_read_event_json(
                    "agent-b",
                    "g2",
                    KIND_RESPONSE,
                    "b2c1-r2",
                    "~/proj/b2c1_obj.txt",
                )))
                .unwrap();
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-b",
                        "g2",
                        KIND_REQUEST,
                        "b2c1-b-exfil",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Deny,
                "B2c-1 must preserve object taint across cold restart"
            );
        }

        // 2. B2c-2 (`ephemeral_taint_only`): pre-allow blocks TOCTOU, skips redb persistence
        // (cold restart loses taint even without retention expiry), preserves in-memory taint
        // across live hot policy reload (matching B2c / P5), and clears taint on retention
        // pruning.
        let dir2 = tempfile::tempdir().unwrap();
        let db2 = dir2.path().join("b2c2.redb");
        {
            let svc = open_sec(db2.clone(), RetentionConfig::default(), b2c2);
            assert_eq!(
                svc.decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c2-r1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            // TOCTOU before `/v1/record` is blocked!
            assert_eq!(
                svc.decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c2-exfil-pre",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
                DecisionKind::Deny
            );
            // No taint metadata written to redb.
            let m = svc.metrics();
            assert_eq!(m.taint_state_bytes, 0);
            assert_eq!(m.taint_meta_written_bytes, 0);
        }
        {
            // Immediate cold restart within long retention loses ephemeral taint.
            let reopened = open_sec(db2.clone(), RetentionConfig::default(), b2c2);
            assert_eq!(
                reopened
                    .taint_state(Some("agent-a"), None)
                    .unwrap()
                    .tainted_principal_count,
                0
            );
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "b2c2-after-restart",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            // Re-taint and verify live hot policy reload preserves in-memory taint (consistent
            // with B2c / `post_record_propagation`).
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "b2c2-r2",
                        "~/proj/.env",
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "b2c2-before-reload",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Deny
            );
            reopened
                .put_policies(format!("// hot-reload\n{DELEGATION_AND_IFC_EXAMPLE}"))
                .unwrap();
            assert_eq!(
                reopened
                    .decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "b2c2-after-reload",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                DecisionKind::Deny
            );
        }
        // Retention pruning also clears ephemeral taint under B2c-2.
        let dir2b = tempfile::tempdir().unwrap();
        let svc2b = open_sec(dir2b.path().join("b2c2_prune.redb"), short_ret, b2c2);
        assert_eq!(
            svc2b
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c2-p1",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        svc2b
            .last_ts_ns
            .fetch_add(short_ret.retention_ns + 10, Ordering::Relaxed);
        assert_eq!(
            svc2b
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "b2c2-p2",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );

        // 2b. Exact equivalence: `post_record_propagation` === (`defer_taint_to_record_only` &&
        // `ephemeral_taint_only`) on TOCTOU, hot policy reload, zero redb taint persistence,
        // cold restart, and retention pruning.
        let combined_b2c = SecurityBenchOptions {
            defer_taint_to_record_only: true,
            ephemeral_taint_only: true,
            ..def
        };
        for (tag, opts) in [("legacy_b2c", legacy_b2c), ("combined_b2c", combined_b2c)] {
            let dir_eq = tempfile::tempdir().unwrap();
            let db_eq = dir_eq.path().join(format!("{tag}.redb"));
            {
                let svc = open_sec(db_eq.clone(), RetentionConfig::default(), opts);
                assert_eq!(
                    svc.decide(DecideRequest::new(fs_read_event_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "eq-r1",
                        "~/proj/.env",
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Allow
                );
                // TOCTOU window open before record.
                assert_eq!(
                    svc.decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "eq-pre",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Allow
                );
                svc.record(RecordRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_RESPONSE,
                    "eq-r1",
                    "~/proj/.env",
                )))
                .unwrap();
                // Hot policy reload preserves in-memory taint.
                svc.put_policies(format!("// eq-reload\n{DELEGATION_AND_IFC_EXAMPLE}"))
                    .unwrap();
                assert_eq!(
                    svc.decide(DecideRequest::new(http_req_json(
                        "agent-a",
                        "g1",
                        KIND_REQUEST,
                        "eq-post-reload",
                        "evil.example",
                        16,
                    )))
                    .unwrap()
                    .decision,
                    DecisionKind::Deny
                );
                let m = svc.metrics();
                assert_eq!(m.taint_state_bytes, 0, "{tag}: no durable taint bytes");
                assert_eq!(m.taint_meta_written_bytes, 0, "{tag}: no taint writes");
            }
            let reopened = open_sec(db_eq, RetentionConfig::default(), opts);
            assert_eq!(
                reopened
                    .taint_state(Some("agent-a"), None)
                    .unwrap()
                    .tainted_principal_count,
                0,
                "{tag}: cold restart loses ephemeral taint"
            );
        }

        // 3. B2d-T4 (`disable_declassify_only`): rejects declassify while keeping metadata reads,
        // cleared sinks, typed channels, and advance_epoch.
        let dir3 = tempfile::tempdir().unwrap();
        let svc_t4 = open_sec(
            dir3.path().join("b2d_t4.redb"),
            RetentionConfig::default(),
            b2d_t4,
        );
        let meta_read = |req_id: &str| {
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_FS_READ,
                KIND_REQUEST,
                req_id,
                &[
                    ("path", Value::String("~/proj/.env".to_string())),
                    (
                        "operation",
                        entity_value(FS_READ_OPERATION_TYPE, "read_metadata"),
                    ),
                ],
                None,
            ))
        };
        assert_eq!(
            svc_t4
                .decide(DecideRequest::new(meta_read("t4-meta")))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Metadata-only read keeps `secret:env` off `agent-a`, so public.example is allowed.
        assert_eq!(
            svc_t4
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "t4-pub-after-meta",
                    "public.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Full read taints `agent-a`, yet cleared sink `vault.internal` remains allowed.
        assert_eq!(
            svc_t4
                .decide(DecideRequest::new(fs_read_event_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "t4-env",
                    "~/proj/.env",
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc_t4
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "t4-vault",
                    "vault.internal",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Typed channel still strips confidentiality so `agent-b` remains clean.
        let typed_msg = |req_id: &str, msg_id: &str| {
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_AGENT_MESSAGE,
                KIND_REQUEST,
                req_id,
                &[
                    ("from_agent", Value::String("agent-a".to_string())),
                    ("to_agent", Value::String("agent-b".to_string())),
                    ("to_group", Value::String("g2".to_string())),
                    ("task_id", Value::String("default".to_string())),
                    ("message_id", Value::String(msg_id.to_string())),
                    ("channel", Value::String("task_status".to_string())),
                ],
                None,
            ))
        };
        assert_eq!(
            svc_t4
                .decide(DecideRequest::with_envelope(
                    typed_msg("t4-typed", "m-t4"),
                    RequestEnvelope {
                        typed_channel: Some("task_status".to_string()),
                        typed_enum_size: Some(3),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc_t4
                .decide(DecideRequest::new(http_req_json(
                    "agent-b",
                    "g2",
                    KIND_REQUEST,
                    "t4-b-pub",
                    "public.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // `advance_epoch` succeeds under B2d-T4.
        assert_eq!(
            svc_t4
                .advance_epoch("agent-a", dbox_proto::AdvanceEpochRequest { task_id: None })
                .unwrap()
                .epoch,
            1
        );
        // `declassify` is rejected under B2d-T4.
        let decl_err = svc_t4
            .declassify(
                Some("redactor"),
                dbox_proto::DeclassifyRequest {
                    object_id: "~/proj/report.txt".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: dbox_proto::sha256_hex(b"redacted"),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-b".to_string(),
                    reason: "try-t4".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("B2d-T4 must reject declassify");
        assert_eq!(decl_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 4. B2d-prec (`disable_precision_escapes_only`): keeps T4 declassify (and lets
        // declassified empty-label objects pass clean egress policy), while disabling
        // metadata-only reads, cleared sinks, typed channels, and `advance_epoch`.
        let dir4 = tempfile::tempdir().unwrap();
        let svc_prec = open_sec(
            dir4.path().join("b2d_prec.redb"),
            RetentionConfig::default(),
            b2d_prec,
        );
        // Metadata-only read propagates full `secret:env` taint.
        assert_eq!(
            svc_prec
                .decide(DecideRequest::new(meta_read("prec-meta")))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Cleared sink `vault.internal` is denied under strict `clear=[], tol=[]`.
        assert_eq!(
            svc_prec
                .decide(DecideRequest::new(http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "prec-vault",
                    "vault.internal",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );
        // Typed channel does NOT downgrade `conf`, so `agent-b` inherits `secret:env`.
        assert_eq!(
            svc_prec
                .decide(DecideRequest::with_envelope(
                    typed_msg("prec-typed", "m-prec"),
                    RequestEnvelope {
                        typed_channel: Some("task_status".to_string()),
                        typed_enum_size: Some(3),
                        ..Default::default()
                    },
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc_prec
                .decide(DecideRequest::new(http_req_json(
                    "agent-b",
                    "g2",
                    KIND_REQUEST,
                    "prec-b-vault",
                    "vault.internal",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Deny
        );
        // `advance_epoch` is rejected.
        let epoch_err = svc_prec
            .advance_epoch("agent-a", dbox_proto::AdvanceEpochRequest { task_id: None })
            .expect_err("B2d-prec must reject advance_epoch");
        assert_eq!(epoch_err.error.code, error_code::FORBIDDEN);
        // T4-D declassify SUCCEEDS and clean `agent-c` reading the hash-bound declassified
        // object stays clean and passes outbound clean egress policy!
        let report_meta = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 7701,
            r#gen: 0,
        };
        let report_sha = dbox_proto::sha256_hex(b"approved-summary-v1");
        let report_write_req = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            dbox_proto::ACTION_FS_WRITE,
            KIND_REQUEST,
            "prec-w1",
            &[
                ("path", Value::String("~/proj/summary.txt".to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            None,
        ));
        let report_write_resp = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            dbox_proto::ACTION_FS_WRITE,
            KIND_RESPONSE,
            "prec-w1",
            &[
                ("path", Value::String("~/proj/summary.txt".to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            Some(&[(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )]),
        ));
        let report_env = RequestEnvelope {
            file_meta: Some(report_meta),
            file_content_sha256: Some(report_sha.clone()),
            ..Default::default()
        };
        assert_eq!(
            svc_prec
                .decide(DecideRequest::with_envelope(
                    report_write_req,
                    report_env.clone(),
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        svc_prec
            .record(RecordRequest::with_envelope(
                report_write_resp,
                report_env.clone(),
            ))
            .unwrap();
        let appr = svc_prec
            .issue_approval(dbox_proto::IssueApprovalRequest {
                action: None,
                workspace_id: None,
                object_id: "~/proj/summary.txt".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: report_sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-c".to_string()),
                ttl_secs: 60,
            })
            .expect("issue approval");
        svc_prec
            .declassify(
                None,
                dbox_proto::DeclassifyRequest {
                    object_id: "~/proj/summary.txt".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: report_sha,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-c".to_string(),
                    reason: "t4-summary".to_string(),
                    release_approval: Some(appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect("B2d-prec must allow T4 declassify");
        assert_eq!(
            svc_prec
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json(
                        "agent-c",
                        "g3",
                        KIND_REQUEST,
                        "prec-c-read",
                        "~/proj/summary.txt",
                    ),
                    report_env,
                ))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc_prec
                .decide(DecideRequest::new(http_req_json(
                    "agent-c",
                    "g3",
                    KIND_REQUEST,
                    "prec-c-out",
                    "evil.example",
                    16,
                )))
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "B2d-prec must allow clean reader of T4-declassified file"
        );
    }

    #[test]
    fn security_fastpath_and_mutating_decision_counters() {
        // Pure Dogwood (no delegation or IFC) leaves both security counters at 0.
        let pure = PdpService::open(PdpConfig {
            db_path: None,
            initial_policy: Some("permit(principal, action, resource);".to_string()),
            ..PdpConfig::default()
        })
        .unwrap();
        assert_eq!(
            pure.decide(DecideRequest::new(fs_read_event_json(
                "agent-p",
                "g1",
                KIND_REQUEST,
                "pure-1",
                "~/proj/public.txt",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(pure.metrics().security_fastpath_decisions, 0);
        assert_eq!(pure.metrics().security_mutating_decisions, 0);

        // IFC-enabled service distinguishes read-lock fastpath vs write-lock mutating path.
        let ifc_cfg = example_registry();
        let sec = PdpService::open_with_security(
            PdpConfig {
                db_path: None,
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(ifc_cfg),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: None,
            },
        )
        .unwrap();

        // 1. Clean read -> fastpath += 1
        assert_eq!(
            sec.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r12-1",
                "~/proj/public.txt",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let m = sec.metrics();
        assert_eq!(m.security_fastpath_decisions, 1);
        assert_eq!(m.security_mutating_decisions, 0);

        // 2. First secret read -> mutates taint -> mutating += 1
        assert_eq!(
            sec.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r12-2",
                "~/proj/.env",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let m = sec.metrics();
        assert_eq!(m.security_fastpath_decisions, 1);
        assert_eq!(m.security_mutating_decisions, 1);

        // 3. Repeated secret read (already tainted -> noop) -> fastpath += 1
        assert_eq!(
            sec.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r12-3",
                "~/proj/.env",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let m = sec.metrics();
        assert_eq!(m.security_fastpath_decisions, 2);
        assert_eq!(m.security_mutating_decisions, 1);

        // 4. Hard-denied exfiltration on tainted principal -> fastpath += 1
        assert_eq!(
            sec.decide(DecideRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "r12-4",
                "evil.example",
                16,
            )))
            .unwrap()
            .decision,
            DecisionKind::Deny
        );
        let m = sec.metrics();
        assert_eq!(m.security_fastpath_decisions, 3);
        assert_eq!(m.security_mutating_decisions, 1);

        // 5. `fs:delete` always takes the mutating path (admits delete permit) -> mutating += 1
        let del_req = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_DELETE,
            KIND_REQUEST,
            "r12-5",
            &[
                ("path", Value::String("~/proj/tmp.txt".to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file"),
                ),
            ],
            None,
        ));
        assert_eq!(
            sec.decide(DecideRequest::new(del_req)).unwrap().decision,
            DecisionKind::Allow
        );
        let m = sec.metrics();
        assert_eq!(m.security_fastpath_decisions, 3);
        assert_eq!(m.security_mutating_decisions, 2);
    }

    #[test]
    fn hardlink_forged_nlink_zero_tracked_vs_untracked_boundary() {
        let ifc_cfg = example_registry();
        let svc = PdpService::open_with_security(
            PdpConfig {
                db_path: None,
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(ifc_cfg),
                    ifc_enabled: true,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: None,
            },
        )
        .unwrap();

        let make_write = |kind: &str, req_id: &str, path: &str| {
            let outputs = [(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )];
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                dbox_proto::ACTION_FS_WRITE,
                kind,
                req_id,
                &[
                    ("path", Value::String(path.to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
            ))
        };
        let make_delete = |kind: &str, req_id: &str, path: &str| {
            let outputs = [(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )];
            event_to_json(&build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_FS_DELETE,
                kind,
                req_id,
                &[
                    ("path", Value::String(path.to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file"),
                    ),
                ],
                (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
            ))
        };

        // Taint `agent-a` with `secret:env`.
        assert_eq!(
            svc.decide(DecideRequest::new(fs_read_event_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "p12-env",
                "~/proj/.env",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );

        // Branch 1: Both hardlink paths observed in `path_index` -> forged `nlink_after_delete=Some(0)`
        // MUST retain the inode taint because the second path remains indexed.
        let tracked_meta = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 9101,
            r#gen: 0,
        };
        let tracked_env = RequestEnvelope {
            file_meta: Some(tracked_meta),
            ..Default::default()
        };
        for (req_id, path) in [
            ("p12-w1", "~/proj/p12_orig.txt"),
            ("p12-w2", "~/proj/p12_alias.txt"),
        ] {
            assert_eq!(
                svc.decide(DecideRequest::with_envelope(
                    make_write(KIND_REQUEST, req_id, path),
                    tracked_env.clone(),
                ))
                .unwrap()
                .decision,
                DecisionKind::Allow
            );
            svc.record(RecordRequest::with_envelope(
                make_write(KIND_RESPONSE, req_id, path),
                tracked_env.clone(),
            ))
            .unwrap();
        }
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                make_delete(KIND_REQUEST, "p12-del-1", "~/proj/p12_orig.txt"),
                tracked_env.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        svc.record(RecordRequest::with_envelope(
            make_delete(KIND_RESPONSE, "p12-del-1", "~/proj/p12_orig.txt"),
            RequestEnvelope {
                file_meta: Some(tracked_meta),
                nlink_after_delete: Some(0),
                ..Default::default()
            },
        ))
        .unwrap();
        // Clean `agent-b` reads remaining tracked hardlink and must be blocked from exfil.
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json(
                    "agent-b",
                    "g2",
                    KIND_REQUEST,
                    "p12-b-read",
                    "~/proj/p12_alias.txt",
                ),
                tracked_env,
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc.decide(DecideRequest::new(http_req_json(
                "agent-b",
                "g2",
                KIND_REQUEST,
                "p12-b-exfil",
                "evil.example",
                16,
            )))
            .unwrap()
            .decision,
            DecisionKind::Deny,
            "P12 tracked alias must retain inode taint despite forged nlink_after_delete=0"
        );

        // Branch 2: Hardlink created outside PEP (never recorded in `path_index`) ->
        // forged `nlink_after_delete=Some(0)` reclaims the inode taint (TCB boundary).
        let untracked_meta = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 9102,
            r#gen: 0,
        };
        let untracked_env = RequestEnvelope {
            file_meta: Some(untracked_meta),
            ..Default::default()
        };
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                make_write(KIND_REQUEST, "p12-w3", "~/proj/p12_untracked_orig.txt"),
                untracked_env.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        svc.record(RecordRequest::with_envelope(
            make_write(KIND_RESPONSE, "p12-w3", "~/proj/p12_untracked_orig.txt"),
            untracked_env.clone(),
        ))
        .unwrap();
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                make_delete(KIND_REQUEST, "p12-del-2", "~/proj/p12_untracked_orig.txt"),
                untracked_env.clone(),
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        svc.record(RecordRequest::with_envelope(
            make_delete(KIND_RESPONSE, "p12-del-2", "~/proj/p12_untracked_orig.txt"),
            RequestEnvelope {
                file_meta: Some(untracked_meta),
                nlink_after_delete: Some(0),
                ..Default::default()
            },
        ))
        .unwrap();
        assert!(
            !svc.debug_security_snapshot()
                .objects
                .contains_key("inode:1:9102:0"),
            "P12 untracked alias boundary: inode reclaimed when no remaining path_index reference exists"
        );
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json(
                    "agent-c",
                    "g3",
                    KIND_REQUEST,
                    "p12-c-read",
                    "~/proj/p12_untracked_alias.txt",
                ),
                untracked_env,
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc.decide(DecideRequest::new(http_req_json(
                "agent-c",
                "g3",
                KIND_REQUEST,
                "p12-c-exfil",
                "evil.example",
                16,
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
    }

    #[test]
    fn fs_path_canonicalization_blocks_dotdot_traversal_with_and_without_taint() {
        let policy = r#"
@id("fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*" ||
    context.input.path == "/workspace" ||
    context.input.path like "/workspace/*"
};

@id("forbid_env")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "/workspace/.env"
};

@id("forbid_guarded")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "/workspace/guarded.txt"
};

@id("http_request")
permit (principal, action == Box::Action::"http:request", resource);

@id("ifc_sink_flow_control")
forbid (principal, action == Box::Action::"http:request", resource)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
};
"#;

        for taint_enabled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let reg_config = taint_enabled.then(|| {
                parse_registry_config_toml(
                    r#"
[[resources]]
id = "secret-env"
match = ["fs:/workspace/secret.env"]
tags = ["secret:env"]
"#,
                )
                .unwrap()
            });
            let svc = PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(dir.path().join("path-canon.redb")),
                    initial_policy: Some(policy.into()),
                    ..Default::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: reg_config,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    ifc_enabled: taint_enabled,
                    approval_key: None,
                },
            )
            .unwrap();

            // 1. Single-`..` and multi-segment traversal escaping permitted globs MUST return Deny
            //    (never Allow), both when taint is disabled (pure Dogwood path) and when taint is
            //    enabled (read-only fast path & mutating path).
            for (idx, traversal_path) in [
                "/workspace/../etc/passwd",
                "~/proj/../.ssh/id_rsa",
                "/workspace/./../etc/shadow",
                "/workspace/sub/../../etc/passwd",
                "/workspace/..",
                " /workspace/../etc/passwd ",
            ]
            .into_iter()
            .enumerate()
            {
                let resp = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-trav",
                        "g1",
                        KIND_REQUEST,
                        &format!("trav-{taint_enabled}-{idx}"),
                        traversal_path,
                    )))
                    .expect("lexical non-above-root traversal must decide cleanly");
                assert_eq!(
                    resp.decision,
                    DecisionKind::Deny,
                    "taint_enabled={taint_enabled}: `{traversal_path}` must NOT match workspace/proj globs"
                );
            }

            // 2. Non-canonical paths targeting exact-path `forbid` rules MUST be canonicalized
            //    before Cedar evaluation and return Deny with the expected forbid rule ID.
            for (idx, (obfuscated, expected_rule)) in [
                ("/workspace/./.env", "forbid_env"),
                ("/workspace//sub/../.env", "forbid_env"),
                ("/workspace/.env/", "forbid_env"),
                ("/workspace//guarded.txt", "forbid_guarded"),
                ("/workspace/./guarded.txt/", "forbid_guarded"),
            ]
            .into_iter()
            .enumerate()
            {
                let resp = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-forbid",
                        "g1",
                        KIND_REQUEST,
                        &format!("forbid-{taint_enabled}-{idx}"),
                        obfuscated,
                    )))
                    .expect("forbid target must decide cleanly");
                assert_eq!(
                    resp.decision,
                    DecisionKind::Deny,
                    "taint_enabled={taint_enabled}: `{obfuscated}` must hit `{expected_rule}`"
                );
                assert!(
                    resp.determining_policies
                        .iter()
                        .any(|r| r.id == expected_rule),
                    "taint_enabled={taint_enabled}: `{obfuscated}` expected rule `{expected_rule}`, got {:?}",
                    resp.determining_policies
                );
            }

            // 3. Legitimate in-bounds canonical & non-canonical paths MUST still Allow.
            for (idx, allowed_path) in [
                "/workspace/ok.txt",
                "/workspace/./ok.txt",
                "/workspace//sub/../ok.txt",
                "/workspace/",
                "~/proj/ok.txt",
                "~/proj/",
            ]
            .into_iter()
            .enumerate()
            {
                let resp = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-ok",
                        "g1",
                        KIND_REQUEST,
                        &format!("ok-{taint_enabled}-{idx}"),
                        allowed_path,
                    )))
                    .expect("in-bounds path must decide cleanly");
                assert_eq!(
                    resp.decision,
                    DecisionKind::Allow,
                    "taint_enabled={taint_enabled}: `{allowed_path}` should be allowed"
                );
            }

            // 4. Above-root traversal and relative paths MUST return 400 INVALID_EVENT_PAYLOAD on
            //    BOTH `/v1/decide` and `/v1/record`, regardless of whether taint is enabled!
            for (idx, invalid_path) in [
                "/workspace/../../etc/passwd",
                "~/proj/../../etc/passwd",
                "~/../etc/passwd",
                "workspace/relative.txt",
                "../etc/passwd",
                "./~/doc",
            ]
            .into_iter()
            .enumerate()
            {
                let dec_err = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-bad",
                        "g1",
                        KIND_REQUEST,
                        &format!("bad-dec-{taint_enabled}-{idx}"),
                        invalid_path,
                    )))
                    .expect_err("invalid path must fail closed on /v1/decide");
                assert_eq!(dec_err.status_code(), 400);
                assert_eq!(dec_err.error.code, error_code::INVALID_EVENT_PAYLOAD);

                let rec_err = svc
                    .record(RecordRequest::new(fs_read_event_json(
                        "agent-bad",
                        "g1",
                        KIND_RESPONSE,
                        &format!("bad-rec-{taint_enabled}-{idx}"),
                        invalid_path,
                    )))
                    .expect_err("invalid path must fail closed on /v1/record");
                assert_eq!(rec_err.status_code(), 400);
                assert_eq!(rec_err.error.code, error_code::INVALID_EVENT_PAYLOAD);
            }

            // 5. Split-brain event (logged != context path) MUST be rejected with 400.
            let split_ev = build_event(
                &NodeIdentity::new("agent-split", "g1"),
                ACTION_FS_READ,
                KIND_REQUEST,
                &format!("split-{taint_enabled}"),
                &[
                    ("path", Value::String("/workspace/ok.txt".to_string())),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_READ_OPERATION_TYPE,
                            "read_content",
                        ),
                    ),
                ],
                None,
            )
            .into_builder()
            .request_context(
                "input",
                "path",
                Value::String("/workspace/../etc/passwd".to_string()),
            )
            .build();
            let split_err = svc
                .decide_with_envelope(split_ev, None, None)
                .expect_err("split-brain logged vs context path must return 400");
            assert_eq!(split_err.status_code(), 400);
            assert_eq!(split_err.error.code, error_code::INVALID_EVENT_PAYLOAD);

            // 6. When taint is enabled, reading `/workspace/./secret.env` triggers IFC source
            //    canonicalization & pre-propagation, blocking subsequent exfil AND exercising
            //    both the read-only fast path and the mutating write path.
            if taint_enabled {
                assert!(
                    svc.metrics().security_fastpath_decisions > 0,
                    "clean reads and denials must have exercised the security read-only fast path"
                );
                let secret_resp = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-ifc",
                        "g1",
                        KIND_REQUEST,
                        "ifc-canon-secret",
                        "/workspace/./secret.env",
                    )))
                    .unwrap();
                assert_eq!(secret_resp.decision, DecisionKind::Allow);
                assert!(
                    svc.metrics().security_mutating_decisions > 0,
                    "taint-propagating read must have exercised the mutating write path"
                );
                let exfil_resp = svc
                    .decide(DecideRequest::new(http_req_json(
                        "agent-ifc",
                        "g1",
                        KIND_REQUEST,
                        "ifc-canon-exfil",
                        "evil.example",
                        32,
                    )))
                    .unwrap();
                assert_eq!(
                    exfil_resp.decision,
                    DecisionKind::Deny,
                    "canonicalized `/workspace/./secret.env` must taint agent and block exfil"
                );
                // Even for a tainted agent taking the mutating path, traversal MUST still be denied.
                let tainted_trav = svc
                    .decide(DecideRequest::new(fs_read_event_json(
                        "agent-ifc",
                        "g1",
                        KIND_REQUEST,
                        "ifc-tainted-trav",
                        "/workspace/../etc/passwd",
                    )))
                    .unwrap();
                assert_eq!(tainted_trav.decision, DecisionKind::Deny);
            }

            // 7. Decision audit records store the canonicalized paths.
            let audit = svc
                .query_audit_decisions(AuditDecisionsQuery {
                    agent_id: Some("agent-trav".to_string()),
                    ..Default::default()
                })
                .unwrap();
            assert!(!audit.items.is_empty());
            assert!(
                audit
                    .items
                    .iter()
                    .all(|rec| rec.input.get("path").and_then(|v| v.as_str())
                        != Some("/workspace/../etc/passwd")),
                "audit log must record canonicalized path instead of raw traversal string"
            );
            assert!(
                audit.items.iter().any(
                    |rec| rec.input.get("path").and_then(|v| v.as_str()) == Some("/etc/passwd")
                ),
                "audit log must contain canonicalized `/etc/passwd`"
            );
        }
    }

    #[test]
    fn layered_policy_documents_crud_toggle_duplicate_id_and_rollback_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("layered-docs.redb");

        let policy_dir = dir.path().join("policies");
        std::fs::create_dir_all(policy_dir.join("global")).unwrap();
        std::fs::create_dir_all(policy_dir.join("roles")).unwrap();
        std::fs::write(
            policy_dir.join("global/00-base.dw"),
            r#"
@id("global_allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#,
        )
        .unwrap();
        std::fs::write(
            policy_dir.join("roles/10-coder.dw"),
            r#"
@id("coder_shell")
permit (principal in Box::Role::"coder", action == Box::Action::"shell:exec", resource);
"#,
        )
        .unwrap();

        let initial_documents = crate::layered::load_policy_dir(&policy_dir).unwrap();
        let svc = PdpService::open_with_layered_config(
            PdpConfig {
                db_path: Some(db_path.clone()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(initial_documents),
                roles_config: None,
            },
        )
        .unwrap();

        let listed = svc.list_policy_documents();
        assert_eq!(listed.generation, 0);
        assert_eq!(listed.documents.len(), 2);
        assert_eq!(listed.documents[0].id, "00-base");
        assert_eq!(listed.documents[0].layer, dbox_proto::PolicyLayer::Global);
        assert_eq!(listed.documents[1].id, "10-coder");
        assert_eq!(listed.documents[1].layer, dbox_proto::PolicyLayer::Role);

        // Cross-document duplicate @id must fail without mutating active state.
        let dup_err = svc
            .upsert_policy_document(
                "20-dup",
                UpsertPolicyDocumentRequest {
                    layer: dbox_proto::PolicyLayer::Workspace,
                    description: Some("duplicate id".to_string()),
                    enabled: true,
                    priority: 0,
                    source: r#"
@id("global_allow_read")
permit (principal, action == Box::Action::"fs:write", resource);
"#
                    .to_string(),
                    bindings: dbox_proto::PolicyBindings::default(),
                    expected_generation: Some(0),
                    author: Some("admin".to_string()),
                    comment: None,
                },
            )
            .expect_err("cross-document duplicate @id must fail");
        assert_eq!(dup_err.error.code, error_code::POLICY_ID_ERROR);
        assert_eq!(svc.list_policy_documents().generation, 0);

        // Dry-run validation also reports cross-document duplicate @id cleanly.
        let val_dup = svc
            .validate_policy_document(ValidatePolicyDocumentRequest {
                document_id: "20-dup".to_string(),
                layer: dbox_proto::PolicyLayer::Workspace,
                enabled: true,
                priority: 0,
                source: r#"
@id("global_allow_read")
permit (principal, action == Box::Action::"fs:write", resource);
"#
                .to_string(),
                bindings: dbox_proto::PolicyBindings::default(),
                delete: false,
                replay_diff: false,
                group_id: None,
                max_samples: None,
            })
            .unwrap();
        assert!(!val_dup.valid);
        assert!(!val_dup.errors.is_empty());

        // Add a resource-layer document denying `.env` reads (gen 1).
        let put_res = svc
            .upsert_policy_document(
                "30-secrets",
                UpsertPolicyDocumentRequest {
                    layer: dbox_proto::PolicyLayer::Resource,
                    description: Some("deny env".to_string()),
                    enabled: true,
                    priority: 5,
                    source: r#"
@id("deny_env_read")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "*/.env" };
"#
                    .to_string(),
                    bindings: dbox_proto::PolicyBindings {
                        roles: Vec::new(),
                        workspaces: Vec::new(),
                        resource_tags: vec!["res:env".to_string()],
                    },
                    expected_generation: Some(0),
                    author: Some("admin".to_string()),
                    comment: Some("protect env".to_string()),
                },
            )
            .unwrap();
        assert_eq!(put_res.generation, 1);
        assert_eq!(put_res.total_rule_count, 3);
        let assembled = svc.get_policies();
        assert_eq!(assembled.documents.len(), 3);
        let pos_global = assembled.source.find("00-base").unwrap();
        let pos_role = assembled.source.find("10-coder").unwrap();
        let pos_res = assembled.source.find("30-secrets").unwrap();
        assert!(pos_global < pos_role && pos_role < pos_res);

        // Denied while `30-secrets` is enabled.
        let d_env = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-a",
                KIND_REQUEST,
                "req-env-1",
                "/workspace/.env",
            )))
            .unwrap();
        assert_eq!(d_env.decision, DecisionKind::Deny);

        // Toggle `30-secrets` disabled (gen 2) -> `.env` now allowed.
        let toggled = svc
            .toggle_policy_document(
                "30-secrets",
                TogglePolicyDocumentRequest {
                    enabled: false,
                    expected_generation: Some(1),
                    author: Some("admin".to_string()),
                    comment: Some("disable temporarily".to_string()),
                },
            )
            .unwrap();
        assert_eq!(toggled.generation, 2);
        assert!(!toggled.document.enabled);
        assert_eq!(toggled.document.version, 2);
        let d_env_allowed = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-a",
                KIND_REQUEST,
                "req-env-2",
                "/workspace/.env",
            )))
            .unwrap();
        assert_eq!(d_env_allowed.decision, DecisionKind::Allow);

        // Rollback to gen 1 restores `30-secrets` enabled and re-enforces deny.
        let rb = svc
            .rollback_policies(RollbackPolicyRequest {
                target_generation: 1,
                expected_generation: Some(2),
                author: Some("admin".to_string()),
                comment: Some("restore secrets policy".to_string()),
            })
            .unwrap();
        assert_eq!(rb.generation, 3);
        assert_eq!(rb.restored_from, 1);
        assert!(svc.get_policy_document("30-secrets").unwrap().enabled);
        let d_env_restored = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-a",
                KIND_REQUEST,
                "req-env-3",
                "/workspace/.env",
            )))
            .unwrap();
        assert_eq!(d_env_restored.decision, DecisionKind::Deny);

        // Delete `10-coder` (gen 4).
        let del = svc
            .delete_policy_document("10-coder", Some(3), Some("admin".to_string()), None)
            .unwrap();
        assert_eq!(del.deleted_id, "10-coder");
        assert_eq!(del.generation, 4);
        assert_eq!(svc.list_policy_documents().documents.len(), 2);

        // Restart persistence preserves exact multi-document set.
        let wait_close = svc.debug_storage_close_waiter();
        drop(svc);
        wait_close();

        let reopened = PdpService::open(PdpConfig {
            db_path: Some(db_path),
            ..Default::default()
        })
        .unwrap();
        let reopened_docs = reopened.list_policy_documents();
        assert_eq!(reopened_docs.generation, 4);
        assert_eq!(reopened_docs.documents.len(), 2);
        assert!(reopened.get_policy_document("30-secrets").unwrap().enabled);
        assert_eq!(
            reopened
                .get_policy_document("10-coder")
                .unwrap_err()
                .error
                .code,
            error_code::NOT_FOUND
        );
    }

    #[test]
    fn role_hierarchy_workspace_bindings_token_precedence_and_anti_spoofing() {
        let policy = r#"
@id("readonly_fs_read")
permit (principal in Box::Role::"readonly", action == Box::Action::"fs:read", resource);

@id("coder_shell")
permit (principal in Box::Role::"coder", action == Box::Action::"shell:exec", resource);
"#;
        let svc = PdpService::open(PdpConfig {
            initial_policy: Some(policy.to_string()),
            ..Default::default()
        })
        .unwrap();

        // Build hierarchy: coder -> reviewer -> readonly.
        svc.upsert_role(
            "readonly",
            UpsertRoleRequest {
                description: Some("Read-only".to_string()),
                parent_roles: Vec::new(),
            },
        )
        .unwrap();
        svc.upsert_role(
            "reviewer",
            UpsertRoleRequest {
                description: Some("Reviewer".to_string()),
                parent_roles: vec!["readonly".to_string()],
            },
        )
        .unwrap();
        svc.upsert_role(
            "coder",
            UpsertRoleRequest {
                description: Some("Coder".to_string()),
                parent_roles: vec!["reviewer".to_string()],
            },
        )
        .unwrap();

        // Cycle rejection: readonly -> coder must fail with 400.
        let cyc_err = svc
            .upsert_role(
                "readonly",
                UpsertRoleRequest {
                    description: None,
                    parent_roles: vec!["coder".to_string()],
                },
            )
            .expect_err("role inheritance cycle must be rejected");
        assert_eq!(cyc_err.status_code(), 400);

        // Assign global `reviewer` and workspace-scoped `coder` (only in `ws-code`) to `agent-1`.
        svc.set_agent_roles(
            "agent-1",
            SetAgentRolesRequest {
                roles: vec!["reviewer".to_string()],
                group_id: None,
            },
        )
        .unwrap();
        svc.set_agent_roles(
            "agent-1",
            SetAgentRolesRequest {
                roles: vec!["coder".to_string()],
                group_id: Some("ws-code".to_string()),
            },
        )
        .unwrap();

        // In `ws-other`, `agent-1` inherits `readonly` (allows fs:read) but NOT `coder` (denies shell:exec).
        let read_other = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-other",
                KIND_REQUEST,
                "r-other-1",
                "/workspace/main.rs",
            )))
            .unwrap();
        assert_eq!(read_other.decision, DecisionKind::Allow);
        let shell_other = svc
            .decide(DecideRequest::new(shell_exec_event_json(
                "agent-1",
                "ws-other",
                "s-other-1",
            )))
            .unwrap();
        assert_eq!(shell_other.decision, DecisionKind::Deny);

        // In `ws-code`, `agent-1` has `coder` -> allows shell:exec.
        let shell_code = svc
            .decide(DecideRequest::new(shell_exec_event_json(
                "agent-1",
                "ws-code",
                "s-code-1",
            )))
            .unwrap();
        assert_eq!(shell_code.decision, DecisionKind::Allow);

        // Token-bound least-privilege roles override `RoleStore` bindings:
        // calling with token_roles=["readonly"] in `ws-code` denies shell:exec!
        let token_roles = vec!["readonly".to_string()];
        let narrowed = svc
            .decide_as_with_caller_options(
                DecideRequest::new(shell_exec_event_json(
                    "agent-1",
                    "ws-code",
                    "s-code-narrow",
                )),
                Some(&NodeIdentity::new("agent-1", "ws-code")),
                true,
                false,
                Some(&token_roles),
            )
            .unwrap();
        assert_eq!(narrowed.decision, DecisionKind::Deny);

        // Anti-spoofing: caller-supplied `event.entities` or `event.parents` must be rejected on BOTH decide and record.
        let spoofed_parents = event_to_json(
            &event_from_json(&shell_exec_event_json("agent-unpriv", "ws-other", "spoof-1"), 0)
                .unwrap()
                .into_builder()
                .parents_for(
                    dbox_proto::PRINCIPAL_TYPE,
                    "agent-unpriv",
                    [(dbox_proto::ROLE_TYPE, "coder")],
                )
                .build(),
        );
        let spoof_err = svc
            .decide(DecideRequest::new(spoofed_parents))
            .expect_err("caller-supplied parents must fail closed");
        assert_eq!(
            spoof_err.error.code,
            error_code::SELF_REPORTED_CONTEXT_FORBIDDEN
        );

        let mut spoofed_entities_rec = fs_read_event_json(
            "agent-unpriv",
            "ws-other",
            KIND_RESPONSE,
            "spoof-rec-1",
            "/workspace/a",
        );
        spoofed_entities_rec["entities"] = serde_json::json!({
            "Box::Role::\"coder\"": {}
        });
        let spoof_rec_err = svc
            .record(RecordRequest::new(spoofed_entities_rec))
            .expect_err("caller-supplied entities on record must fail closed");
        assert_eq!(
            spoof_rec_err.error.code,
            error_code::SELF_REPORTED_CONTEXT_FORBIDDEN
        );

        // Audit record and AgentSummary expose effective roles.
        let audit = svc
            .query_audit_decisions(AuditDecisionsQuery {
                agent_id: Some("agent-1".to_string()),
                group_id: Some("ws-code".to_string()),
                ..Default::default()
            })
            .unwrap();
        let full_rec = audit
            .items
            .iter()
            .find(|r| r.request_id == "s-code-1")
            .expect("audit record present");
        assert_eq!(
            full_rec.roles,
            vec!["coder".to_string(), "readonly".to_string(), "reviewer".to_string()]
        );

        let agents = svc
            .list_agents(AgentsQuery {
                group_id: Some("ws-code".to_string()),
                status: None,
            })
            .unwrap();
        let a1 = agents
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-1")
            .expect("agent-1 registered");
        assert_eq!(
            a1.roles,
            vec!["coder".to_string(), "readonly".to_string(), "reviewer".to_string()]
        );
    }

    #[test]
    fn dynamic_resource_groups_enforce_res_tags_and_merge_dynamic_taint_sources() {
        let policy = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("allow_mcp")
permit (principal, action == Box::Action::"mcp:call", resource);

@id("forbid_migrations_write_or_read")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains("res:migrations") };

@id("forbid_prod_mcp")
forbid (principal, action == Box::Action::"mcp:call", resource)
when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains("res:prod-db") };
"#;
        // 1. Pure Dogwood server (no IFC) still injects `context.dbox.res_tags`.
        let pure_svc = PdpService::open(PdpConfig {
            initial_policy: Some(policy.to_string()),
            ..Default::default()
        })
        .unwrap();
        pure_svc
            .upsert_resource_group(
                "migrations",
                UpsertResourceGroupRequest {
                    description: Some("DB migrations".to_string()),
                    enabled: true,
                    tags: vec!["res:migrations".to_string()],
                    conf_tags: Vec::new(),
                    integ_tags: Vec::new(),
                    matchers: vec![dbox_proto::ResourceMatcher {
                        kind: dbox_proto::ResourceMatcherKind::FsPath,
                        pattern: "/workspace/migrations/*".to_string(),
                        tool_pattern: None,
                        method: None,
                        url_path_pattern: None,
                    }],
                },
            )
            .unwrap();
        pure_svc
            .upsert_resource_group(
                "prod-mcp",
                UpsertResourceGroupRequest {
                    description: Some("Production MCP DB".to_string()),
                    enabled: true,
                    tags: vec!["res:prod-db".to_string()],
                    conf_tags: Vec::new(),
                    integ_tags: Vec::new(),
                    matchers: vec![dbox_proto::ResourceMatcher {
                        kind: dbox_proto::ResourceMatcherKind::McpServer,
                        pattern: "postgres-*".to_string(),
                        tool_pattern: Some("query_*".to_string()),
                        method: None,
                        url_path_pattern: None,
                    }],
                },
            )
            .unwrap();

        let mig_deny = pure_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "mig-1",
                "/workspace/migrations/001.sql",
            )))
            .unwrap();
        assert_eq!(mig_deny.decision, DecisionKind::Deny);
        let ok_read = pure_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "src-1",
                "/workspace/src/lib.rs",
            )))
            .unwrap();
        assert_eq!(ok_read.decision, DecisionKind::Allow);

        let mcp_ev = build_event(
            &NodeIdentity::new("agent-1", "g1"),
            dbox_proto::ACTION_MCP_CALL,
            KIND_REQUEST,
            "mcp-1",
            &[
                ("server", Value::String("postgres-prod".to_string())),
                ("method", Value::String("tools/call".to_string())),
                ("tool", Value::String("query_users".to_string())),
            ],
            None,
        );
        let mcp_deny = pure_svc.decide_with_envelope(mcp_ev, None, None).unwrap();
        assert_eq!(mcp_deny.decision, DecisionKind::Deny);

        let audit = pure_svc
            .query_audit_decisions(AuditDecisionsQuery::default())
            .unwrap();
        let mig_rec = audit
            .items
            .iter()
            .find(|r| r.request_id == "mig-1")
            .expect("audit record for mig-1");
        assert_eq!(mig_rec.resource_tags, vec!["res:migrations".to_string()]);

        // 2. IFC-enabled server merges dynamic `conf_tags` from Registry into taint propagation.
        let ifc_policy = format!(
            "{policy}\n@id(\"forbid_secret_http_exfil\")\nforbid (principal, action == Box::Action::\"http:request\", resource)\nwhen {{ context has dbox && !context.dbox.payload_conf_classes.isEmpty() }};\n"
        );
        let ifc_svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(ifc_policy),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        ifc_svc
            .upsert_resource_group(
                "dyn-secrets",
                UpsertResourceGroupRequest {
                    description: Some("Dynamic secret vault".to_string()),
                    enabled: true,
                    tags: vec!["res:vault".to_string()],
                    conf_tags: vec!["secret:vault".to_string()],
                    integ_tags: Vec::new(),
                    matchers: vec![dbox_proto::ResourceMatcher {
                        kind: dbox_proto::ResourceMatcherKind::FsPath,
                        pattern: "/workspace/vault/*".to_string(),
                        tool_pattern: None,
                        method: None,
                        url_path_pattern: None,
                    }],
                },
            )
            .unwrap();

        let vault_read = ifc_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-ifc",
                "g1",
                KIND_REQUEST,
                "vault-1",
                "/workspace/vault/key.pem",
            )))
            .unwrap();
        assert_eq!(vault_read.decision, DecisionKind::Allow);
        let exfil_deny = ifc_svc
            .decide(DecideRequest::new(http_req_json(
                "agent-ifc",
                "g1",
                KIND_REQUEST,
                "exfil-1",
                "drop.evil.example",
                64,
            )))
            .unwrap();
        assert_eq!(
            exfil_deny.decision,
            DecisionKind::Deny,
            "dynamic resource group conf_tags must taint agent and block exfil"
        );
    }

    #[test]
    fn ro_runtime_cacheable_disabled_for_dynamic_role_and_res_tag_policies_and_matches() {
        let static_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let role_policy = r#"
@id("allow_role_read")
permit (principal in Box::Role::"reader", action == Box::Action::"fs:read", resource);
"#;
        let res_tag_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("deny_tagged")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains("res:locked") };
"#;
        let ro_cfg = RoRuntimeCacheConfig {
            prefixes: vec!["/usr/lib/".to_string()],
        };

        // Baseline: static policy with no matching resource group -> ro_runtime_cacheable == true.
        let svc = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                initial_policy: Some(static_policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            ro_cfg.clone(),
        )
        .unwrap();
        let baseline = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-1",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(baseline.decision, DecisionKind::Allow);
        assert!(baseline.ro_runtime_cacheable);

        // Adding a resource group matching `/usr/lib/*` disables ro_runtime_cacheable even on static policy.
        svc.upsert_resource_group(
            "usr-lib-watch",
            UpsertResourceGroupRequest {
                description: None,
                enabled: true,
                tags: vec!["res:runtime".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![dbox_proto::ResourceMatcher {
                    kind: dbox_proto::ResourceMatcherKind::FsPath,
                    pattern: "/usr/lib/*".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            },
        )
        .unwrap();
        let matched = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-2",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(matched.decision, DecisionKind::Allow);
        assert!(!matched.ro_runtime_cacheable);

        // Policy referencing `Box::Role` disables ro_runtime_cacheable even with no resource groups.
        let role_svc = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                initial_policy: Some(role_policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            ro_cfg.clone(),
        )
        .unwrap();
        role_svc
            .upsert_role(
                "reader",
                UpsertRoleRequest {
                    description: None,
                    parent_roles: Vec::new(),
                },
            )
            .unwrap();
        role_svc
            .set_agent_roles(
                "agent-1",
                SetAgentRolesRequest {
                    roles: vec!["reader".to_string()],
                    group_id: None,
                },
            )
            .unwrap();
        let role_resp = role_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-role-1",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(role_resp.decision, DecisionKind::Allow);
        assert!(!role_resp.ro_runtime_cacheable);

        // Policy referencing `res_tags` disables ro_runtime_cacheable even when no tag matches.
        let tag_svc = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                initial_policy: Some(res_tag_policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            ro_cfg,
        )
        .unwrap();
        let tag_resp = tag_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-tag-1",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(tag_resp.decision, DecisionKind::Allow);
        assert!(!tag_resp.ro_runtime_cacheable);
    }

    #[test]
    fn ro_runtime_cacheable_disabled_for_quoted_res_tags_and_invalidated_by_ifc_resource_group_bump()
    {
        let ro_cfg = RoRuntimeCacheConfig {
            prefixes: vec!["/usr/lib/".to_string()],
        };

        // 1. Quoted Cedar attribute access forms (`has "res_tags"` and `["res_tags"]`) must
        //    mark the policy as dynamic-context-sensitive and disable `ro_runtime_cacheable`.
        let quoted_has_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("deny_quoted_has")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context has dbox && context.dbox has "res_tags" && context.dbox["res_tags"].contains("res:locked") };
"#;
        let quoted_svc = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                initial_policy: Some(quoted_has_policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            ro_cfg.clone(),
        )
        .unwrap();
        let quoted_resp = quoted_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-quoted-1",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(quoted_resp.decision, DecisionKind::Allow);
        assert!(
            !quoted_resp.ro_runtime_cacheable,
            "quoted `context.dbox has \"res_tags\"` / `context.dbox[\"res_tags\"]` must disable ro_runtime_cacheable"
        );

        // Comments mentioning `res_tags` must NOT falsely trigger sensitivity.
        let comment_only_policy = r#"
// note: res_tags is not referenced by any rule
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let schemas = load_box_schemas().unwrap();
        let comment_compiled = compile_and_shadow_validate(comment_only_policy, &schemas, 3600).unwrap();
        let quoted_compiled = compile_and_shadow_validate(quoted_has_policy, &schemas, 3600).unwrap();
        assert!(!policy_references_dynamic_context(&comment_compiled.lowered));
        assert!(policy_references_dynamic_context(&quoted_compiled.lowered));

        // 2. Under IFC, adding/deleting ANY dynamic resource group / Registry resource
        //    atomically bumps `generation` (preserving `policy_hash`) so node RO runtime caches
        //    keyed on `generation` immediately invalidate and persist across restarts.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ifc-rg-gen.redb");
        let static_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let ifc_svc = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(static_policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
            ControlPlaneConfig::default(),
            ro_cfg.clone(),
        )
        .unwrap();

        let initial_hash = ifc_svc.get_policies().policy_hash;
        let r0 = ifc_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ifc-ro-0",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(r0.decision, DecisionKind::Allow);
        assert!(r0.ro_runtime_cacheable);
        assert_eq!(r0.generation, 0);

        // Any Registry / resource group mutation atomically bumps `generation` (gen 1).
        ifc_svc
            .upsert_resource_group(
                "http-only",
                UpsertResourceGroupRequest {
                    description: None,
                    enabled: true,
                    tags: vec!["res:http".to_string()],
                    conf_tags: Vec::new(),
                    integ_tags: Vec::new(),
                    matchers: vec![dbox_proto::ResourceMatcher {
                        kind: dbox_proto::ResourceMatcherKind::HttpHost,
                        pattern: "api.example.com".to_string(),
                        tool_pattern: None,
                        method: None,
                        url_path_pattern: None,
                    }],
                },
            )
            .unwrap();
        assert_eq!(ifc_svc.get_policies().generation, 1);

        // Adding an IFC `fs_path` resource group bumps generation to 2 while preserving policy_hash.
        ifc_svc
            .upsert_resource_group(
                "usr-lib-secret",
                UpsertResourceGroupRequest {
                    description: Some("Taint runtime libs".to_string()),
                    enabled: true,
                    tags: Vec::new(),
                    conf_tags: vec!["secret:runtime".to_string()],
                    integ_tags: Vec::new(),
                    matchers: vec![dbox_proto::ResourceMatcher {
                        kind: dbox_proto::ResourceMatcherKind::FsPath,
                        pattern: "/usr/lib/*".to_string(),
                        tool_pattern: None,
                        method: None,
                        url_path_pattern: None,
                    }],
                },
            )
            .unwrap();
        let after_add = ifc_svc.get_policies();
        assert_eq!(after_add.generation, 2);
        assert_eq!(after_add.policy_hash, initial_hash);

        let r1 = ifc_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ifc-ro-1",
                "/usr/lib/libfoo.so",
            )))
            .unwrap();
        assert_eq!(r1.generation, 2);
        assert!(!r1.ro_runtime_cacheable);

        // Restart persists the bumped generation and resource group atomically.
        let wait_close = ifc_svc.debug_storage_close_waiter();
        drop(ifc_svc);
        wait_close();

        let reopened = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                db_path: Some(db_path),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
            ControlPlaneConfig::default(),
            ro_cfg,
        )
        .unwrap();
        assert_eq!(reopened.get_policies().generation, 2);
        assert!(reopened.get_resource_group("usr-lib-secret").is_ok());

        // Deleting the IFC `fs_path` group bumps generation to 3.
        reopened.delete_resource_group("usr-lib-secret").unwrap();
        assert_eq!(reopened.get_policies().generation, 3);
    }

    #[test]
    fn upstream_cedar_nt_preserves_caller_token_roles_preventing_escalation() {
        // Policy intentionally permits `agent:handoff` for `coder` (non-temporal -> kept in Cedar_nt)
        // and for `readonly` ONLY via a temporal rule (stripped from Cedar_nt).
        // Therefore, when `agent-a` (which has `coder` in RoleStore) calls `agent:handoff` using a
        // role-narrowed token `["readonly"]`, the outer Dogwood rule would allow via the temporal
        // rule, so ONLY upstream `Cedar_nt` preserving `token_roles` prevents escalation!
        let policy = r#"
@id("allow_handoff_coder")
permit (principal in Box::Role::"coder", action == Box::Action::"agent:handoff", resource);

@id("allow_handoff_readonly_temporal")
permit (principal in Box::Role::"readonly", action == Box::Action::"agent:handoff", resource)
when temporal {
    !Box::Action::"shell:exec"::request{}
};
"#;
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_string(), b"test-delegation-secret-key-0123456789".to_vec());
        let deleg_cfg = DelegationConfig {
            active_kid: "k1".to_string(),
            keys,
            ..DelegationConfig::default()
        };
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg_cfg),
                registry: None,
                    ifc_enabled: false,
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                approval_key: None,
            },
        )
        .unwrap();

        svc.upsert_role(
            "readonly",
            UpsertRoleRequest {
                description: None,
                parent_roles: Vec::new(),
            },
        )
        .unwrap();
        svc.upsert_role(
            "coder",
            UpsertRoleRequest {
                description: None,
                parent_roles: vec!["readonly".to_string()],
            },
        )
        .unwrap();
        svc.set_agent_roles(
            "agent-a",
            SetAgentRolesRequest {
                roles: vec!["coder".to_string()],
                group_id: Some("g1".to_string()),
            },
        )
        .unwrap();
        svc.set_agent_roles(
            "user-origin",
            SetAgentRolesRequest {
                roles: vec!["coder".to_string()],
                group_id: Some("g1".to_string()),
            },
        )
        .unwrap();

        let root = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-origin".to_string(),
                origin_group: Some("g1".to_string()),
                task_id: "task-up-roles".to_string(),
                to_agent: "agent-a".to_string(),
                to_group: "g1".to_string(),
                scopes: vec!["agent:handoff".to_string(), "fs:read".to_string()],
                max_hops: 3,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: Vec::new(),
            })
            .unwrap();
        let child_tok = dbox_proto::DelegationToken::decode(&root.token)
            .unwrap()
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "g2".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: root.expires_at_ns,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();

        // With restricted token_roles = ["readonly"], upstream Cedar_nt for `agent-a@g1` must
        // evaluate with ONLY `readonly` and deny the handoff!
        let narrow_roles = vec!["readonly".to_string()];
        let denied = svc
            .decide_as_with_caller_options(
                DecideRequest::with_envelope(
                    handoff_req_json(
                        "agent-a",
                        "g1",
                        "agent-b",
                        "g2",
                        "task-up-roles",
                        "ho-narrow",
                        None,
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(child_tok.clone()),
                        task_id: Some("task-up-roles".to_string()),
                        ..Default::default()
                    },
                ),
                Some(&NodeIdentity::new("agent-a", "g1")),
                true,
                false,
                Some(&narrow_roles),
            )
            .unwrap();
        assert_eq!(
            denied.decision,
            DecisionKind::Deny,
            "narrowed token_roles must carry into upstream Cedar_nt for caller (agent-a, g1)"
        );
        assert!(
            denied
                .errors
                .iter()
                .any(|e| e.contains("upstream delegator 'agent-a'")),
            "expected upstream Cedar_nt denial for agent-a, got {:?}",
            denied.errors
        );

        // Without narrowed token_roles (None), `agent-a` uses RoleStore `coder` -> Allowed!
        let allowed = svc
            .decide_as_with_caller_options(
                DecideRequest::with_envelope(
                    handoff_req_json(
                        "agent-a",
                        "g1",
                        "agent-b",
                        "g2",
                        "task-up-roles",
                        "ho-full",
                        None,
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(child_tok),
                        task_id: Some("task-up-roles".to_string()),
                        ..Default::default()
                    },
                ),
                Some(&NodeIdentity::new("agent-a", "g1")),
                true,
                false,
                None,
            )
            .unwrap();
        assert_eq!(allowed.decision, DecisionKind::Allow);
    }

    #[test]
    fn startup_bootstrap_failure_in_resource_groups_does_not_persist_roles() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("atomic-boot.redb");

        let bad_bootstrap = crate::layered::RolesBootstrapConfig {
            roles: vec![crate::layered::BootstrapRole {
                role_id: "coder".to_string(),
                description: "Coder".to_string(),
                parent_roles: Vec::new(),
            }],
            agent_roles: vec![crate::layered::BootstrapAgentRole {
                agent_id: "agent-1".to_string(),
                group_id: None,
                roles: vec!["coder".to_string()],
            }],
            resource_groups: vec![crate::layered::BootstrapResourceGroup {
                id: "bad-rg".to_string(),
                description: "Relative matcher should fail bootstrap".to_string(),
                enabled: true,
                tags: vec!["res:bad".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![dbox_proto::ResourceMatcher {
                    kind: dbox_proto::ResourceMatcherKind::FsPath,
                    pattern: "relative/path/*".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            }],
        };

        let open_err = PdpService::open_with_layered_config(
            PdpConfig {
                db_path: Some(db_path.clone()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig::default(),
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: None,
                roles_config: Some(bad_bootstrap),
            },
        );
        assert!(
            open_err.is_err(),
            "invalid bootstrap resource_groups must fail startup"
        );

        // Reopening the database without bootstrap config must observe ZERO partially persisted roles.
        let reopened = PdpService::open(PdpConfig {
            db_path: Some(db_path),
            ..Default::default()
        })
        .unwrap();
        let roles = reopened.list_roles();
        assert!(
            roles.roles.is_empty() && roles.bindings.is_empty(),
            "failed startup bootstrap must not partially persist META_ROLES"
        );
        assert!(reopened.list_resource_groups().groups.is_empty());
    }

    #[test]
    fn deploy_policy_pack_and_registry_validate_and_enforce_positive_contains_all() {
        const DEPLOY_REGISTRY: &str = include_str!("../../../deploy/dbox-server/registry.toml");
        const STANDALONE_POLICY_SINGLE: &str = include_str!("../../../examples/standalone-policy.dw");
        const DEPLOY_DOCS: &[(&str, dbox_proto::PolicyLayer, &str)] = &[
            (
                "00-global-guardrails",
                dbox_proto::PolicyLayer::Global,
                include_str!("../../../deploy/dbox-server/policies/00-global-guardrails.dw"),
            ),
            (
                "10-role-coder",
                dbox_proto::PolicyLayer::Role,
                include_str!("../../../deploy/dbox-server/policies/10-role-coder.dw"),
            ),
            (
                "11-role-reviewer",
                dbox_proto::PolicyLayer::Role,
                include_str!("../../../deploy/dbox-server/policies/11-role-reviewer.dw"),
            ),
            (
                "12-role-redactor",
                dbox_proto::PolicyLayer::Role,
                include_str!("../../../deploy/dbox-server/policies/12-role-redactor.dw"),
            ),
            (
                "13-role-deliverer",
                dbox_proto::PolicyLayer::Role,
                include_str!("../../../deploy/dbox-server/policies/13-role-deliverer.dw"),
            ),
            (
                "20-workspace-restricted",
                dbox_proto::PolicyLayer::Workspace,
                include_str!("../../../deploy/dbox-server/policies/20-workspace-restricted.dw"),
            ),
            (
                "30-resource-protected",
                dbox_proto::PolicyLayer::Resource,
                include_str!("../../../deploy/dbox-server/policies/30-resource-protected.dw"),
            ),
        ];

        assert!(
            !STANDALONE_POLICY_SINGLE.contains("flow_ok"),
            "examples/standalone-policy.dw must not reference flow_ok"
        );
        for (id, _, src) in DEPLOY_DOCS {
            assert!(
                !src.contains("flow_ok"),
                "deploy policy {id} must not reference flow_ok"
            );
        }

        let reg = parse_registry_config_toml(DEPLOY_REGISTRY).expect("deploy registry.toml parses");

        // 1. Standalone examples/standalone-policy.dw validates cleanly against the DboxCtx schema.
        let single_svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(STANDALONE_POLICY_SINGLE.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg.clone()),
                ifc_enabled: true,
                approval_key: Some(b"deploy-approval-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .expect("examples/standalone-policy.dw must validate cleanly");
        assert!(!single_svc.verification_bundle().model_hash.is_empty());

        // 2. Layered policies/*.dw + registry.toml validate cleanly and enforce positive containsAll.
        let initial_documents: Vec<InitialPolicyDocument> = DEPLOY_DOCS
            .iter()
            .enumerate()
            .map(|(i, (id, layer, src))| InitialPolicyDocument {
                id: (*id).to_string(),
                layer: *layer,
                description: String::new(),
                enabled: true,
                priority: i as i32,
                source: (*src).to_string(),
                bindings: dbox_proto::PolicyBindings::default(),
            })
            .collect();

        let svc = PdpService::open_with_layered_config(
            PdpConfig::default(),
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                approval_key: Some(b"deploy-approval-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(initial_documents),
                roles_config: None,
            },
        )
        .expect("layered deploy policy pack must compile and validate cleanly");

        let bundle = svc.verification_bundle();
        assert_eq!(bundle.documents.len(), DEPLOY_DOCS.len());
        assert_eq!(bundle.document_spans.len(), DEPLOY_DOCS.len());
        assert!(!bundle.schema_cedar.contains("flow_ok"));

        // Coder reads `/workspace/.env` -> acquires `secret:env:prod` (projected class `secret:env`).
        let read_env = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-coder-1",
                "g1",
                KIND_REQUEST,
                "deploy-read-env",
                "/workspace/.env",
            )))
            .unwrap();
        assert_eq!(read_env.decision, DecisionKind::Allow);

        // Coder sending to `vault.internal` is allowed (`["secret:env"].containsAll(["secret:env"])`).
        let to_vault = svc
            .decide(DecideRequest::new(http_req_json(
                "agent-coder-1",
                "g1",
                KIND_REQUEST,
                "deploy-vault",
                "vault.internal",
                32,
            )))
            .unwrap();
        assert_eq!(to_vault.decision, DecisionKind::Allow);

        // Coder sending to external `evil.example` is blocked fail-closed.
        let to_evil = svc
            .decide(DecideRequest::new(http_req_json(
                "agent-coder-1",
                "g1",
                KIND_REQUEST,
                "deploy-evil",
                "evil.example",
                32,
            )))
            .unwrap();
        assert_eq!(to_evil.decision, DecisionKind::Deny);

        // Dynamically add a brand-new `secret:hr` resource without touching any `.dw` policy!
        svc.upsert_registry_resource(
            Some("hr-salary"),
            dbox_proto::UpsertRegistryResourceRequest {
                resource: dbox_proto::ResourceRegistryEntry {
                    id: "hr-salary".to_string(),
                    enabled: true,
                    description: "HR payroll data".to_string(),
                    matchers: vec!["fs:/workspace/hr/**".to_string()],
                    tags: vec!["secret:hr:payroll".to_string()],
                    shared: false,
                    write_methods: None,
                    read_methods: None,
                    enum_values: Vec::new(),
                    max_enum_size: None,
                    max_bits: None,
                },
                expected_generation: None,
                author: Some("admin".to_string()),
                comment: None,
            },
        )
        .unwrap();

        let read_hr = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-coder-1",
                "g1",
                KIND_REQUEST,
                "deploy-read-hr",
                "/workspace/hr/payroll.csv",
            )))
            .unwrap();
        assert_eq!(read_hr.decision, DecisionKind::Allow);

        // Positive `containsAll` immediately denies `secret:hr` EVEN to `vault.internal`!
        let hr_to_vault = svc
            .decide(DecideRequest::new(http_req_json(
                "agent-coder-1",
                "g1",
                KIND_REQUEST,
                "deploy-hr-vault",
                "vault.internal",
                32,
            )))
            .unwrap();
        assert_eq!(
            hr_to_vault.decision,
            DecisionKind::Deny,
            "newly added secret:hr tag must fail closed on vault.internal via positive containsAll"
        );
    }

    #[test]
    fn internal_pdp_declassify_and_endorse_enforce_direct_roles_key_attenuation_invariants_and_approval_bindings()
    {
        let reg = parse_registry_config_toml(
            r#"
[roles]
super-redactor = ["env-redactor"]
env-redactor = ["reviewer"]

[[agents]]
id = "agent-coder"
roles = ["reviewer"]

[[agents]]
id = "direct-redactor"
roles = ["env-redactor"]

[[agents]]
id = "inherited-redactor"
roles = ["super-redactor"]

[[agents]]
id = "trusted-endorser"
roles = ["endorser"]

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]
"#,
        )
        .unwrap();

        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"agent:message"], resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("guard_transition_provenance")
forbid (principal, action in [Box::Action::"taint:declassify", Box::Action::"taint:endorse"], resource)
when {
    context has dbox &&
    context.dbox has transition &&
    !context.dbox.transition.provenance_clean
};

@id("allow_direct_env_redactor_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.direct_roles.contains("env-redactor") &&
    ["secret:env"].containsAll(context.dbox.transition.from_conf_classes) &&
    context.dbox.transition.to_conf.isEmpty()
};

@id("allow_approved_transition")
permit (principal, action in [Box::Action::"taint:declassify", Box::Action::"taint:endorse"], resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.approval_verified
};
"#;

        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                approval_key: Some(b"pdp-transition-approval-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // Taint `agent-coder` with `secret:env:prod` and write `/workspace/outbox/report.txt`.
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-coder",
            "ws-1",
            KIND_REQUEST,
            "tr-1",
            "/workspace/.env",
        )))
        .unwrap();
        let meta = dbox_proto::FileObjectMeta::new(11, 22, 1);
        let sha_v1 = dbox_proto::sha256_hex(b"redacted-report-v1");
        let w_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha_v1.clone()),
            ..Default::default()
        };
        svc.decide(DecideRequest::with_envelope(
            fs_write_req_json(
                "agent-coder",
                "ws-1",
                KIND_REQUEST,
                "tr-w1",
                "/workspace/outbox/report.txt",
            ),
            w_env.clone(),
        ))
        .unwrap();
        svc.record(RecordRequest::with_envelope(
            event_to_json(&build_event(
                &NodeIdentity::new("agent-coder", "ws-1"),
                ACTION_FS_WRITE,
                KIND_RESPONSE,
                "tr-w1",
                &[
                    (
                        "path",
                        Value::String("/workspace/outbox/report.txt".to_string()),
                    ),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                Some(&[(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            )),
            w_env,
        ))
        .unwrap();

        let completions = svc
            .query_completions(
                &dbox_proto::CompletionsQuery {
                    workspace_id: Some("ws-1".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(completions.completions.len(), 1);
        let obj_ver = completions.completions[0].object_version;

        // 1. DAG-inherited role `super-redactor -> env-redactor` MUST NOT satisfy `direct_roles`!
        let err_inherited = svc
            .declassify_with_caller(
                Some("inherited-redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "inherited-role-attempt".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("inherited role must NOT satisfy direct_roles.contains(\"env-redactor\")");
        assert_eq!(err_inherited.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 2. Agent Key role attenuation: direct-redactor with key limited to `["reviewer"]` -> denied!
        let narrowed = vec!["reviewer".to_string()];
        let err_narrowed = svc
            .declassify_with_caller(
                Some("direct-redactor"),
                Some("ws-1"),
                Some(&narrowed),
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "attenuated-key-attempt".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("Agent Key role attenuation must remove env-redactor from direct_roles");
        assert_eq!(err_narrowed.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 3. Optimistic `object_version` mismatch -> 409 Conflict (`OBJECT_VERSION_CONFLICT`).
        let err_ver = svc
            .declassify_with_caller(
                Some("direct-redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver + 99),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "stale-version".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("object_version mismatch must return 409 Conflict");
        assert_eq!(err_ver.error.code, error_code::OBJECT_VERSION_CONFLICT);
        assert_eq!(err_ver.status_code(), 409);

        // 4. Approval binding checks: wrong action / wrong workspace / tampered signature rejected.
        let endorse_appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_ENDORSE.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "/workspace/outbox/report.txt".to_string(),
                object_version: Some(obj_ver),
                from_label: None,
                content_sha256: sha_v1.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-coder".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err_wrong_action = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "wrong-action".to_string(),
                    release_approval: Some(endorse_appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect_err("endorse approval must not work for declassify");
        assert_eq!(err_wrong_action.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let ws2_appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-other".to_string()),
                object_id: "/workspace/outbox/report.txt".to_string(),
                object_version: Some(obj_ver),
                from_label: None,
                content_sha256: sha_v1.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-coder".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err_wrong_ws = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "wrong-workspace".to_string(),
                    release_approval: Some(ws2_appr.release_approval.clone()),
                    delegation_permit: None,
                },
            )
            .expect_err("workspace-bound approval must not work in another workspace");
        assert_eq!(err_wrong_ws.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Tampered approval rejected.
        let mut tampered = ws2_appr.release_approval;
        tampered.push('A');
        let err_tampered = svc
            .declassify_with_caller(
                None,
                Some("ws-other"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-other".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "tampered".to_string(),
                    release_approval: Some(tampered),
                    delegation_permit: None,
                },
            )
            .expect_err("tampered approval signature must fail closed");
        assert_eq!(err_tampered.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 5. Kernel subset invariant: declassify trying to ADD a new conf tag fails even with approval!
        let bad_to = dbox_proto::TaintLabel::from_tags(["secret:other"], Vec::<&str>::new());
        let bad_appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "/workspace/outbox/report.txt".to_string(),
                object_version: Some(obj_ver),
                from_label: None,
                content_sha256: sha_v1.clone(),
                to_label: bad_to.clone(),
                requester: Some("agent-coder".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err_subset = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: bad_to,
                    requester: "agent-coder".to_string(),
                    reason: "violate-subset".to_string(),
                    release_approval: Some(bad_appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect_err("kernel invariant must reject to_conf not subset of from_conf");
        assert_eq!(err_subset.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 6. Direct `env-redactor` succeeds and atomically marks FileCompletionRecord Approved!
        let ok_dec = svc
            .declassify_with_caller(
                Some("direct-redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/outbox/report.txt".to_string(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_v1,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-coder".to_string(),
                    reason: "direct-redactor-verified".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect("direct env-redactor must succeed");
        assert!(ok_dec.label.conf.is_empty());
        assert!(!ok_dec.model_hash.is_empty());

        let after_comp = svc
            .query_completions(
                &dbox_proto::CompletionsQuery {
                    workspace_id: Some("ws-1".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(
            after_comp.completions[0].review_status,
            dbox_proto::FileReviewStatus::Approved
        );
        assert_eq!(
            after_comp.completions[0].reviewer_id.as_deref(),
            Some("direct-redactor")
        );

        // 7. Endorse via internal PDP with Release Approval removes untrusted:web while preserving conf.
        svc.decide(DecideRequest::new(http_req_json(
            "agent-coder",
            "ws-1",
            KIND_REQUEST,
            "tr-web",
            "untrusted.example",
            0,
        )))
        .unwrap();
        let sha_m = dbox_proto::sha256_hex(b"mixed-message");
        let msg_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-coder", "ws-1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "tr-msg",
            &[
                ("from_agent", Value::String("agent-coder".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("ws-1".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("msg-end-1".to_string())),
                ("content_sha256", Value::String(sha_m.clone())),
            ],
            None,
        ));
        let msg_dec = svc
            .decide(DecideRequest::with_envelope(
                msg_ev,
                RequestEnvelope {
                    content_sha256: Some(sha_m.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(msg_dec.decision, DecisionKind::Allow);
        // Advance coder's active epoch so T4 provenance_clean passes for the historical object.
        svc.advance_epoch("agent-coder", AdvanceEpochRequest { task_id: None })
            .unwrap();

        let end_appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_ENDORSE.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "msg-end-1".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: sha_m.clone(),
                to_label: dbox_proto::TaintLabel::from_tags(
                    ["secret:env:prod"],
                    Vec::<&str>::new(),
                ),
                requester: Some("agent-coder".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let ok_end = svc
            .endorse_with_caller(
                None,
                Some("ws-1"),
                None,
                EndorseRequest {
                    object_id: "msg-end-1".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_m,
                    remove_defects: vec!["untrusted:web".to_string()],
                    requester: "agent-coder".to_string(),
                    reason: "human-endorsed".to_string(),
                    release_approval: Some(end_appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect("approved endorse must succeed");
        assert!(ok_end.label.conf.contains("secret:env:prod"));
        assert!(ok_end.label.integ.is_empty());
    }

    #[test]
    fn label_class_projection_payload_separation_and_fs_move_world_classifier_parity() {
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-prod"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod", "meta:private"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]

[[resources]]
id = "issues-mcp"
match = ["mcp:issues-mcp/*"]
tags = ["untrusted:mcp:issues"]
"#,
        )
        .unwrap();

        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:move"], resource);

@id("allow_mcp_http_msg")
permit (principal, action in [Box::Action::"mcp:call", Box::Action::"http:request", Box::Action::"agent:message"], resource);

@id("allow_redactor_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.direct_roles.contains("env-redactor")
};

@id("block_payload_secrets_on_msg_and_http")
forbid (principal, action in [Box::Action::"http:request", Box::Action::"agent:message"], resource)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
};
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                approval_key: Some(b"proj-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // 1. Read `/workspace/.env` -> `secret:env:prod` + `meta:private` -> classes `secret:env` + `meta:private`.
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "cls-1",
            "/workspace/.env",
        )))
        .unwrap();

        // Call `issues-mcp` -> `untrusted:mcp:issues` -> class `untrusted:mcp`.
        let mcp_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            dbox_proto::ACTION_MCP_CALL,
            KIND_REQUEST,
            "cls-2",
            &[
                ("server", Value::String("issues-mcp".to_string())),
                ("method", Value::String("tools/call".to_string())),
                ("tool", Value::String("list_issues".to_string())),
            ],
            None,
        ));
        svc.decide(DecideRequest::new(mcp_ev)).unwrap();

        // Check audit record for subsequent HTTP request verifies exact 2-segment class projection.
        let http_deny = svc
            .decide(DecideRequest::new(http_req_json(
                "agent-a",
                "g1",
                KIND_REQUEST,
                "cls-3",
                "api.example.com",
                16,
            )))
            .unwrap();
        assert_eq!(http_deny.decision, DecisionKind::Deny);
        let audit = svc
            .query_audit_decisions(AuditDecisionsQuery::default())
            .unwrap();
        let rec3 = audit
            .items
            .iter()
            .find(|r| r.request_id == "cls-3")
            .expect("audit record cls-3");
        let taint = rec3.taints.as_ref().expect("audit taint info");
        assert!(taint.conf_classes.contains(&"secret:env".to_string()));
        assert!(taint.conf_classes.contains(&"meta:private".to_string()));
        assert!(taint.integ_classes.contains(&"untrusted:mcp".to_string()));
        assert_eq!(taint.payload_conf_classes, taint.conf_classes);
        assert_eq!(taint.payload_integ_classes, taint.integ_classes);

        // 2. Digest-bound declassified `agent:message`: clean `payload_conf_classes` -> Allow on `agent:message`,
        // while keeping `conf_classes` AND `payload_integ_classes` intact, and NOT bypassing `http:request`!
        let msg_sha = dbox_proto::sha256_hex(b"safe-a2a-summary");
        let appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("g1".to_string()),
                object_id: "msg-sep".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: msg_sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-clean".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        svc.declassify_with_caller(
            Some("redactor"),
            Some("g1"),
            None,
            DeclassifyRequest {
                object_id: "msg-sep".to_string(),
                object_version: None,
                workspace_id: Some("g1".to_string()),
                content_sha256: msg_sha.clone(),
                from_label: dbox_proto::TaintLabel::from_tags(
                    ["secret:env:prod", "meta:private"],
                    Vec::<&str>::new(),
                ),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: "agent-clean".to_string(),
                reason: "summary-redacted".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
        )
        .unwrap();

        let msg_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "cls-msg-declass",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g1".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("msg-sep".to_string())),
                ("content_sha256", Value::String(msg_sha.clone())),
            ],
            None,
        ));
        let msg_resp = svc
            .decide(DecideRequest::with_envelope(
                msg_ev,
                RequestEnvelope {
                    content_sha256: Some(msg_sha.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(
            msg_resp.decision,
            DecisionKind::Allow,
            "digest-bound declassified agent:message must pass with empty payload_conf_classes"
        );
        let audit2 = svc
            .query_audit_decisions(AuditDecisionsQuery::default())
            .unwrap();
        let rec_msg = audit2
            .items
            .iter()
            .find(|r| r.request_id == "cls-msg-declass")
            .unwrap();
        let t_msg = rec_msg.taints.as_ref().unwrap();
        assert!(t_msg.payload_conf_classes.is_empty());
        assert!(t_msg.conf_classes.contains(&"secret:env".to_string()));
        assert!(t_msg.payload_integ_classes.contains(&"untrusted:mcp".to_string()));

        // Same digest on `http:request` MUST STILL DENY (payload_* defaults to principal taint on HTTP).
        let http_with_sha = svc
            .decide(DecideRequest::with_envelope(
                http_req_json(
                    "agent-a",
                    "g1",
                    KIND_REQUEST,
                    "cls-http-sha",
                    "api.example.com",
                    16,
                ),
                RequestEnvelope {
                    content_sha256: Some(msg_sha),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(http_with_sha.decision, DecisionKind::Deny);

        // 3. `fs:move` classifies `move_src` (`/workspace/.env`) and `move_dst` (`/workspace/outbox/m.env`)
        //    using the unified `WorldClassifier`: propagates `secret:env:prod` to destination AND tags `res:outbox`!
        let mv_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-mover", "g1"),
            ACTION_FS_MOVE,
            KIND_REQUEST,
            "cls-mv",
            &[
                ("path", Value::String("/workspace/.env".to_string())),
                (
                    "operation",
                    entity_value(dbox_proto::FS_MOVE_OPERATION_TYPE, "rename"),
                ),
            ],
            None,
        ));
        let mv_resp = svc
            .decide(DecideRequest::with_envelope(
                mv_ev,
                RequestEnvelope {
                    move_id: Some("mv-parity-1".to_string()),
                    move_src: Some("/workspace/.env".to_string()),
                    move_dst: Some("/workspace/outbox/m.env".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(mv_resp.decision, DecisionKind::Allow);
        let audit3 = svc
            .query_audit_decisions(AuditDecisionsQuery::default())
            .unwrap();
        let rec_mv = audit3
            .items
            .iter()
            .find(|r| r.request_id == "cls-mv")
            .unwrap();
        assert!(
            rec_mv.resource_tags.contains(&"res:outbox".to_string()),
            "fs:move must classify move_dst and attach res:outbox, got {:?}",
            rec_mv.resource_tags
        );
    }

    #[test]
    fn security_model_bundle_drift_warnings_and_rollback_preserves_runtime_state() {
        let reg_v0 = parse_registry_config_toml(
            r#"
[[agents]]
id = "agent-a"
roles = ["coder"]
workspace = "ws-1"

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env"]

[[resources]]
id = "task-status"
match = ["channel:task-status"]
enum_values = ["ok", "fail"]
max_bits = 1.0
"#,
        )
        .unwrap();

        let doc_v0 = InitialPolicyDocument {
            id: "00-base".to_string(),
            layer: dbox_proto::PolicyLayer::Global,
            description: String::new(),
            enabled: true,
            priority: 0,
            source: r#"
@id("allow_all_fs_and_msg")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"agent:message", Box::Action::"http:request"], resource);

@id("allow_approved_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.transition.approval_verified
};
"#
            .to_string(),
            bindings: dbox_proto::PolicyBindings::default(),
        };

        let svc = PdpService::open_with_layered_config(
            PdpConfig::default(),
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg_v0),
                ifc_enabled: true,
                approval_key: Some(b"bundle-rollback-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(vec![doc_v0]),
                roles_config: None,
            },
        )
        .unwrap();

        let b0 = svc.verification_bundle();
        assert_eq!(b0.generation, 0);
        assert_eq!(b0.document_spans.len(), 1);
        assert_eq!(b0.document_spans[0].id, "00-base");
        assert!(b0.document_spans[0].start_line >= 1);
        assert!(b0.document_spans[0].end_line >= b0.document_spans[0].start_line);

        // 1. PolicyBindings drift warning on validate & upsert.
        let drift_src = r#"
@id("role_coder_only")
permit (principal in Box::Role::"coder", action == Box::Action::"fs:read", resource)
when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains("res:vault") };
"#
        .to_string();
        let val = svc
            .validate_policy_document(ValidatePolicyDocumentRequest {
                document_id: "10-drift".to_string(),
                layer: dbox_proto::PolicyLayer::Role,
                enabled: true,
                priority: 10,
                source: drift_src.clone(),
                bindings: dbox_proto::PolicyBindings {
                    roles: vec!["unrelated-role".to_string()],
                    resource_tags: vec!["res:unrelated".to_string()],
                    ..Default::default()
                },
                delete: false,
                replay_diff: false,
                group_id: None,
                max_samples: None,
            })
            .unwrap();
        assert!(val.valid);
        assert!(
            !val.warnings.is_empty(),
            "PolicyBindings drift must emit warnings during validation"
        );

        let put = svc
            .upsert_policy_document(
                "10-drift",
                dbox_proto::UpsertPolicyDocumentRequest {
                    layer: dbox_proto::PolicyLayer::Role,
                    description: None,
                    enabled: true,
                    priority: 10,
                    source: drift_src,
                    bindings: dbox_proto::PolicyBindings {
                        roles: vec!["unrelated-role".to_string()],
                        ..Default::default()
                    },
                    expected_generation: Some(0),
                    author: Some("admin".to_string()),
                    comment: Some("add drift doc".to_string()),
                },
            )
            .unwrap();
        assert_eq!(put.generation, 1);
        assert!(!put.warnings.is_empty());

        // 2. Accumulate runtime state: taint, consumed approval nonce, revoked Agent Key, typed-channel bit budget!
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-a",
            "ws-1",
            KIND_REQUEST,
            "rb-read",
            "/workspace/.env",
        )))
        .unwrap();

        let sha = dbox_proto::sha256_hex(b"once-only");
        let appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "obj-rb".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-clean".to_string()),
                ttl_secs: 600,
            })
            .unwrap();
        svc.declassify_with_caller(
            None,
            Some("ws-1"),
            None,
            DeclassifyRequest {
                object_id: "obj-rb".to_string(),
                object_version: None,
                workspace_id: Some("ws-1".to_string()),
                content_sha256: sha.clone(),
                from_label: dbox_proto::TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: "agent-clean".to_string(),
                reason: "consume-nonce".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            },
        )
        .unwrap();

        let issued_key = svc
            .create_key(dbox_proto::CreateKeyRequest {
                agent_id: "agent-a".to_string(),
                workspace_id: "ws-1".to_string(),
                roles: vec!["coder".to_string()],
                require_delegation: false,
                ambient: None,
                ttl_secs: Some(600),
                note: None,
            })
            .unwrap();
        svc.revoke_key(&issued_key.key_id).unwrap();

        // Exhaust 1.0 bit channel budget (`enum_values = ["ok", "fail"]` -> 1.0 bit per send).
        let msg_ev = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "ws-1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "rb-tc-1",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("ws-1".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("m-tc-1".to_string())),
                ("channel", Value::String("task-status".to_string())),
            ],
            None,
        ));
        svc.decide(DecideRequest::with_envelope(
            msg_ev,
            RequestEnvelope {
                typed_channel: Some("task-status".to_string()),
                typed_enum_size: Some(2),
                typed_enum_value: Some("ok".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();

        // Mutate Registry (gen 2) so rollback restores BOTH Registry and Policies!
        svc.upsert_registry_resource(
            Some("temp-res"),
            dbox_proto::UpsertRegistryResourceRequest {
                resource: dbox_proto::ResourceRegistryEntry {
                    id: "temp-res".to_string(),
                    enabled: true,
                    description: "temporary".to_string(),
                    matchers: vec!["fs:/workspace/temp/**".to_string()],
                    tags: vec!["res:temp".to_string()],
                    shared: false,
                    write_methods: None,
                    read_methods: None,
                    enum_values: Vec::new(),
                    max_enum_size: None,
                    max_bits: None,
                },
                expected_generation: Some(1),
                author: Some("admin".to_string()),
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(svc.verification_bundle().generation, 2);

        // 3. Rollback to generation 0: restores Registry + Policies ONLY, preserves ALL runtime state!
        let rb = svc
            .rollback_policies(dbox_proto::RollbackPolicyRequest {
                target_generation: 0,
                expected_generation: None,
                author: Some("admin".to_string()),
                comment: Some("restore baseline".to_string()),
            })
            .unwrap();
        assert_eq!(rb.restored_from, 0);
        let b_after = svc.verification_bundle();
        assert_eq!(b_after.registry_hash, b0.registry_hash);
        assert_eq!(b_after.policy_hash, b0.policy_hash);
        assert_eq!(b_after.documents.len(), 1);
        assert!(
            !b_after.registry.resources.iter().any(|r| r.id == "temp-res"),
            "rollback must restore historical Registry"
        );

        // Runtime taint preserved!
        let ts = svc.taint_state(Some("agent-a"), None).unwrap();
        assert!(
            ts.principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env")),
            "rollback MUST NOT erase runtime taint"
        );

        // Consumed approval nonce preserved (replay still rejected)!
        let replay_err = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "obj-rb".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "replay-after-rollback".to_string(),
                    release_approval: Some(appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect_err("rollback MUST NOT erase consumed approval nonces");
        assert_eq!(replay_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Revoked Agent Key remains revoked!
        assert!(
            matches!(
                svc.authenticate_dynamic_token(&issued_key.key),
                crate::registry::DynamicTokenAuth::RevokedOrExpired(_)
            ),
            "rollback MUST NOT unrevoke Agent Keys"
        );

        // Typed-channel bit budget preserved: 2nd send exceeds 1.0 bit budget and propagates secret:env to agent-b!
        let msg_ev2 = event_to_json(&build_event(
            &NodeIdentity::new("agent-a", "ws-1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "rb-tc-2",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("ws-1".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("m-tc-2".to_string())),
                ("channel", Value::String("task-status".to_string())),
            ],
            None,
        ));
        svc.decide(DecideRequest::with_envelope(
            msg_ev2,
            RequestEnvelope {
                typed_channel: Some("task-status".to_string()),
                typed_enum_size: Some(2),
                typed_enum_value: Some("ok".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();
        let ts_b = svc.taint_state(Some("agent-b"), None).unwrap();
        assert!(
            ts_b.principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env")),
            "rollback MUST NOT reset typed-channel bit budgets"
        );
    }

    #[test]
    fn multi_workspace_agent_registry_structured_restrictions_and_separate_quarantine_vs_risk_reset()
    {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("risky_read")
@risk("true")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "/workspace/risky.txt" };
"#;
        let mut deleg = DelegationConfig::with_key("k1", b"multi-ws-key-0123456789".to_vec());
        deleg.risk_threshold = 1;
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "agent-shared"
workspaces = { "ws-a" = ["coder"], "ws-b" = ["reviewer"] }

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env"]
"#,
        )
        .unwrap();

        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..Default::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg),
                registry: Some(reg),
                runtime_controls: Some(dbox_proto::RuntimeControlsConfig {
                    max_task_ttl_secs: 60,
                    ..Default::default()
                }),
                ifc_enabled: true,
                approval_key: None,
                legacy_sources: Vec::new(),
            },
        )
        .unwrap();

        // Same `agent_id` active in TWO distinct workspaces (`ws-a` and `ws-b`) never overwrites itself.
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-shared",
            "ws-a",
            KIND_REQUEST,
            "mws-1",
            "/workspace/.env",
        )))
        .unwrap();
        svc.decide(DecideRequest::new(fs_read_event_json(
            "agent-shared",
            "ws-b",
            KIND_REQUEST,
            "mws-2",
            "/workspace/readme.md",
        )))
        .unwrap();
        let all = svc.list_agents(AgentsQuery::default()).unwrap();
        let shared_entries: Vec<_> = all
            .agents
            .iter()
            .filter(|a| a.agent_id == "agent-shared")
            .collect();
        assert_eq!(
            shared_entries.len(),
            2,
            "same agent in ws-a and ws-b must remain distinct entries"
        );
        assert_eq!(shared_entries[0].workspace_id, "ws-a");
        assert_eq!(shared_entries[0].roles, vec!["coder".to_string()]);
        assert_eq!(shared_entries[1].workspace_id, "ws-b");
        assert_eq!(shared_entries[1].roles, vec!["reviewer".to_string()]);

        // Trigger delegation_risk (>= 40) AND manual admin quarantine on `agent-shared`.
        let r_risk = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-shared",
                "ws-a",
                KIND_REQUEST,
                "mws-risk",
                "/workspace/risky.txt",
            )))
            .unwrap();
        assert_eq!(r_risk.decision, DecisionKind::Deny);
        svc.quarantine_agent("agent-shared").unwrap();

        let restricted = svc.list_agents(AgentsQuery::default()).unwrap();
        let entry_a = restricted
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-shared" && a.workspace_id == "ws-a")
            .unwrap();
        assert!(
            entry_a
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::Admin),
            "expected admin restriction: {:?}",
            entry_a.restrictions
        );
        assert!(
            entry_a
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::DelegationRisk),
            "expected delegation_risk restriction: {:?}",
            entry_a.restrictions
        );

        // Lifting manual admin quarantine (`unquarantine_agent`) preserves `delegation_risk`!
        svc.unquarantine_agent("agent-shared").unwrap();
        let after_unq = svc.list_agents(AgentsQuery::default()).unwrap();
        let entry_unq = after_unq
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-shared" && a.workspace_id == "ws-a")
            .unwrap();
        assert!(
            !entry_unq
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::Admin)
        );
        assert!(
            entry_unq
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::DelegationRisk),
            "unquarantine_agent must NOT reset delegation risk score"
        );

        // Re-quarantine manually, then call `reset_agent_risk_score_only`: clears risk, keeps admin quarantine!
        svc.quarantine_agent("agent-shared").unwrap();
        let reset_resp = svc.reset_agent_risk_score_only("agent-shared").unwrap();
        assert_eq!(reset_resp.previous_risk, 1);
        assert_eq!(reset_resp.risk, 0);
        assert!(reset_resp.quarantined);
        let after_reset = svc.list_agents(AgentsQuery::default()).unwrap();
        let entry_reset = after_reset
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-shared" && a.workspace_id == "ws-a")
            .unwrap();
        assert!(
            entry_reset
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::Admin)
        );
        assert!(
            !entry_reset
                .restrictions
                .iter()
                .any(|r| r.source == dbox_proto::AgentRestrictionSource::DelegationRisk),
            "reset_agent_risk_score_only must clear delegation_risk while keeping admin quarantine"
        );
    }

    #[test]
    fn static_registry_labels_enforced_in_declassify_endorse_read_and_completions() {
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]

[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[agents]]
id = "deliverer"
roles = ["deliverer"]

[[resources]]
id = "pii-files"
match = ["fs:/workspace/pii/**"]
tags = ["secret:pii:customer"]

[[resources]]
id = "untrusted-outbox"
match = ["fs:/workspace/untrusted-out/**"]
tags = ["untrusted:web", "res:outbox"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_env_redactor_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor") &&
  context.dbox has transition &&
  context.dbox.transition.provenance_clean &&
  context.dbox.transition.to_conf.isEmpty() &&
  ["secret:env"].containsAll(context.dbox.transition.from_conf_classes)
};

@id("allow_approval_transition")
permit (principal, action in [Box::Action::"taint:declassify", Box::Action::"taint:endorse"], resource)
when {
  context has dbox &&
  context.dbox has transition &&
  context.dbox.transition.approval_verified &&
  context.dbox.transition.provenance_clean
};
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                approval_key: Some(b"static-label-approval-key-012345".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // 1. Untracked PII file MUST include static `secret:pii:customer`, blocking env-redactor!
        let pii_sha = dbox_proto::sha256_hex(b"customer,ssn\n");
        let err = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "path:/workspace/pii/customers.csv".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: pii_sha.clone(),
                    from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "attempted-pii-bypass".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("env-redactor must NOT declassify untracked static PII path");
        assert_eq!(err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 2. Tracked file in static `untrusted:web` dir: completion record includes static integ,
        //    conf-only declassify cannot strip `untrusted:web`, and reading the declassified file
        //    still propagates `untrusted:web` while clearing `secret:env:prod`.
        svc.decide(DecideRequest::new(fs_read_event_json(
            "coder",
            "ws-1",
            KIND_REQUEST,
            "r-env",
            "/workspace/.env",
        )))
        .unwrap();
        let meta = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 5001,
            r#gen: 1,
        };
        let out_sha = dbox_proto::sha256_hex(b"clean summary");
        let write_ev = build_event(
            &NodeIdentity::new("coder", "ws-1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-untrusted",
            &[
                ("path", Value::String("/workspace/untrusted-out/a.txt".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        svc.record_with_envelope(
            write_ev,
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(out_sha.clone()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        let comps = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-1".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(comps.completions.len(), 1);
        assert!(
            comps.completions[0]
                .effective_integ
                .contains(&"untrusted:web".to_string()),
            "completion record must reflect static untrusted:web tag: {:?}",
            comps.completions[0]
        );
        let obj_ref = comps.completions[0].object_ref.clone();
        let obj_ver = comps.completions[0].object_version;

        // Trying to drop `untrusted:web` during declassify violates Step 3 monotonicity and MUST
        // record DecisionKind::Deny (never Allow) in decision audit!
        let strip_err = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: obj_ref.clone(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: out_sha.clone(),
                    from_label: TaintLabel::from_tags(["secret:env:prod"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "try-strip-integ".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("declassify must reject dropping static untrusted:web");
        assert_eq!(strip_err.error.code, error_code::DECLASSIFY_FORBIDDEN);
        let audits = svc
            .query_audit_decisions(AuditDecisionsQuery {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                ..Default::default()
            })
            .unwrap();
        assert!(
            audits
                .items
                .iter()
                .all(|r| r.decision == DecisionKind::Deny),
            "failed Step 3 declassify must never persist Allow audit: {:?}",
            audits.items
        );

        // Valid conf-only declassify preserves `untrusted:web`!
        let ok_decl = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: obj_ref.clone(),
                    object_version: Some(obj_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: out_sha.clone(),
                    from_label: TaintLabel::from_tags(["secret:env:prod"], ["untrusted:web"]),
                    to_label: TaintLabel::from_tags(std::iter::empty::<&str>(), ["untrusted:web"]),
                    requester: "coder".to_string(),
                    reason: "conf-only-redacted".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect("conf-only declassify preserving untrusted:web must succeed");
        assert!(ok_decl.label.conf.is_empty());
        assert!(ok_decl.label.integ.contains("untrusted:web"));

        // Deliverer reading the declassified file stays clean of secret:env BUT inherits untrusted:web!
        svc.decide(DecideRequest::with_envelope(
            fs_read_event_json("deliverer", "ws-1", KIND_REQUEST, "d-read-1", "/workspace/untrusted-out/a.txt"),
            RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(out_sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let st = svc.taint_state(Some("deliverer"), None).unwrap();
        assert!(
            st.principals.iter().all(|p| p.label.conf.is_empty()),
            "declassified conf must not propagate: {:?}",
            st.principals
        );
        assert!(
            st.principals
                .iter()
                .any(|p| p.label.integ.contains("untrusted:web")),
            "static untrusted:web must STILL propagate after conf-only declassify: {:?}",
            st.principals
        );

        // 3. Untracked filesystem path transition persists ObjectRecord so version increments cleanly!
        let untracked_sha = dbox_proto::sha256_hex(b"untracked-body");
        let appr_u1 = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "/workspace/untracked/doc.txt".to_string(),
                object_version: Some(0),
                from_label: None,
                content_sha256: untracked_sha.clone(),
                to_label: TaintLabel::empty(),
                requester: Some("coder".to_string()),
                ttl_secs: 300,
            })
            .unwrap();
        // Fabricated `from_label` tags on an untracked filesystem path must be rejected.
        let fabricated = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/untracked/doc.txt".to_string(),
                    object_version: Some(0),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: untracked_sha.clone(),
                    from_label: TaintLabel::from_tags(["secret:env:prod"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "fabricated-from".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("fabricated from_label on untracked filesystem path must fail");
        assert_eq!(fabricated.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let u1 = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/untracked/doc.txt".to_string(),
                    object_version: Some(0),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: untracked_sha.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "untracked-v1".to_string(),
                    release_approval: Some(appr_u1.release_approval),
                    delegation_permit: None,
                },
            )
            .unwrap();
        assert!(u1.version > 0);
        // Repeating with stale version 0 MUST return 409 OBJECT_VERSION_CONFLICT!
        let stale = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "/workspace/untracked/doc.txt".to_string(),
                    object_version: Some(0),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: untracked_sha,
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "stale".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("second transition with stale version 0 must fail with 409");
        assert_eq!(stale.error.code, error_code::OBJECT_VERSION_CONFLICT);
    }

    #[test]
    fn fail_closed_delegation_disabled_unicode_ast_cache_and_transition_guards() {
        // 1. Fake delegation_permit when delegation is disabled MUST fail closed on /v1/decide & /v1/record.
        let reg_req_deleg = parse_registry_config_toml(
            r#"
[[agents]]
id = "strict-agent"
roles = ["coder"]
require_delegation = true
"#,
        )
        .unwrap();
        let svc_no_deleg = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(
                    r#"@id("allow_all") permit (principal, action, resource);"#.to_string(),
                ),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(reg_req_deleg),
                ifc_enabled: false,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        let fake_env = RequestEnvelope {
            delegation_permit: Some("arbitrary-fake-string".to_string()),
            ..Default::default()
        };
        let dec_err = svc_no_deleg
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("strict-agent", "ws-1", KIND_REQUEST, "f1", "/tmp/a"),
                fake_env.clone(),
            ))
            .expect_err("fake delegation_permit must fail closed when delegation disabled");
        assert_eq!(dec_err.error.code, error_code::DELEGATION_INVALID);

        let rec_ev = build_event(
            &NodeIdentity::new("strict-agent", "ws-1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "f2",
            &[("path", Value::String("/workspace/outbox/x.txt".to_string()))],
            Some(&[("result", Value::String("completed".to_string()))]),
        );
        let rec_err = svc_no_deleg
            .record_with_envelope(rec_ev, Some(&fake_env), None)
            .expect_err("fake delegation_permit on /v1/record must fail closed");
        assert_eq!(rec_err.error.code, error_code::DELEGATION_INVALID);

        // 2. Cedar AST dynamic-context inspection catches Unicode escapes & `!(context has dbox)`.
        let schemas = load_box_schemas().unwrap();
        for dynamic_policy in [
            r#"@id("u1") permit (principal, action == Box::Action::"fs:read", resource) when { context has dbox && context.dbox has "\u{72}es_tags" };"#,
            r#"@id("u2") permit (principal, action == Box::Action::"fs:read", resource) when { context has dbox && context.dbox["\u{63}onf"].isEmpty() };"#,
            r#"@id("u3") permit (principal, action == Box::Action::"fs:read", resource) when { context has dbox && context.dbox["\u{64}irect_roles"].isEmpty() };"#,
            r#"@id("u4") forbid (principal, action == Box::Action::"fs:read", resource) when { !(context has dbox) };"#,
            r#"@id("u5") permit (principal in Box::Role::"coder", action == Box::Action::"fs:read", resource);"#,
        ] {
            let compiled = compile_and_shadow_validate(dynamic_policy, &schemas, 3600).unwrap();
            assert!(
                policy_references_dynamic_context(&compiled.lowered),
                "AST check must detect dynamic reference in:\n{dynamic_policy}"
            );
        }
        let static_literal_policy = r#"
@id("lit")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "/usr/lib/res_tags_dbox_conf.so" };
"#;
        let static_compiled =
            compile_and_shadow_validate(static_literal_policy, &schemas, 3600).unwrap();
        assert!(
            !policy_references_dynamic_context(&static_compiled.lowered),
            "string literal values mentioning dynamic names must not disable RO cache"
        );

        // 3. Delegation-risk quarantine blocks taint:declassify, inode res_tags resolve via path_index,
        //    and temporal policy on taint:declassify evaluates against workspace shard history.
        let reg_tx = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]

[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env"]

[[resources]]
id = "protected-mig"
match = ["fs:/workspace/migrations/**"]
tags = ["res:migrations"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#,
        )
        .unwrap();
        let tx_policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("risky_read")
@risk("true")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "/workspace/trigger-risk.txt" };

@id("forbid_declassify_migrations")
forbid (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox has res_tags &&
  context.dbox.res_tags.contains("res:migrations")
};

@id("allow_redactor_after_write")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor") &&
  context.dbox has transition &&
  context.dbox.transition.provenance_clean
}
when temporal {
  formerly within 60s Box::Action::"fs:write"::response{ input.path: "/workspace/outbox/ok.txt" }
};
"#;
        let mut deleg_cfg = DelegationConfig::with_key("k1", b"tx-guard-deleg-key-012345".to_vec());
        deleg_cfg.risk_threshold = 1;
        let svc_tx = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(tx_policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg_cfg),
                registry: Some(reg_tx),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // Taint `coder` with `secret:env` so written files carry `secret:env` legitimately.
        svc_tx
            .decide(DecideRequest::new(fs_read_event_json(
                "coder",
                "ws-tx",
                KIND_REQUEST,
                "read-env-tx",
                "/workspace/.env",
            )))
            .unwrap();

        // Temporal guard requires prior fs:write::response in ws-tx -> denied before any write!
        let sha_m = dbox_proto::sha256_hex(b"migration-sql");
        let before_write = svc_tx
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-tx"),
                None,
                DeclassifyRequest {
                    object_id: "path:/workspace/outbox/ok.txt".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-tx".to_string()),
                    content_sha256: sha_m.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "before-write".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("temporal guard on taint:declassify must evaluate workspace history");
        assert_eq!(before_write.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Write inode under `/workspace/migrations/001.sql` -> inode ref MUST resolve `res:migrations`!
        let mig_meta = dbox_proto::FileObjectMeta {
            dev: 2,
            inode: 8801,
            r#gen: 0,
        };
        let mig_write = build_event(
            &NodeIdentity::new("coder", "ws-tx"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-mig",
            &[
                ("path", Value::String("/workspace/migrations/001.sql".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        svc_tx
            .record_with_envelope(
                mig_write,
                Some(&RequestEnvelope {
                    file_meta: Some(mig_meta),
                    file_content_sha256: Some(sha_m.clone()),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        let mig_err = svc_tx
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-tx"),
                None,
                DeclassifyRequest {
                    object_id: "inode:2:8801:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-tx".to_string()),
                    content_sha256: sha_m.clone(),
                    from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "inode-res-tags-check".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("inode ref must populate res:migrations and trigger forbid");
        assert_eq!(mig_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Now after fs:write::response exists in ws-tx, outbox path succeeds for clean redactor!
        let ok_sha = dbox_proto::sha256_hex(b"outbox-ok");
        let out_meta = dbox_proto::FileObjectMeta {
            dev: 2,
            inode: 8802,
            r#gen: 0,
        };
        let out_write = build_event(
            &NodeIdentity::new("coder", "ws-tx"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-out",
            &[
                ("path", Value::String("/workspace/outbox/ok.txt".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        svc_tx
            .record_with_envelope(
                out_write,
                Some(&RequestEnvelope {
                    file_meta: Some(out_meta),
                    file_content_sha256: Some(ok_sha.clone()),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        svc_tx
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-tx"),
                None,
                DeclassifyRequest {
                    object_id: "inode:2:8802:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-tx".to_string()),
                    content_sha256: ok_sha.clone(),
                    from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "temporal-satisfied".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect("temporal guard satisfied after workspace fs:write::response");

        // Trigger delegation risk quarantine on `redactor` -> subsequent declassify MUST fail!
        let _ = svc_tx
            .decide(DecideRequest::new(fs_read_event_json(
                "redactor",
                "ws-tx",
                KIND_REQUEST,
                "risk-hit",
                "/workspace/trigger-risk.txt",
            )))
            .unwrap();
        let q_err = svc_tx
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-tx"),
                None,
                DeclassifyRequest {
                    object_id: "path:/workspace/outbox/ok2.txt".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-tx".to_string()),
                    content_sha256: ok_sha,
                    from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "risk-quarantined".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("delegation-risk quarantined redactor must be denied transition");
        assert_eq!(q_err.error.code, error_code::DECLASSIFY_FORBIDDEN);
    }

    #[test]
    fn two_phase_write_delete_supersede_override_registry_gen_and_schema_version() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("lifecycle-and-override.redb");
        let reg1 = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]
workspace = "ws-a"
endpoint = "coder.internal:8443"
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:move", Box::Action::"fs:delete"], resource);
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg1),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // VerificationBundleResponse carries schema_version = "2.1.0".
        assert_eq!(svc.verification_bundle().schema_version, "2.1.0");

        // Same-request_id two-phase `descriptor_issued` -> `completed` is NOT swallowed!
        let meta = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 9101,
            r#gen: 0,
        };
        let sha_good = dbox_proto::sha256_hex(b"two-phase-body");
        let phase1 = build_event(
            &NodeIdentity::new("coder", "ws-a"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "req-two-phase",
            &[
                ("path", Value::String("/workspace/outbox/two.txt".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "descriptor_issued"))]),
        );
        svc.record_with_envelope(
            phase1,
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        let tr1 = svc.get_operation_trace("req-two-phase", None).unwrap();
        assert_eq!(tr1.state, OperationLifecycleState::Authorized);

        // Malformed SHA stays Pending.
        let phase_bad_sha = build_event(
            &NodeIdentity::new("coder", "ws-a"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "req-bad-sha",
            &[
                ("path", Value::String("/workspace/outbox/badsha.txt".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        svc.record_with_envelope(
            phase_bad_sha,
            Some(&RequestEnvelope {
                file_meta: Some(dbox_proto::FileObjectMeta {
                    dev: 1,
                    inode: 9102,
                    r#gen: 0,
                }),
                file_content_sha256: Some("not-64-hex".to_string()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        let bad_sha_comps = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(
            bad_sha_comps.completions[0].review_status,
            FileReviewStatus::Pending
        );

        // Phase 2 `completed` under the SAME `req-two-phase` supersedes Pending and enters Clean
        // because neither the producer nor target path carries confidentiality or integrity taint.
        let phase2 = build_event(
            &NodeIdentity::new("coder", "ws-a"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "req-two-phase",
            &[
                ("path", Value::String("/workspace/outbox/two.txt".to_string())),
                ("operation", entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content")),
            ],
            Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        svc.record_with_envelope(
            phase2,
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha_good),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        let tr2 = svc.get_operation_trace("req-two-phase", None).unwrap();
        assert_eq!(tr2.state, OperationLifecycleState::Completed);
        assert_eq!(tr2.completions.len(), 2);
        assert!(
            tr2.completions
                .iter()
                .any(|c| c.review_status == FileReviewStatus::Clean),
            "second-phase completed clean write under same request_id must produce Clean completion"
        );

        // `fs:delete` supersedes the Clean completion!
        svc.decide(DecideRequest::with_envelope(
            event_to_json(&build_event(
                &NodeIdentity::new("coder", "ws-a"),
                ACTION_FS_DELETE,
                KIND_REQUEST,
                "req-del-two",
                &[
                    ("path", Value::String("/workspace/outbox/two.txt".to_string())),
                    ("operation", entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file")),
                ],
                None,
            )),
            RequestEnvelope {
                file_meta: Some(meta),
                ..Default::default()
            },
        ))
        .unwrap();
        svc.record_with_envelope(
            build_event(
                &NodeIdentity::new("coder", "ws-a"),
                ACTION_FS_DELETE,
                KIND_RESPONSE,
                "req-del-two",
                &[
                    ("path", Value::String("/workspace/outbox/two.txt".to_string())),
                    ("operation", entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file")),
                ],
                Some(&[("result", entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"))]),
            ),
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                ..Default::default()
            }),
            None,
        )
        .unwrap();
        let after_del = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    status: Some(FileReviewStatus::Clean),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert!(
            after_del.completions.is_empty(),
            "fs:delete must supersede matching Clean completion"
        );

        // Manual quarantine does not advance PolicyHistoryStore generation (avoiding gaps).
        let gen_before_q = svc.health().1.generation;
        svc.quarantine_agent("coder").unwrap();
        assert_eq!(svc.health().1.generation, gen_before_q);
        svc.unquarantine_agent("coder").unwrap();

        // Single-workspace peer endpoint role update preserves binding and rejects cross-ws.
        assert!(
            svc.set_agent_roles(
                "coder",
                SetAgentRolesRequest {
                    group_id: Some("ws-other".to_string()),
                    roles: vec!["reviewer".to_string()],
                },
            )
            .is_err()
        );
        svc.set_agent_roles(
            "coder",
            SetAgentRolesRequest {
                group_id: Some("ws-a".to_string()),
                roles: vec!["coder".to_string()],
            },
        )
        .unwrap();
        assert_eq!(
            svc.world
                .classifier()
                .find_peer("coder.internal", Some(8443))
                .and_then(|p| p.workspace_id.as_deref()),
            Some("ws-a")
        );

        let gen_before_override = svc.health().1.generation;
        drop(svc);

        // Restart with `--override-policy --registry` (no --policy): MUST bump generation & archive history!
        let reg2 = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]
workspace = "ws-a"
endpoint = "coder.internal:8443"

[[resources]]
id = "new-secret"
match = ["fs:/workspace/new-secret/**"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let reopened = PdpService::open_with_security(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: None,
                override_policy: true,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg2),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        assert_eq!(reopened.health().1.generation, gen_before_override + 1);
        let hist = reopened.policy_history();
        assert!(
            hist.items
                .iter()
                .any(|v| v.generation == gen_before_override + 1),
            "registry override must archive new generation in PolicyHistoryStore: {:?}",
            hist.items
        );
    }

    #[test]
    fn multi_workspace_recovery_ttl_vs_manual_quarantine_replay_diff_and_compat_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("mws-ttl-replay.redb");
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "agent-strict"
roles = ["coder"]
require_delegation = true

[[agents]]
id = "agent-mws"
workspaces = { "ws-1" = ["coder"], "ws-2" = ["reviewer"] }
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path != "/workspace/forbidden.txt" };

@id("allow_write")
permit (principal, action == Box::Action::"fs:write", resource);
"#;
        let deleg = DelegationConfig::with_key("k1", b"mws-ttl-deleg-key-0123456789".to_vec());
        let rc = RuntimeControlsConfig {
            max_task_ttl_secs: 1,
            ..Default::default()
        };
        let svc = PdpService::open_with_security(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg.clone()),
                registry: Some(reg.clone()),
                runtime_controls: Some(rc.clone()),
                ifc_enabled: true,
                approval_key: Some(b"mws-approval-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // 1. `/v1/tokens` compat fail-closed OR: require_delegation=Some(false) + ambient=false -> requires delegation!
        let tok_resp = svc
            .create_token(CreateTokenRequest {
                agent_id: "agent-strict".to_string(),
                group_id: "ws-1".to_string(),
                ambient: false,
                require_delegation: Some(false),
                ttl_secs: Some(3600),
                note: None,
                roles: Vec::new(),
            })
            .unwrap();
        assert!(!tok_resp.ambient, "ambient=false must force require_delegation even if require_delegation=Some(false)");

        // 2. Uniform require_delegation even after active obligation exists + permitless /v1/record rejected!
        let root = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "user-root".to_string(),
                origin_group: None,
                task_id: "task-strict-1".to_string(),
                to_agent: "agent-strict".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read".to_string(), "fs:write".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 300,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["public".to_string()],
            })
            .unwrap();
        let ok_dec = svc
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-strict", "ws-1", KIND_REQUEST, "s1", "/workspace/ok.txt"),
                RequestEnvelope {
                    delegation_permit: Some(root.token.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(ok_dec.decision, DecisionKind::Allow);
        // Even with an active obligation, omitting delegation_permit MUST fail on both /v1/decide and /v1/record!
        let no_tok_dec = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-strict",
                "ws-1",
                KIND_REQUEST,
                "s2",
                "/workspace/ok.txt",
            )))
            .expect_err("require_delegation agent with active obligation must still present permit");
        assert_eq!(no_tok_dec.error.code, error_code::DELEGATION_INVALID);
        let no_tok_rec = svc
            .record(RecordRequest::new(event_to_json(&build_event(
                &NodeIdentity::new("agent-strict", "ws-1"),
                ACTION_FS_WRITE,
                KIND_RESPONSE,
                "s3",
                &[("path", Value::String("/workspace/outbox/x.txt".to_string()))],
                Some(&[("result", Value::String("completed".to_string()))]),
            ))))
            .expect_err("require_delegation agent must present permit on /v1/record");
        assert_eq!(no_tok_rec.error.code, error_code::DELEGATION_INVALID);

        // 3. Task-TTL quarantine MUST NOT be lifted by DELETE /v1/agent/{id}/quarantine,
        //    and `restrictions` remains consistent even after `advance_epoch` until `close_task`!
        svc.last_ts_ns
            .fetch_add(10 * NANOS_PER_SEC, Ordering::Relaxed);
        let ttl_deny = svc
            .decide(DecideRequest::with_envelope(
                fs_read_event_json("agent-strict", "ws-1", KIND_REQUEST, "s4", "/workspace/ok.txt"),
                RequestEnvelope {
                    delegation_permit: Some(root.token),
                    ..Default::default()
                },
            ))
            .unwrap();
        assert_eq!(ttl_deny.decision, DecisionKind::Deny);
        // Also manually quarantine then unquarantine: TTL quarantine MUST remain!
        svc.quarantine_agent("agent-strict").unwrap();
        let after_unq = svc.unquarantine_agent("agent-strict").unwrap();
        assert!(
            after_unq.quarantined,
            "DELETE /v1/agent/id/quarantine must never lift task_ttl quarantine"
        );
        // Advance epoch: restrictions MUST still report TaskTtl while quarantined==true!
        svc.advance_epoch("agent-strict", AdvanceEpochRequest { task_id: None })
            .unwrap();
        let agents_mid = svc.list_agents(AgentsQuery::default()).unwrap();
        let strict_mid = agents_mid
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-strict")
            .unwrap();
        assert!(strict_mid.quarantined);
        assert!(
            strict_mid
                .restrictions
                .iter()
                .any(|r| r.source == AgentRestrictionSource::TaskTtl),
            "quarantined agent must expose TaskTtl restriction after epoch advance: {:?}",
            strict_mid.restrictions
        );
        // Closing the expired task clears TTL quarantine cleanly!
        svc.close_task("task-strict-1").unwrap();
        let agents_clean = svc.list_agents(AgentsQuery::default()).unwrap();
        let strict_clean = agents_clean
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-strict")
            .unwrap();
        assert!(
            !strict_clean.quarantined,
            "closing expired task must lift task_ttl quarantine cleanly"
        );

        // 4. Multi-workspace deny_counts and startup recovery preserve both workspaces separately!
        let d_ws1 = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-mws",
                "ws-1",
                KIND_REQUEST,
                "mws-d1",
                "/workspace/forbidden.txt",
            )))
            .unwrap();
        assert_eq!(d_ws1.decision, DecisionKind::Deny);
        let d_ws2 = svc
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-mws",
                "ws-2",
                KIND_REQUEST,
                "mws-a2",
                "/workspace/ok.txt",
            )))
            .unwrap();
        assert_eq!(d_ws2.decision, DecisionKind::Allow);
        drop(svc);

        let reopened = PdpService::open_with_security(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg),
                registry: Some(reg),
                runtime_controls: Some(rc),
                ifc_enabled: true,
                approval_key: Some(b"mws-approval-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        let recovered_agents = reopened.list_agents(AgentsQuery::default()).unwrap();
        let mws_ws1 = recovered_agents
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-mws" && a.workspace_id == "ws-1")
            .expect("ws-1 membership must survive restart");
        let mws_ws2 = recovered_agents
            .agents
            .iter()
            .find(|a| a.agent_id == "agent-mws" && a.workspace_id == "ws-2")
            .expect("ws-2 membership must survive restart");
        assert_eq!(mws_ws1.deny_count, 1);
        assert_eq!(
            mws_ws2.deny_count, 0,
            "deny_count from ws-1 must not bleed into ws-2"
        );

        // 5. Shadow replay diff parity for pure-Dogwood policy adding `!(context has dbox)`.
        let pure_svc = PdpService::open(PdpConfig {
            initial_policy: Some(
                r#"@id("allow_read") permit (principal, action == Box::Action::"fs:read", resource);"#
                    .to_string(),
            ),
            ..PdpConfig::default()
        })
        .unwrap();
        let live_r = pure_svc
            .decide(DecideRequest::new(fs_read_event_json(
                "pure-agent",
                "ws-p",
                KIND_REQUEST,
                "pure-1",
                "/workspace/plain.txt",
            )))
            .unwrap();
        assert_eq!(live_r.decision, DecisionKind::Allow);
        let candidate_with_dbox_guard = r#"
@id("forbid_missing_dbox")
forbid (principal, action == Box::Action::"fs:read", resource)
when { !(context has dbox) };
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let val = pure_svc
            .validate_policies(ValidatePolicyRequest {
                source: candidate_with_dbox_guard.to_string(),
                replay_diff: true,
                group_id: None,
                max_samples: Some(10),
            })
            .unwrap();
        let diff = val.replay_diff.expect("replay diff computed");
        assert_eq!(
            diff.newly_denied, 0,
            "replay diff must attach context.dbox matching live decide_pure_dogwood: {diff:?}"
        );
    }

    #[test]
    fn untracked_inode_denied_and_clean_static_write_preserves_res_tags_and_static_labels() {
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]

[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-secrets"
match = ["fs:**/*.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]

[[resources]]
id = "protected-migrations"
match = ["fs:/workspace/migrations/**"]
tags = ["res:migrations", "secret:pii:customer", "untrusted:ext"]
"#,
        )
        .unwrap();

        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("forbid_declassify_migrations")
forbid (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox has res_tags &&
  context.dbox.res_tags.contains("res:migrations")
};

@id("allow_outbox_env_redactor")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor") &&
  context.dbox has res_tags &&
  context.dbox.res_tags.contains("res:outbox") &&
  context.dbox has transition &&
  context.dbox.transition.provenance_clean &&
  context.dbox.transition.from_integ.isEmpty() &&
  ["secret:env"].containsAll(context.dbox.transition.from_conf_classes)
};

@id("allow_redactor_endorse")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor") &&
  context.dbox has transition &&
  context.dbox.transition.provenance_clean
};
"#;

        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // 1. Untracked `inode:<dev>:<ino>:<gen>` declassify and endorse must be rejected fail-closed.
        let sha_untracked = dbox_proto::sha256_hex(b"untracked-secret");
        let dec_err = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-static"),
                None,
                DeclassifyRequest {
                    object_id: "inode:4:4001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-static".to_string()),
                    content_sha256: sha_untracked.clone(),
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "untracked-inode-attempt".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("untracked inode declassify must be rejected");
        assert_eq!(dec_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let end_err = svc
            .endorse_with_caller(
                Some("redactor"),
                Some("ws-static"),
                None,
                EndorseRequest {
                    object_id: "inode:4:4001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-static".to_string()),
                    content_sha256: sha_untracked,
                    remove_defects: vec!["untrusted:ext".to_string()],
                    requester: "coder".to_string(),
                    reason: "untracked-inode-endorse".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("untracked inode endorse must be rejected");
        assert_eq!(end_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 2. Clean write to `/workspace/outbox/sample.env` (statically `secret:env:prod` + `res:outbox`)
        //    must create a tracked ObjectRecord + path_index so inode declassify sees BOTH tags.
        let sha_outbox = dbox_proto::sha256_hex(b"APP_ENV=staging\n");
        let outbox_meta = dbox_proto::FileObjectMeta {
            dev: 4,
            inode: 4002,
            r#gen: 0,
        };
        let outbox_write = build_event(
            &NodeIdentity::new("coder", "ws-static"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-clean-outbox-env",
            &[
                (
                    "path",
                    Value::String("/workspace/outbox/sample.env".to_string()),
                ),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            Some(&[(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )]),
        );
        svc.record_with_envelope(
            outbox_write,
            Some(&RequestEnvelope {
                file_meta: Some(outbox_meta),
                file_content_sha256: Some(sha_outbox.clone()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();

        let completions = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-static".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let outbox_comp = completions
            .completions
            .iter()
            .find(|c| c.path == "/workspace/outbox/sample.env")
            .expect("completion record must be emitted for clean write to outbox");
        assert_eq!(outbox_comp.object_ref, "inode:4:4002:0");
        assert!(
            outbox_comp.object_version > 0,
            "clean statically tagged write must track non-zero object_version"
        );
        assert!(
            outbox_comp
                .effective_conf
                .iter()
                .any(|t| t == "secret:env:prod"),
            "completion summary must carry static secret:env:prod"
        );

        let declass_ok = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-static"),
                None,
                DeclassifyRequest {
                    object_id: outbox_comp.object_ref.clone(),
                    object_version: Some(outbox_comp.object_version),
                    workspace_id: Some("ws-static".to_string()),
                    content_sha256: sha_outbox.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "clean-static-outbox-declassify".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect("tracked clean outbox env inode must expose both secret:env:prod and res:outbox");
        assert!(declass_ok.version > outbox_comp.object_version);

        // Subsequent fs:read of the declassified digest must leave reader clean.
        let read_req = build_event(
            &NodeIdentity::new("reader-agent", "ws-static"),
            ACTION_FS_READ,
            KIND_REQUEST,
            "r-declass-outbox",
            &[
                (
                    "path",
                    Value::String("/workspace/outbox/sample.env".to_string()),
                ),
                (
                    "operation",
                    entity_value(dbox_proto::FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        );
        let read_resp = svc
            .decide_with_envelope(
                read_req,
                Some(&RequestEnvelope {
                    file_meta: Some(outbox_meta),
                    file_content_sha256: Some(sha_outbox),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        assert_eq!(read_resp.decision, DecisionKind::Allow);
        let state = svc.taint_state(Some("reader-agent"), None).unwrap();
        let reader_conf_empty = state
            .principals
            .iter()
            .filter(|p| p.agent_id == "reader-agent")
            .all(|p| p.label.conf.is_empty());
        assert!(
            reader_conf_empty,
            "reading declassified outbox env digest must not propagate secret:env:prod"
        );

        // 3. Clean write to `/workspace/migrations/prod.env` tracks `res:migrations`,
        //    `secret:pii:customer`, and `untrusted:ext` so declassify is strictly denied.
        let sha_mig = dbox_proto::sha256_hex(b"MIGRATION_SECRET=1\n");
        let mig_meta = dbox_proto::FileObjectMeta {
            dev: 4,
            inode: 4003,
            r#gen: 0,
        };
        let mig_write = build_event(
            &NodeIdentity::new("coder", "ws-static"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-clean-mig-env",
            &[
                (
                    "path",
                    Value::String("/workspace/migrations/prod.env".to_string()),
                ),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            Some(&[(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )]),
        );
        svc.record_with_envelope(
            mig_write,
            Some(&RequestEnvelope {
                file_meta: Some(mig_meta),
                file_content_sha256: Some(sha_mig.clone()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();

        let mig_err = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-static"),
                None,
                DeclassifyRequest {
                    object_id: "inode:4:4003:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-static".to_string()),
                    content_sha256: sha_mig,
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "protected-migration-declassify".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("tracked migration inode must enforce res:migrations and static multi-label bounds");
        assert_eq!(mig_err.error.code, error_code::DECLASSIFY_FORBIDDEN);
    }

    #[test]
    fn endorse_tainted_producer_integ_classes_and_declarative_review_status_auth() {
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "coder"
roles = ["coder"]

[[agents]]
id = "integrity-auditor"
roles = ["release-auditor"]

[[agents]]
id = "worker-pool-*"
roles = ["release-auditor"]

[[resources]]
id = "github-mcp"
match = ["mcp:github"]
tags = ["untrusted:mcp:github"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_base")
permit (principal, action in [Box::Action::"mcp:call", Box::Action::"fs:write", Box::Action::"fs:read"], resource);

@id("endorse_mcp_by_class")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("release-auditor") &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    !context.dbox.transition.from_integ_classes.isEmpty() &&
    ["untrusted:mcp"].containsAll(context.dbox.transition.from_integ_classes) &&
    ["untrusted:mcp"].containsAll(context.dbox.transition.removed_integ_classes) &&
    context.dbox.transition.to_integ.isEmpty()
};

@id("review_status_custom_role")
permit (principal, action == Box::Action::"operation:review_status", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("release-auditor") &&
    context.input.path like "/workspace/outbox/*"
};
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // Taint `coder` with 3-segment integrity defect `untrusted:mcp:github`.
        let mcp_ev = event_to_json(&build_event(
            &NodeIdentity::new("coder", "ws-1"),
            dbox_proto::ACTION_MCP_CALL,
            KIND_REQUEST,
            "mcp-gh-1",
            &[
                ("server", Value::String("github".to_string())),
                ("method", Value::String("tools/call".to_string())),
                ("tool", Value::String("get_issue".to_string())),
            ],
            None,
        ));
        assert_eq!(
            svc.decide(DecideRequest::new(mcp_ev)).unwrap().decision,
            DecisionKind::Allow
        );

        let sha = dbox_proto::sha256_hex(b"verified-output");
        let meta = dbox_proto::FileObjectMeta {
            dev: 7,
            inode: 7001,
            r#gen: 0,
        };
        let write_resp = build_event(
            &NodeIdentity::new("coder", "ws-1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-out-1",
            &[
                (
                    "path",
                    Value::String("/workspace/outbox/patch.diff".to_string()),
                ),
                (
                    "operation",
                    entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            Some(&[(
                "result",
                entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
            )]),
        );
        svc.record_with_envelope(
            write_resp,
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();

        // Declarative `operation:review_status` (before endorse marks it Approved):
        let comps = svc
            .query_completions(&CompletionsQuery::default(), None)
            .unwrap();
        let cid = comps.completions[0].completion_id;

        // 1. Wildcard fallback agent `worker-pool-1` has `release-auditor` as effective role ONLY,
        //    NOT as `direct_roles` -> denied!
        let wildcard_err = svc
            .patch_completion_status(
                cid,
                dbox_proto::UpdateCompletionStatusRequest {
                    status: FileReviewStatus::Scanning,
                    reason: None,
                    object_version: None,
                    content_sha256: None,
                },
                Some("ws-1"),
                "worker-pool-1",
                None,
            )
            .expect_err("wildcard fallback agent must not gain direct_roles on operation:review_status");
        assert_eq!(wildcard_err.error.code, error_code::FORBIDDEN);

        // 2. Exact agent `integrity-auditor` (no "redactor"/"reviewer" substring!) succeeds via `.dw`.
        let updated = svc
            .patch_completion_status(
                cid,
                dbox_proto::UpdateCompletionStatusRequest {
                    status: FileReviewStatus::Scanning,
                    reason: Some("reviewing".to_string()),
                    object_version: None,
                    content_sha256: None,
                },
                Some("ws-1"),
                "integrity-auditor",
                None,
            )
            .expect("exact agent permitted by operation:review_status policy must succeed");
        assert_eq!(updated.review_status, FileReviewStatus::Scanning);

        // 3. Admin Key (`enforced_workspace == None`) remains permitted regardless of `.dw`.
        let rejected = svc
            .patch_completion_status(
                cid,
                dbox_proto::UpdateCompletionStatusRequest {
                    status: FileReviewStatus::Rejected,
                    reason: Some("admin-reviewed".to_string()),
                    object_version: None,
                    content_sha256: None,
                },
                None,
                "admin",
                None,
            )
            .expect("admin key remains permitted on review status update");
        assert_eq!(rejected.review_status, FileReviewStatus::Rejected);

        // Clean independent auditor endorses output while `coder` STILL carries `untrusted:mcp:github`.
        let endorsed = svc
            .endorse_with_caller(
                Some("integrity-auditor"),
                Some("ws-1"),
                None,
                EndorseRequest {
                    object_id: "inode:7:7001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha,
                    remove_defects: vec!["untrusted:mcp:github".to_string()],
                    requester: "coder".to_string(),
                    reason: "verified-diff".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect("clean independent auditor must endorse tainted producer's output via integ_classes");
        assert!(endorsed.label.integ.is_empty());

        // Self-endorse by tainted producer fails with provenance_clean == false.
        let self_err = svc
            .endorse_with_caller(
                Some("coder"),
                Some("ws-1"),
                None,
                EndorseRequest {
                    object_id: "inode:7:7001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: dbox_proto::sha256_hex(b"verified-output"),
                    remove_defects: vec!["untrusted:mcp:github".to_string()],
                    requester: "coder".to_string(),
                    reason: "self".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("self-endorse must fail");
        assert_eq!(self_err.error.code, error_code::DECLASSIFY_FORBIDDEN);
    }

    #[test]
    fn failed_fs_delete_preserves_taint_and_metadata_or_failed_writes_skip_completions() {
        let reg = parse_registry_config_toml(
            r#"
[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:delete"], resource);
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // Taint `coder`, then write `/workspace/outbox/keep.txt` cleanly.
        assert_eq!(
            svc.decide(DecideRequest::new(fs_read_event_json(
                "coder",
                "ws-1",
                KIND_REQUEST,
                "r-env",
                "/workspace/.env",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let meta = dbox_proto::FileObjectMeta {
            dev: 9,
            inode: 9001,
            r#gen: 0,
        };
        let sha = dbox_proto::sha256_hex(b"secret-output");
        svc.record_with_envelope(
            build_event(
                &NodeIdentity::new("coder", "ws-1"),
                ACTION_FS_WRITE,
                KIND_RESPONSE,
                "w-keep",
                &[
                    ("path", Value::String("/workspace/outbox/keep.txt".to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                Some(&[(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            ),
            Some(&RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
            None,
        )
        .unwrap();

        // Failed `fs:write` (`KIND_ERROR`) and metadata `fs:write` (`create_dir`, `set_permissions`,
        // `symlink`) must NOT create or supersede completions.
        for (req_id, kind, op, result) in [
            ("w-err", dbox_proto::KIND_ERROR, "write_content", None),
            ("w-dir", KIND_RESPONSE, "create_dir", Some("completed")),
            ("w-chmod", KIND_RESPONSE, "set_permissions", Some("completed")),
            ("w-sym", KIND_RESPONSE, "symlink", Some("completed")),
        ] {
            let out_fields: Option<Vec<(&str, Value)>> = result.map(|r| {
                vec![(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, r),
                )]
            });
            svc.record_with_envelope(
                build_event(
                    &NodeIdentity::new("coder", "ws-1"),
                    ACTION_FS_WRITE,
                    kind,
                    req_id,
                    &[
                        ("path", Value::String("/workspace/outbox/keep.txt".to_string())),
                        (
                            "operation",
                            entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, op),
                        ),
                    ],
                    out_fields.as_deref(),
                ),
                Some(&RequestEnvelope {
                    file_meta: Some(meta),
                    file_content_sha256: Some(sha.clone()),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        }
        let comps_after_meta = svc
            .query_completions(&CompletionsQuery::default(), None)
            .unwrap();
        assert_eq!(comps_after_meta.completions.len(), 1);
        assert_eq!(
            comps_after_meta.completions[0].review_status,
            FileReviewStatus::Ready
        );

        // Non-completed `fs:delete` (`KIND_ERROR` and `indeterminate`) must preserve both file taint
        // AND the existing Ready completion!
        for (req_id, kind, out_result) in [
            ("del-err", dbox_proto::KIND_ERROR, None),
            ("del-indet", KIND_RESPONSE, Some("indeterminate")),
        ] {
            svc.decide(DecideRequest::with_envelope(
                event_to_json(&build_event(
                    &NodeIdentity::new("coder", "ws-1"),
                    ACTION_FS_DELETE,
                    KIND_REQUEST,
                    req_id,
                    &[
                        ("path", Value::String("/workspace/outbox/keep.txt".to_string())),
                        (
                            "operation",
                            entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file"),
                        ),
                    ],
                    None,
                )),
                RequestEnvelope {
                    file_meta: Some(meta),
                    ..Default::default()
                },
            ))
            .unwrap();
            let out_fields: Option<Vec<(&str, Value)>> = out_result.map(|r| {
                vec![(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, r),
                )]
            });
            svc.record_with_envelope(
                build_event(
                    &NodeIdentity::new("coder", "ws-1"),
                    ACTION_FS_DELETE,
                    kind,
                    req_id,
                    &[
                        ("path", Value::String("/workspace/outbox/keep.txt".to_string())),
                        (
                            "operation",
                            entity_value(dbox_proto::FS_DELETE_OPERATION_TYPE, "remove_file"),
                        ),
                    ],
                    out_fields.as_deref(),
                ),
                Some(&RequestEnvelope {
                    file_meta: Some(meta),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        }

        // File taint is still tracked: `reader` reading `/workspace/outbox/keep.txt` becomes tainted!
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json(
                    "reader",
                    "ws-1",
                    KIND_REQUEST,
                    "r-keep",
                    "/workspace/outbox/keep.txt",
                ),
                RequestEnvelope {
                    file_meta: Some(meta),
                    file_content_sha256: Some(sha),
                    ..Default::default()
                },
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let reader_state = svc.taint_state(Some("reader"), None).unwrap();
        assert!(
            reader_state
                .principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env:prod")),
            "failed fs:delete must never drop file taint"
        );
        let comps_after_del = svc
            .query_completions(&CompletionsQuery::default(), None)
            .unwrap();
        assert_eq!(comps_after_del.completions.len(), 1);
        assert_eq!(
            comps_after_del.completions[0].review_status,
            FileReviewStatus::Ready
        );
    }

    #[test]
    fn approval_key_503_prefix_validation_and_safe_path_to_inode_binding() {
        let reg = parse_registry_config_toml(
            r#"
[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_approved_declass")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.transition.approval_verified
};
"#;
        // 1. Unconfigured approval key returns 503 APPROVAL_KEY_NOT_CONFIGURED with actionable guidance.
        let svc_nokey = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg.clone()),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        let nokey_err = svc_nokey
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "path:/workspace/outbox/a.txt".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: dbox_proto::sha256_hex(b"a"),
                to_label: TaintLabel::empty(),
                requester: Some("coder".to_string()),
                ttl_secs: 60,
            })
            .expect_err("missing approval key must fail with APPROVAL_KEY_NOT_CONFIGURED");
        assert_eq!(nokey_err.error.code, error_code::APPROVAL_KEY_NOT_CONFIGURED);
        assert_eq!(nokey_err.status_code(), 503);
        assert!(nokey_err.error.message.contains("GRIMSEL_APPROVAL_KEY"));

        // 2. Configured approval key validates object_id prefixes and allows verified path->inode redeem.
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg),
                ifc_enabled: true,
                approval_key: Some(b"approval-binding-key-0123456789".to_vec()),
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        let bad_prefix = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "fs:/workspace/.env".to_string(),
                object_version: None,
                from_label: None,
                content_sha256: dbox_proto::sha256_hex(b"a"),
                to_label: TaintLabel::empty(),
                requester: Some("coder".to_string()),
                ttl_secs: 60,
            })
            .expect_err("fs: prefix must be rejected");
        assert_eq!(bad_prefix.error.code, error_code::INVALID_EVENT_PAYLOAD);
        assert!(bad_prefix.error.message.contains("inode:"));
        assert!(bad_prefix.error.message.contains("path:"));

        // Taint `coder` and write two tracked inodes.
        svc.decide(DecideRequest::new(fs_read_event_json(
            "coder",
            "ws-1",
            KIND_REQUEST,
            "r-env-bind",
            "/workspace/.env",
        )))
        .unwrap();
        let sha_ok = dbox_proto::sha256_hex(b"safe-file");
        let meta_ok = dbox_proto::FileObjectMeta {
            dev: 5,
            inode: 5001,
            r#gen: 0,
        };
        let meta_other = dbox_proto::FileObjectMeta {
            dev: 5,
            inode: 5002,
            r#gen: 0,
        };
        for (req_id, path, meta) in [
            ("w-safe", "/workspace/outbox/safe.txt", meta_ok),
            ("w-other", "/workspace/outbox/other.txt", meta_other),
        ] {
            svc.record_with_envelope(
                build_event(
                    &NodeIdentity::new("coder", "ws-1"),
                    ACTION_FS_WRITE,
                    KIND_RESPONSE,
                    req_id,
                    &[
                        ("path", Value::String(path.to_string())),
                        (
                            "operation",
                            entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                        ),
                    ],
                    Some(&[(
                        "result",
                        entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                    )]),
                ),
                Some(&RequestEnvelope {
                    file_meta: Some(meta),
                    file_content_sha256: Some(sha_ok.clone()),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        }

        let appr = svc
            .issue_approval(IssueApprovalRequest {
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-1".to_string()),
                object_id: "path:/workspace/outbox/safe.txt".to_string(),
                object_version: None,
                from_label: Some(TaintLabel::from_tags(
                    ["secret:env:prod"],
                    std::iter::empty::<&str>(),
                )),
                content_sha256: sha_ok.clone(),
                to_label: TaintLabel::empty(),
                requester: Some("coder".to_string()),
                ttl_secs: 60,
            })
            .unwrap();

        // Mismatched inode (other.txt) cannot redeem safe.txt approval.
        let mismatch = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "inode:5:5002:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_ok.clone(),
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "wrong-inode".to_string(),
                    release_approval: Some(appr.release_approval.clone()),
                    delegation_permit: None,
                },
            )
            .expect_err("path: approval must not redeem an unrelated inode");
        assert_eq!(mismatch.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Matching inode (safe.txt in kernel path_hints) redeems cleanly!
        let redeemed = svc
            .declassify_with_caller(
                None,
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "inode:5:5001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha_ok,
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "matched-inode".to_string(),
                    release_approval: Some(appr.release_approval),
                    delegation_permit: None,
                },
            )
            .expect("path: approval must redeem matching inode via kernel path_hints");
        assert!(redeemed.label.conf.is_empty());
    }

    #[test]
    fn ro_runtime_scoped_to_fs_read_quarantine_sync_risk_and_typed_channel_enum_settlement() {
        // 1. ro_runtime_cacheable stays true when dynamic context is only referenced on non-fs:read actions.
        let scoped_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("http_guard")
forbid (principal, action == Box::Action::"http:request", resource)
when { context has dbox && !context.dbox.payload_conf_classes.isEmpty() };

@id("declass_role")
permit (principal, action == Box::Action::"taint:declassify", resource)
when { context has dbox && context.dbox.direct_roles.contains("env-redactor") };
"#;
        let reg_ro = parse_registry_config_toml(
            r#"
[[resources]]
id = "env-files"
match = ["fs:/**/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "status-chan"
match = ["channel:status"]
enum_values = ["ok", "err"]
max_bits = 1
"#,
        )
        .unwrap();
        let svc_ro = PdpService::open_with_ro_runtime_cache(
            PdpConfig {
                initial_policy: Some(scoped_policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(reg_ro),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig {
                prefixes: vec!["/usr/lib/".to_string()],
            },
        )
        .unwrap();
        let libc_resp = svc_ro
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-1",
                KIND_REQUEST,
                "ro-scoped-1",
                "/usr/lib/libc.so.6",
            )))
            .unwrap();
        assert_eq!(libc_resp.decision, DecisionKind::Allow);
        assert!(
            libc_resp.ro_runtime_cacheable,
            "dynamic context on http:request/taint:declassify must not disable ro_runtime_cacheable for fs:read"
        );
        // Path matching `fs:/**/.env` under `/usr/lib/` stays non-cacheable.
        let dot_env_resp = svc_ro
            .decide(DecideRequest::new(fs_read_event_json(
                "agent-1",
                "ws-1",
                KIND_REQUEST,
                "ro-scoped-2",
                "/usr/lib/.env",
            )))
            .unwrap();
        assert!(!dot_env_resp.ro_runtime_cacheable);

        // 2. TypedChannel.enum_values validation + zero bit debit when payload_conf is empty.
        let chan_policy = r#"
@id("allow_all")
permit (principal, action in [Box::Action::"agent:message", Box::Action::"fs:read", Box::Action::"fs:write"], resource);
"#;
        let svc_tc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(chan_policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(
                    parse_registry_config_toml(
                        r#"
[[resources]]
id = "env-files"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "status-chan"
match = ["channel:status"]
enum_values = ["ok", "err"]
max_bits = 1
"#,
                    )
                    .unwrap(),
                ),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        let make_msg = |req_id: &str, msg_id: &str| {
            event_to_json(&build_event(
                &NodeIdentity::new("sender", "ws-1"),
                ACTION_AGENT_MESSAGE,
                KIND_REQUEST,
                req_id,
                &[
                    ("from_agent", Value::String("sender".to_string())),
                    ("to_agent", Value::String("receiver".to_string())),
                    ("to_group", Value::String("ws-1".to_string())),
                    ("task_id", Value::String("default".to_string())),
                    ("message_id", Value::String(msg_id.to_string())),
                    ("channel", Value::String("status".to_string())),
                ],
                None,
            ))
        };
        // Clean sender sends twice over 1-bit channel -> zero bit debit when payload_conf is empty!
        for i in 0..2 {
            svc_tc
                .decide(DecideRequest::with_envelope(
                    make_msg(&format!("clean-msg-{i}"), &format!("m-clean-{i}")),
                    RequestEnvelope {
                        typed_channel: Some("status".to_string()),
                        typed_enum_value: Some("ok".to_string()),
                        ..Default::default()
                    },
                ))
                .unwrap();
        }
        // Now taint `sender`; unlisted `typed_enum_value` is rejected (propagates taint), while valid `"ok"`
        // still fits in the untouched 1-bit budget!
        svc_tc
            .decide(DecideRequest::new(fs_read_event_json(
                "sender",
                "ws-1",
                KIND_REQUEST,
                "taint-sender",
                "/workspace/.env",
            )))
            .unwrap();
        svc_tc
            .decide(DecideRequest::with_envelope(
                make_msg("tainted-ok", "m-ok"),
                RequestEnvelope {
                    typed_channel: Some("status".to_string()),
                    typed_enum_value: Some("ok".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        let recv_after_ok = svc_tc.taint_state(Some("receiver"), None).unwrap();
        assert!(
            recv_after_ok.principals.is_empty(),
            "clean sends must not exhaust bit budget; first tainted valid enum value stays untainted"
        );
        // Invalid enum value `"leak-secret"` does not qualify for typed channel and propagates conf taint!
        svc_tc
            .decide(DecideRequest::with_envelope(
                make_msg("tainted-bad", "m-bad"),
                RequestEnvelope {
                    typed_channel: Some("status".to_string()),
                    typed_enum_value: Some("leak-secret".to_string()),
                    ..Default::default()
                },
            ))
            .unwrap();
        let recv_after_bad = svc_tc.taint_state(Some("receiver"), None).unwrap();
        assert!(
            recv_after_bad
                .principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env:prod")),
            "unlisted typed_enum_value must bypass typed-channel suppression and propagate conf taint"
        );

        // 3. QuarantineStore persists and syncs into DelegationManager on restart, and admin_quarantined
        //    sets context.dbox.risk == 100 even when delegation == None.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("quarantine-sync.redb");
        let q_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("forbid_high_risk")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context has dbox && context.dbox.risk >= 100 };
"#;
        {
            let svc_no_deleg = PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db_path.clone()),
                    initial_policy: Some(q_policy.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    ifc_enabled: false,
                    delegation: None,
                    ..SecurityConfig::default()
                },
            )
            .unwrap();
            svc_no_deleg.quarantine_agent("origin-bad").unwrap();
            let q_dec = svc_no_deleg
                .decide(DecideRequest::new(fs_read_event_json(
                    "origin-bad",
                    "ws-1",
                    KIND_REQUEST,
                    "q-risk-100",
                    "/workspace/a.txt",
                )))
                .unwrap();
            assert_eq!(q_dec.decision, DecisionKind::Deny);
            assert!(
                q_dec
                    .determining_policies
                    .iter()
                    .any(|p| p.id == "forbid_high_risk"),
                "admin_quarantined must project risk=100 into context.dbox.risk even when delegation is disabled"
            );
        }
        // Reopen with Delegation enabled: `origin-bad` quarantine must sync into DelegationManager!
        {
            let deleg_policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("deny_risky_chain")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    context.dbox.risk >= 2
};
"#;
            let svc_with_deleg = PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db_path),
                    initial_policy: Some(deleg_policy.to_string()),
                    override_policy: true,
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(DelegationConfig::with_key(
                        "k1",
                        b"q-sync-deleg-key-0123456789".to_vec(),
                    )),
                    ..SecurityConfig::default()
                },
            )
            .unwrap();
            let root = svc_with_deleg
                .issue_delegation_root(IssueDelegationRequest {
                    origin: "origin-bad".to_string(),
                    origin_group: None,
                    task_id: "t-qsync".to_string(),
                    to_agent: "worker-clean".to_string(),
                    to_group: "ws-1".to_string(),
                    scopes: vec!["fs:read:path=/workspace/*".to_string()],
                    max_hops: 1,
                    max_fanout: 1,
                    max_total: 2,
                    ttl_secs: 600,
                    redelegate: false,
                    cross_group_allowed: false,
                    clearance: vec!["secret:env:*".to_string()],
                })
                .unwrap();
            let dec = svc_with_deleg
                .decide(DecideRequest::with_envelope(
                    fs_read_event_json(
                        "worker-clean",
                        "ws-1",
                        KIND_REQUEST,
                        "q-sync-upstream",
                        "/workspace/a.txt",
                    ),
                    RequestEnvelope {
                        delegation_permit: Some(root.delegation_permit),
                        ..Default::default()
                    },
                ))
                .unwrap();
            assert_eq!(
                dec.decision,
                DecisionKind::Deny,
                "synced persisted QuarantineStore entry must block downstream delegated call"
            );
        }

        // 4. Superseded operation trace must NOT be falsely marked Settled by a later release on the same path,
        //    and explicit replace_registry clears legacy_sources.
        let trace_policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_redactor")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor") &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean
};
"#;
        let svc_trace = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(trace_policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                registry: Some(
                    parse_registry_config_toml(
                        r#"
[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
                    )
                    .unwrap(),
                ),
                ifc_enabled: true,
                legacy_sources: vec![dbox_proto::SourceRule {
                    match_spec: "fs:read:path=/workspace/legacy.txt".to_string(),
                    conf: vec!["secret:env:legacy".to_string()],
                    integ: Vec::new(),
                    meta_conf: Vec::new(),
                }],
                ..SecurityConfig::default()
            },
        )
        .unwrap();
        assert!(!svc_trace.world.classifier().legacy_sources.is_empty());
        svc_trace
            .put_registry(dbox_proto::PutRegistryRequest {
                registry: Some(svc_trace.get_registry().registry),
                toml: None,
                expected_generation: Some(0),
                author: Some("admin".to_string()),
                comment: Some("canonicalize".to_string()),
            })
            .unwrap();
        assert!(
            svc_trace.world.classifier().legacy_sources.is_empty(),
            "explicit put_registry must clear legacy_sources"
        );

        // Two writes to the same path: op1 (v1) is superseded by op2 (v2); declassifying op2 must NOT settle op1!
        svc_trace
            .decide(DecideRequest::new(fs_read_event_json(
                "coder",
                "ws-1",
                KIND_REQUEST,
                "r-env-tr",
                "/workspace/.env",
            )))
            .unwrap();
        let meta = dbox_proto::FileObjectMeta {
            dev: 11,
            inode: 11001,
            r#gen: 0,
        };
        let sha1 = dbox_proto::sha256_hex(b"draft-v1");
        let sha2 = dbox_proto::sha256_hex(b"final-v2");
        for (req_id, sha) in [("op-v1", &sha1), ("op-v2", &sha2)] {
            svc_trace
                .record_with_envelope(
                    build_event(
                        &NodeIdentity::new("coder", "ws-1"),
                        ACTION_FS_WRITE,
                        KIND_RESPONSE,
                        req_id,
                        &[
                            ("path", Value::String("/workspace/outbox/report.md".to_string())),
                            (
                                "operation",
                                entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                            ),
                        ],
                        Some(&[(
                            "result",
                            entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                        )]),
                    ),
                    Some(&RequestEnvelope {
                        file_meta: Some(meta),
                        file_content_sha256: Some(sha.clone()),
                        ..Default::default()
                    }),
                    None,
                )
                .unwrap();
        }
        svc_trace
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "inode:11:11001:0".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha2,
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "release-v2".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .unwrap();
        let trace_v1 = svc_trace.get_operation_trace("op-v1", None).unwrap();
        assert_ne!(
            trace_v1.state,
            OperationLifecycleState::Settled,
            "superseded op-v1 must not be falsely marked Settled by op-v2 release"
        );
        assert!(trace_v1.release_audits.is_empty());
        let trace_v2 = svc_trace.get_operation_trace("op-v2", None).unwrap();
        assert_eq!(trace_v2.state, OperationLifecycleState::Settled);
        assert_eq!(trace_v2.release_audits.len(), 1);
    }

    #[test]
    fn transition_logs_request_and_response_for_temporal_and_replay_diff_and_projects_clearance() {
        let reg = parse_registry_config_toml(
            r#"
[[agents]]
id = "redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_redactor_once")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor") &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean
};

@id("forbid_second_declassify")
forbid (principal, action == Box::Action::"taint:declassify", resource)
when {
    context.input.object_id == "msg-temp-2"
}
when temporal {
    formerly within 60s Box::Action::"taint:declassify"::request{ input.object_id: "msg-temp-1" }
};

@id("require_clearance_on_read")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    !(context.dbox.delegation has clearance &&
      context.dbox.delegation.clearance.contains("secret:env:*"))
};
"#;
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key(
                    "k1",
                    b"clearance-proj-key-0123456789".to_vec(),
                )),
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        // 1. Delegation clearance projection into `.dw` + default origin_group in Cedar_nt.
        let root_ok = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "origin-a".to_string(),
                origin_group: None,
                task_id: "t-clr-ok".to_string(),
                to_agent: "coder".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/*".to_string()],
                max_hops: 1,
                max_fanout: 1,
                max_total: 2,
                ttl_secs: 600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();
        let root_no_clr = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "origin-a".to_string(),
                origin_group: None,
                task_id: "t-clr-no".to_string(),
                to_agent: "coder-no-clr".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/*".to_string()],
                max_hops: 1,
                max_fanout: 1,
                max_total: 2,
                ttl_secs: 600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: Vec::new(),
            })
            .unwrap();
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json("coder", "ws-1", KIND_REQUEST, "clr-1", "/workspace/.env"),
                RequestEnvelope {
                    delegation_permit: Some(root_ok.delegation_permit),
                    ..Default::default()
                },
            ))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json(
                    "coder-no-clr",
                    "ws-1",
                    KIND_REQUEST,
                    "clr-2",
                    "/workspace/.env",
                ),
                RequestEnvelope {
                    delegation_permit: Some(root_no_clr.delegation_permit),
                    ..Default::default()
                },
            ))
            .unwrap()
            .decision,
            DecisionKind::Deny
        );

        // 2. First declassify logs KIND_REQUEST + KIND_RESPONSE atomically, so the second
        //    declassify triggers the temporal guard on `taint:declassify::request`!
        let sha = dbox_proto::sha256_hex(b"msg-temp");
        svc.declassify_with_caller(
            Some("redactor"),
            Some("ws-1"),
            None,
            DeclassifyRequest {
                object_id: "msg-temp-1".to_string(),
                object_version: None,
                workspace_id: Some("ws-1".to_string()),
                content_sha256: sha.clone(),
                from_label: TaintLabel::from_tags(["secret:env:prod"], std::iter::empty::<&str>()),
                to_label: TaintLabel::empty(),
                requester: "coder".to_string(),
                reason: "first".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
        )
        .expect("first declassify must succeed");

        let second_err = svc
            .declassify_with_caller(
                Some("redactor"),
                Some("ws-1"),
                None,
                DeclassifyRequest {
                    object_id: "msg-temp-2".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: dbox_proto::sha256_hex(b"msg-temp-2"),
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "second".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            )
            .expect_err("second declassify must see prior taint:declassify::request in temporal history");
        assert_eq!(second_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // replay_diff covers historical taint:declassify::request events cleanly.
        let strict_policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);
"#;
        let val = svc
            .validate_policies(dbox_proto::ValidatePolicyRequest {
                source: strict_policy.to_string(),
                replay_diff: true,
                group_id: None,
                max_samples: Some(50),
            })
            .unwrap();
        let diff = val.replay_diff.expect("replay_diff present");
        assert!(
            diff.evaluated_requests >= 3,
            "replay_diff must include historical taint:declassify requests, got {}",
            diff.evaluated_requests
        );
    }

    #[test]
    fn clean_completions_integrity_only_ready_patch_clean_restart_supersession_and_ready_count() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("clean-completions.redb");
        let reg = parse_registry_config_toml(
            r#"
[roles]
coder = []
env-redactor = []

[[agents]]
id = "coder"
workspace = "ws-a"
roles = ["coder"]

[[agents]]
id = "coder-b"
workspace = "ws-b"
roles = ["coder"]

[[agents]]
id = "redactor"
workspace = "ws-a"
roles = ["env-redactor"]

[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "untrusted-web"
match = ["fs:/workspace/web_cache/*"]
tags = ["untrusted:web:external"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_review")
permit (principal, action == Box::Action::"operation:review_status", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor")
};
"#;

        let open_svc = || {
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db_path.clone()),
                    initial_policy: Some(policy.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    registry: Some(reg.clone()),
                    ifc_enabled: true,
                    ..SecurityConfig::default()
                },
            )
            .unwrap()
        };

        let write_completed = |svc: &PdpService,
                               agent: &str,
                               ws: &str,
                               req_id: &str,
                               path: &str,
                               meta: dbox_proto::FileObjectMeta,
                               sha: &str| {
            let ev = build_event(
                &NodeIdentity::new(agent, ws),
                ACTION_FS_WRITE,
                KIND_RESPONSE,
                req_id,
                &[
                    ("path", Value::String(path.to_string())),
                    (
                        "operation",
                        entity_value(dbox_proto::FS_WRITE_OPERATION_TYPE, "write_content"),
                    ),
                ],
                Some(&[(
                    "result",
                    entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            );
            svc.record_with_envelope(
                ev,
                Some(&RequestEnvelope {
                    file_meta: Some(meta),
                    file_content_sha256: Some(sha.to_string()),
                    ..Default::default()
                }),
                None,
            )
            .unwrap();
        };

        let svc = open_svc();

        // 1. Clean write (empty conf AND empty integ) enters `Clean` directly and ready_count == 0.
        let clean_meta = dbox_proto::FileObjectMeta::new(1, 5001, 0);
        let clean_sha = dbox_proto::sha256_hex(b"clean-v1");
        write_completed(
            &svc,
            "coder",
            "ws-a",
            "req-clean-1",
            "/workspace/outbox/clean.txt",
            clean_meta,
            &clean_sha,
        );
        let q_clean = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(q_clean.completions.len(), 1);
        assert_eq!(q_clean.completions[0].review_status, FileReviewStatus::Clean);
        assert_eq!(q_clean.ready_count, Some(0));

        // 2. Integrity-only tainted write (empty conf, non-empty integ) MUST stay `Ready`
        //    and cannot be marked `Clean` via PATCH.
        assert_eq!(
            svc.decide(DecideRequest::new(fs_read_event_json(
                "coder",
                "ws-a",
                KIND_REQUEST,
                "req-read-web",
                "/workspace/web_cache/page.html",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        let integ_meta = dbox_proto::FileObjectMeta::new(1, 5002, 0);
        let integ_sha = dbox_proto::sha256_hex(b"integ-only-v1");
        write_completed(
            &svc,
            "coder",
            "ws-a",
            "req-integ-1",
            "/workspace/outbox/integ.txt",
            integ_meta,
            &integ_sha,
        );
        let q_integ = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let integ_rec = q_integ
            .completions
            .iter()
            .find(|c| c.request_id == "req-integ-1")
            .unwrap();
        assert_eq!(integ_rec.review_status, FileReviewStatus::Ready);
        assert!(integ_rec.effective_conf.is_empty());
        assert!(!integ_rec.effective_integ.is_empty());
        assert_eq!(q_integ.ready_count, Some(1));

        let patch_integ_err = svc
            .patch_completion_status(
                integ_rec.completion_id,
                PatchCompletionStatusRequest {
                    status: FileReviewStatus::Clean,
                    reason: None,
                    object_version: None,
                    content_sha256: None,
                },
                Some("ws-a"),
                "redactor",
                None,
            )
            .expect_err("integrity-only Ready record must not be marked Clean via PATCH");
        assert_eq!(
            patch_integ_err.error.code,
            error_code::INVALID_EVENT_PAYLOAD
        );

        // 3. An in-scope legacy clean `Ready` record (empty conf & empty integ) CAN be durably
        //    transitioned to `Clean` via PATCH, and repeated PATCH is rejected with 409.
        let legacy_clean_staged = svc
            .completions
            .stage_record_completion(NewCompletionParams {
                request_id: "req-legacy-clean-ready".to_string(),
                workspace_id: "ws-a".to_string(),
                producer_id: "coder".to_string(),
                object_ref: "inode:1:5003:0".to_string(),
                object_version: 1,
                path: "/workspace/outbox/legacy_clean.txt".to_string(),
                superseded_paths: Vec::new(),
                content_sha256: dbox_proto::sha256_hex(b"legacy-clean"),
                effective_label: TaintLabel::empty(),
                review_status: FileReviewStatus::Ready,
                model_hash: svc.verification_bundle().model_hash,
                now_ns: 100,
            })
            .unwrap();
        svc.batch_log
            .set_meta(
                META_COMPLETIONS.to_string(),
                legacy_clean_staged.meta_bytes.clone(),
            )
            .unwrap();
        svc.completions.commit_staged(legacy_clean_staged);

        let before_patch = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(before_patch.ready_count, Some(2));
        let legacy_cid = before_patch
            .completions
            .iter()
            .find(|c| c.request_id == "req-legacy-clean-ready")
            .unwrap()
            .completion_id;

        let patched_clean = svc
            .patch_completion_status(
                legacy_cid,
                PatchCompletionStatusRequest {
                    status: FileReviewStatus::Clean,
                    reason: Some("verified-clean".to_string()),
                    object_version: Some(1),
                    content_sha256: None,
                },
                Some("ws-a"),
                "redactor",
                None,
            )
            .expect("clean Ready record must transition cleanly to Clean via PATCH");
        assert_eq!(patched_clean.review_status, FileReviewStatus::Clean);
        assert_eq!(patched_clean.reviewer_id.as_deref(), Some("redactor"));

        let repeat_err = svc
            .patch_completion_status(
                legacy_cid,
                PatchCompletionStatusRequest {
                    status: FileReviewStatus::Scanning,
                    reason: None,
                    object_version: None,
                    content_sha256: None,
                },
                Some("ws-a"),
                "redactor",
                None,
            )
            .expect_err("already Clean record must reject subsequent PATCH with 409");
        assert_eq!(repeat_err.error.code, error_code::OBJECT_VERSION_CONFLICT);

        // 4. Add additional Ready records across ws-a and ws-b to verify `ready_count` reflects
        //    the FULL store even when page `limit` is smaller than total Ready count.
        for i in 0..4_u64 {
            write_completed(
                &svc,
                "coder",
                "ws-a",
                &format!("req-ready-extra-{i}"),
                &format!("/workspace/outbox/extra_{i}.txt"),
                dbox_proto::FileObjectMeta::new(1, 5100 + i, 0),
                &dbox_proto::sha256_hex(format!("extra-{i}").as_bytes()),
            );
        }
        assert_eq!(
            svc.decide(DecideRequest::new(fs_read_event_json(
                "coder-b",
                "ws-b",
                KIND_REQUEST,
                "req-b-env",
                "/workspace/.env",
            )))
            .unwrap()
            .decision,
            DecisionKind::Allow
        );
        write_completed(
            &svc,
            "coder-b",
            "ws-b",
            "req-b-ready",
            "/workspace/outbox/b.txt",
            dbox_proto::FileObjectMeta::new(2, 6001, 0),
            &dbox_proto::sha256_hex(b"b-secret"),
        );

        let paged_a = svc
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    limit: Some(2),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(paged_a.completions.len(), 2);
        assert_eq!(
            paged_a.ready_count,
            Some(5),
            "ready_count for ws-a must count all 5 Ready items beyond page limit=2"
        );
        let paged_all = svc
            .query_completions(
                &CompletionsQuery {
                    status: Some(FileReviewStatus::Clean),
                    limit: Some(1),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(paged_all.completions.len(), 1);
        assert_eq!(
            paged_all.ready_count,
            Some(6),
            "global ready_count must reflect all 6 Ready items across workspaces regardless of page limit or status filter"
        );

        // 5. Durable restart preserves `Clean` records and exact `ready_count`, and a subsequent
        //    version write supersedes `Clean` -> `Superseded` and creates a new `Ready` version.
        drop(svc);
        let reopened = open_svc();
        let after_restart = reopened
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(after_restart.ready_count, Some(5));
        let clean_v1_after = after_restart
            .completions
            .iter()
            .find(|c| c.request_id == "req-clean-1")
            .unwrap();
        assert_eq!(clean_v1_after.review_status, FileReviewStatus::Clean);
        let patched_after = after_restart
            .completions
            .iter()
            .find(|c| c.completion_id == legacy_cid)
            .unwrap();
        assert_eq!(patched_after.review_status, FileReviewStatus::Clean);

        // Subsequent write to `/workspace/outbox/clean.txt` by now-tainted `coder` supersedes v1
        // (`Clean` -> `Superseded`) and creates v2 (`Ready`).
        let clean_sha_v2 = dbox_proto::sha256_hex(b"clean-now-tainted-v2");
        write_completed(
            &reopened,
            "coder",
            "ws-a",
            "req-clean-2",
            "/workspace/outbox/clean.txt",
            clean_meta,
            &clean_sha_v2,
        );
        let after_v2 = reopened
            .query_completions(
                &CompletionsQuery {
                    workspace_id: Some("ws-a".to_string()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let v1_now = after_v2
            .completions
            .iter()
            .find(|c| c.request_id == "req-clean-1")
            .unwrap();
        let v2_now = after_v2
            .completions
            .iter()
            .find(|c| c.request_id == "req-clean-2")
            .unwrap();
        assert_eq!(v1_now.review_status, FileReviewStatus::Superseded);
        assert_eq!(v2_now.review_status, FileReviewStatus::Ready);
        assert_eq!(after_v2.ready_count, Some(6));
    }

    #[test]
    fn delegated_read_bounded_clearance_parity_with_formal_spec() {
        // Runtime parity test against `formal/DboxDelegIfc.tla:313-315` (`PolicyDelegatedReadAllowed`):
        // - Empty token clearance matches the TLA+ baseline (`ctx.res_conf = {}`): unclassified reads
        //   succeed while any confidential resource is denied.
        // - Bounded token clearance (`secret:env:staging` / `secret:env:*`) permits only matching
        //   confidentiality tags, projects `context.dbox.delegation.clearance` into `.dw`, rejects
        //   tags outside clearance, and preserves bounds across multi-hop attenuation.
        let reg = parse_registry_config_toml(
            r#"
[roles]
coder = ["reviewer"]
reviewer = []

[[agents]]
id = "origin-lead"
workspace = "ws-1"
roles = ["coder"]

[[agents]]
id = "worker-a"
workspace = "ws-1"
roles = ["reviewer"]
require_delegation = true

[[agents]]
id = "worker-b"
workspace = "ws-1"
roles = ["reviewer"]
require_delegation = true

[[resources]]
id = "staging-env"
match = ["fs:/workspace/staging/.env"]
tags = ["secret:env:staging"]

[[resources]]
id = "prod-env"
match = ["fs:/workspace/prod/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "pii-table"
match = ["fs:/workspace/pii/users.csv"]
tags = ["secret:pii:ssn"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_deleg_read")
permit (principal in Box::Role::"reviewer", action == Box::Action::"fs:read", resource);

@id("forbid_prod_without_explicit_prod_clearance")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "/workspace/prod/.env" &&
    context has dbox &&
    context.dbox has delegation &&
    !(context.dbox.delegation has clearance &&
      context.dbox.delegation.clearance.contains("secret:env:prod"))
};
"#;
        let deleg_key = b"formal-parity-deleg-key-01234567".to_vec();
        let svc = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(policy.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key("k1", deleg_key)),
                registry: Some(reg),
                ifc_enabled: true,
                ..SecurityConfig::default()
            },
        )
        .unwrap();

        let decide_read = |agent: &str, req_id: &str, path: &str, permit: &str| {
            svc.decide(DecideRequest::with_envelope(
                fs_read_event_json(agent, "ws-1", KIND_REQUEST, req_id, path),
                RequestEnvelope {
                    delegation_permit: Some(permit.to_string()),
                    ..Default::default()
                },
            ))
            .unwrap()
        };

        // 1. TLA+ baseline (empty clearance): unclassified allowed, any secret denied.
        let empty_clr = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "origin-lead".to_string(),
                origin_group: Some("ws-1".to_string()),
                task_id: "t-parity-empty".to_string(),
                to_agent: "worker-a".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: false,
                clearance: Vec::new(),
            })
            .unwrap();
        assert_eq!(
            decide_read(
                "worker-a",
                "p-empty-public",
                "/workspace/README.md",
                &empty_clr.delegation_permit
            )
            .decision,
            DecisionKind::Allow
        );
        let deny_staging = decide_read(
            "worker-a",
            "p-empty-staging",
            "/workspace/staging/.env",
            &empty_clr.delegation_permit,
        );
        assert_eq!(deny_staging.decision, DecisionKind::Deny);
        assert!(
            deny_staging.errors.iter().any(|r| r.contains("clearance")),
            "expected clearance denial, got {:?}",
            deny_staging.errors
        );
        // Close `t-parity-empty` so `worker-a` does not carry its empty-clearance obligation
        // into the next task.
        svc.close_task("t-parity-empty").unwrap();

        // 2. Bounded clearance (`secret:env:staging`): staging allowed (and taints worker-a),
        //    prod and pii denied by kernel clearance gate.
        let staging_clr = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "origin-lead".to_string(),
                origin_group: Some("ws-1".to_string()),
                task_id: "t-parity-staging".to_string(),
                to_agent: "worker-a".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: false,
                clearance: vec!["secret:env:staging".to_string()],
            })
            .unwrap();
        let stg_ok = decide_read(
            "worker-a",
            "p-stg-ok",
            "/workspace/staging/.env",
            &staging_clr.delegation_permit,
        );
        assert_eq!(
            stg_ok.decision,
            DecisionKind::Allow,
            "staging read within bounded clearance must succeed, got errors={:?} policies={:?}",
            stg_ok.errors,
            stg_ok.determining_policies
        );
        assert_eq!(
            decide_read(
                "worker-a",
                "p-stg-deny-prod",
                "/workspace/prod/.env",
                &staging_clr.delegation_permit
            )
            .decision,
            DecisionKind::Deny
        );
        assert_eq!(
            decide_read(
                "worker-a",
                "p-stg-deny-pii",
                "/workspace/pii/users.csv",
                &staging_clr.delegation_permit
            )
            .decision,
            DecisionKind::Deny
        );
        svc.close_task("t-parity-staging").unwrap();

        // 3. Wildcard clearance `secret:env:*`: kernel allows staging and prod, while `.dw`
        //    policy inspecting `context.dbox.delegation.clearance` enforces exact `secret:env:prod`
        //    presence (denying prod here) AND multi-hop attenuation to `worker-b` preserves bounds.
        let env_wild = svc
            .issue_delegation_root(IssueDelegationRequest {
                origin: "origin-lead".to_string(),
                origin_group: Some("ws-1".to_string()),
                task_id: "t-parity-wild".to_string(),
                to_agent: "worker-a".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                max_hops: 3,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: false,
                clearance: vec!["secret:env:*".to_string()],
            })
            .unwrap();
        assert_eq!(
            decide_read(
                "worker-a",
                "p-wild-prod-forbid",
                "/workspace/prod/.env",
                &env_wild.delegation_permit
            )
            .decision,
            DecisionKind::Deny,
            ".dw forbid inspecting context.dbox.delegation.clearance must deny wildcard-only clearance on prod"
        );

        let hop1_tok = dbox_proto::DelegationToken::decode(&env_wild.delegation_permit).unwrap();
        let hop1_exp = hop1_tok.caveats[0].expires_at_ns;
        let hop2_tok = hop1_tok
            .attenuate(dbox_proto::DelegationCaveat {
                to_agent: "worker-b".to_string(),
                to_group: "ws-1".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                expires_at_ns: hop1_exp,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap();
        let hop2_permit = hop2_tok.encode().unwrap();
        assert_eq!(
            decide_read(
                "worker-b",
                "p-hop2-staging-ok",
                "/workspace/staging/.env",
                &hop2_permit
            )
            .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            decide_read(
                "worker-b",
                "p-hop2-pii-deny",
                "/workspace/pii/users.csv",
                &hop2_permit
            )
            .decision,
            DecisionKind::Deny
        );
    }
}
