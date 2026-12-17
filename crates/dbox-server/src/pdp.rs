use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_HTTP_REQUEST, ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE, AdvanceEpochRequest,
    AdvanceEpochResponse, AgentSummary, AgentsQuery, AgentsResponse, ApiError, AuditDecisionsQuery,
    AuditDecisionsResponse, AuditDelegationInfo, AuditTaintInfo, CloseTaskResponse,
    CreateTokenRequest, CreateTokenResponse, DEFAULT_GROUP_ID, DecideRequest, DecideResponse,
    DecisionAuditRecord, DecisionKind, DeclassifyRequest, DeclassifyResponse, EndorseRequest,
    EndorseResponse, EventsQuery, EventsResponse, GetPoliciesResponse, GroupSummary,
    GroupsResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse, IfcConfig,
    IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse,
    KIND_ERROR, KIND_REQUEST, KIND_RESPONSE, ListTokensResponse, MetricsResponse, NodeIdentity,
    PolicyHistoryResponse, PolicyHistoryVersionResponse, PolicyReplayDiff, PolicyReplayDiffSample,
    PolicyRuleInfo, PutPoliciesRequest, PutPoliciesResponse, QuarantineAgentResponse,
    RecordRequest, RecordResponse, RequestEnvelope, RevokeTokenResponse, RollbackPolicyRequest,
    RollbackPolicyResponse, SchemaResponse, TaintStateResponse, ValidatePolicyRequest,
    ValidatePolicyResponse, build_event, error_code, event_from_json, extract_entity_id,
    extract_request_id, parse_host_port_shorthand,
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
use crate::deleg::{
    DelegationConfig, DelegationEvalOutcome, DelegationManager, PendingFanout, QUARANTINED_RISK,
};
use crate::engine::{
    AUDIT_HEALTH_PRUNE_INTERVAL_NS, AuditStore, BatchLog, CommitModeSlot, DeferredEvent, EventPage,
    GroupHistory, GroupReject, GroupTemporalEngine, META_ADMITTED_DELETES, META_QUARANTINED_AGENTS,
    PersistedReservation, RetainedEntry, RetentionConfig, commit_deferred_event, lock,
    recover_from_log_at, reservation_key,
};
use crate::registry::{
    AgentRegistry, DynamicTokenAuth, DynamicTokenStore, PolicyHistoryEntry, PolicyHistoryStore,
    QuarantineStore,
};
use crate::schema::{BoxSchemas, DboxDelegationCtx, build_dbox_context_value, load_box_schemas};
use crate::taint::{
    TaintInspectOutcome, TaintManager, canonicalize_fs_event_paths, normalize_fs_path,
};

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

/// Optional multi-hop delegation and cross-agent IFC security configuration.
#[derive(Debug, Clone, Default)]
pub struct SecurityConfig {
    /// Optional multi-hop chained-HMAC delegation configuration.
    pub delegation: Option<DelegationConfig>,
    /// Optional cross-agent Information Flow Control (IFC) configuration.
    pub ifc: Option<IfcConfig>,
    /// Optional HMAC-SHA256 signing key for single-use admin declassification/endorsement approvals.
    /// When `None`, falls back to the active signing key in [`Self::delegation`] if configured.
    pub approval_key: Option<Vec<u8>>,
}

/// Parses an [`IfcConfig`] from TOML text and validates every rule and bound.
///
/// Accepts both canonical [`IfcConfig`] keys and compatible example shorthands
/// (`declassifiers[].from`/`to`, `typed_channels[].values`/`max_bits_per_task`, and
/// `peers[].host = "host:port"` including bracketed IPv6 like `"[::1]:443"` and bare `"::1"`).
pub fn parse_ifc_config_toml(raw: &str) -> Result<IfcConfig, String> {
    let mut value: toml::Value =
        toml::from_str(raw).map_err(|err| format!("failed to parse IFC TOML config: {err}"))?;
    if let Some(table) = value.as_table_mut() {
        normalize_ifc_toml_table(table)?;
    }
    let cfg: IfcConfig = value
        .try_into()
        .map_err(|err| format!("failed to parse IFC TOML config: {err}"))?;
    cfg.validate()?;
    Ok(cfg)
}

fn normalize_ifc_toml_table(table: &mut toml::map::Map<String, toml::Value>) -> Result<(), String> {
    for key in ["peers", "peer"] {
        if let Some(toml::Value::Array(items)) = table.get_mut(key) {
            for (idx, item) in items
                .iter_mut()
                .filter_map(toml::Value::as_table_mut)
                .enumerate()
            {
                if let Some(host_str) = item
                    .get("host")
                    .and_then(toml::Value::as_str)
                    .map(str::to_string)
                {
                    let (parsed_host, parsed_port) = parse_host_port_shorthand(&host_str)
                        .map_err(|err| format!("invalid {key}[{idx}].host '{host_str}': {err}"))?;
                    if item.contains_key("port") {
                        if parsed_port.is_some() {
                            return Err(format!(
                                "{key}[{idx}] specifies port both in host '{host_str}' and port field"
                            ));
                        }
                        item.insert("host".to_string(), toml::Value::String(parsed_host));
                    } else {
                        item.insert("host".to_string(), toml::Value::String(parsed_host));
                        if let Some(port) = parsed_port {
                            item.insert("port".to_string(), toml::Value::Integer(i64::from(port)));
                        }
                    }
                }
            }
        }
    }

    for key in ["declassifiers", "declassifier"] {
        if let Some(toml::Value::Array(items)) = table.get_mut(key) {
            for item in items.iter_mut().filter_map(toml::Value::as_table_mut) {
                for (src_key, dst_key) in [("from", "from_conf"), ("to", "to_conf")] {
                    if !item.contains_key(dst_key)
                        && let Some(val) = item.remove(src_key)
                    {
                        let converted = match val {
                            toml::Value::String(s) => {
                                toml::Value::Array(vec![toml::Value::String(s)])
                            }
                            other => other,
                        };
                        item.insert(dst_key.to_string(), converted);
                    }
                }
            }
        }
    }

    for key in ["typed_channels", "typed_channel"] {
        if let Some(toml::Value::Array(items)) = table.get_mut(key) {
            for item in items.iter_mut().filter_map(toml::Value::as_table_mut) {
                if !item.contains_key("max_enum_size")
                    && let Some(toml::Value::Array(vals)) = item.get("values")
                    && let Ok(len) = i64::try_from(vals.len())
                {
                    item.insert("max_enum_size".to_string(), toml::Value::Integer(len));
                }
                if !item.contains_key("max_bits")
                    && let Some(val) = item.remove("max_bits_per_task")
                {
                    item.insert("max_bits".to_string(), val);
                }
            }
        }
    }
    Ok(())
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
    /// Whether any temporal leaf may apply to, or observe, `fs:read` (fail-closed).
    ro_runtime_temporal_sensitive: bool,
    created_at_ns: i64,
    author: Option<String>,
    comment: Option<String>,
    restored_from: Option<u64>,
    poisoned: Option<String>,
}

impl ActivePolicy {
    fn new(source: String, compiled: CompiledPolicy, generation: u64) -> Self {
        Self::new_with_meta(source, compiled, generation, now_ns(), None, None, None)
    }

    fn new_with_meta(
        source: String,
        compiled: CompiledPolicy,
        generation: u64,
        created_at_ns: i64,
        author: Option<String>,
        comment: Option<String>,
        restored_from: Option<u64>,
    ) -> Self {
        Self {
            ro_runtime_temporal_sensitive: policy_temporal_affects_fs_read(
                &compiled.lowered,
                &source,
            ),
            source,
            policy_hash: compiled.lowered.version_hash().to_owned(),
            compiled,
            generation,
            created_at_ns,
            author,
            comment,
            restored_from,
            poisoned: None,
        }
    }

    fn to_history_entry(&self) -> PolicyHistoryEntry {
        PolicyHistoryEntry {
            generation: self.generation,
            policy_hash: self.policy_hash.clone(),
            rule_count: self.compiled.rules.len(),
            stable_ids: self.compiled.stable_ids,
            created_at_ns: self.created_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            restored_from: self.restored_from,
            source: self.source.clone(),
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
    // `admitted_requests`, `audit`, `registry`, `quarantine`, `dynamic_tokens`, and `policy_history`
    // are leaf locks (never hold any of them while acquiring another `PdpService` lock).
    // Never acquire `delegation` or `taint` locks while holding `shards`, `GroupShard`, or `GroupHistory`.
    global_gate: Option<Mutex<()>>,
    update_lock: Mutex<()>,
    policy_swap: RwLock<ActivePolicy>,
    security_eval_lock: RwLock<()>,
    delegation: Option<DelegationManager>,
    taint: Option<TaintManager>,
    shards: RwLock<HashMap<String, Shard>>,
    admitted_requests: Mutex<AdmittedDeleteStore>,
    registry: AgentRegistry,
    quarantine: QuarantineStore,
    dynamic_tokens: DynamicTokenStore,
    policy_history: PolicyHistoryStore,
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
        ro_runtime.validate().map_err(PdpError::Policy)?;
        if config.override_policy && config.initial_policy.is_none() {
            return Err(PdpError::Policy(
                "override_policy requires initial_policy to be provided".to_string(),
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
        let batch_log = Arc::new(
            BatchLog::start(Arc::new(log), &recovered, options.max_commit_batch)
                .map_err(PdpError::Storage)?,
        );
        let (policy_source, initial_generation, should_persist, override_prev) =
            match recovered.policy_source {
                Some(persisted) if !config.override_policy => {
                    (persisted, recovered.policy_generation, false, None)
                }
                Some(persisted) => {
                    let desired = config.initial_policy.unwrap_or_default();
                    if desired == persisted {
                        (persisted, recovered.policy_generation, false, None)
                    } else {
                        (
                            desired,
                            recovered.policy_generation.saturating_add(1),
                            true,
                            Some((persisted, recovered.policy_generation)),
                        )
                    }
                }
                None => (config.initial_policy.unwrap_or_default(), 0, true, None),
            };

        let compiled =
            compile_and_shadow_validate(&policy_source, &schemas, config.retention.retention_ns)
                .map_err(|err| PdpError::Policy(err.to_string()))?;

        let non_ambient_agents = security
            .delegation
            .as_ref()
            .map(|cfg| cfg.non_ambient_agents.clone())
            .unwrap_or_default();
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

        let taint = match security.ifc {
            Some(ifc_cfg) => Some(
                TaintManager::open_recovered(
                    ifc_cfg,
                    recovered.taint_state,
                    Arc::clone(&batch_log),
                    approval_key,
                    non_ambient_agents,
                    options.bench_options,
                )
                .map_err(classify_security_open_error)?,
            ),
            None => {
                if !recovered.taint_state.is_empty() {
                    let _ = TaintManager::open_recovered(
                        IfcConfig::default(),
                        recovered.taint_state,
                        Arc::clone(&batch_log),
                        Vec::new(),
                        BTreeSet::new(),
                        options.bench_options,
                    )
                    .map_err(PdpError::Storage)?;
                }
                None
            }
        };

        let mut admitted_deletes = AdmittedDeleteStore::from_persisted(recovered.admitted_deletes)
            .map_err(PdpError::Storage)?;
        let policy_history = PolicyHistoryStore::from_persisted(
            recovered.policy_history,
            control_plane.policy_history_limit,
        )
        .map_err(PdpError::Storage)?;
        let dynamic_tokens = DynamicTokenStore::from_persisted(recovered.dynamic_tokens)
            .map_err(PdpError::Storage)?;
        let quarantine = QuarantineStore::from_persisted(recovered.quarantined_agents)
            .map_err(PdpError::Storage)?;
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
            batch_log
                .set_meta(META_ADMITTED_DELETES.to_string(), bytes)
                .map_err(PdpError::Storage)?;
        }

        let policy = if should_persist {
            let comment = override_prev
                .as_ref()
                .map(|_| "startup --override-policy".to_string());
            ActivePolicy::new_with_meta(
                policy_source,
                compiled,
                initial_generation,
                now.max(last_ts_ns),
                None,
                comment,
                None,
            )
        } else if let Some(archived) = policy_history.find_entry(initial_generation) {
            ActivePolicy::new_with_meta(
                policy_source,
                compiled,
                initial_generation,
                archived.created_at_ns,
                archived.author,
                archived.comment,
                archived.restored_from,
            )
        } else {
            ActivePolicy::new(policy_source, compiled, initial_generation)
        };

        if should_persist {
            let (next_history, history_bytes) = if let Some((prev_src, prev_gen)) = override_prev {
                let prev_entry = match policy_history.find_entry(prev_gen) {
                    Some(existing) => existing,
                    None => match compile_and_shadow_validate(
                        &prev_src,
                        &schemas,
                        config.retention.retention_ns,
                    ) {
                        Ok(prev_compiled) => PolicyHistoryEntry {
                            generation: prev_gen,
                            policy_hash: prev_compiled.lowered.version_hash().to_owned(),
                            rule_count: prev_compiled.rules.len(),
                            stable_ids: prev_compiled.stable_ids,
                            created_at_ns: last_ts_ns,
                            author: None,
                            comment: None,
                            restored_from: None,
                            source: prev_src,
                        },
                        Err(_) => PolicyHistoryEntry {
                            generation: prev_gen,
                            policy_hash: dbox_proto::sha256_hex(prev_src.as_bytes()),
                            rule_count: 0,
                            stable_ids: false,
                            created_at_ns: last_ts_ns,
                            author: None,
                            comment: None,
                            restored_from: None,
                            source: prev_src,
                        },
                    },
                };
                policy_history
                    .stage_transition(prev_entry, policy.to_history_entry())
                    .map_err(PdpError::Storage)?
            } else {
                policy_history
                    .stage_initial(policy.to_history_entry())
                    .map_err(PdpError::Storage)?
            };
            batch_log
                .commit_policy_meta_with_history(
                    &policy.source,
                    initial_generation,
                    last_ts_ns,
                    Some(history_bytes),
                )
                .map_err(PdpError::Storage)?;
            policy_history.commit(next_history);
        }
        if recovered.skipped_records > 0 {
            let cutoff = now.saturating_sub(config.retention.retention_ns.max(0));
            while batch_log
                .prune_expired(cutoff, last_ts_ns, config.retention.prune_batch, true)
                .map_err(PdpError::Storage)?
                > 0
            {}
            if options.bench_options.omit_durable_taint()
                && let Some(tm) = &taint
            {
                tm.clear_all_state().map_err(PdpError::Storage)?;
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
            #[cfg(test)]
            before_replay: None,
            #[cfg(test)]
            fail_next_authorizer_rollback: AtomicBool::new(false),
            #[cfg(test)]
            before_authorizer_rollback: Mutex::new(None),
        })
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
            taint_state_bytes: self.taint.as_ref().map_or(0, TaintManager::persisted_bytes),
            taint_meta_written_bytes: self
                .taint
                .as_ref()
                .map_or(0, TaintManager::written_bytes_total),
            deleg_state_bytes: self
                .delegation
                .as_ref()
                .map_or(0, DelegationManager::persisted_bytes),
            taint_clone_count: self.taint.as_ref().map_or(0, TaintManager::clone_count),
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
        if let Some(tm) = &self.taint {
            tm.populate_security_snapshot(&mut snap);
        }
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
        if removed > 0
            && self.options.bench_options.omit_durable_taint()
            && let Some(tm) = &self.taint
        {
            let _sec = (!holding_sec_eval).then(|| write(&self.security_eval_lock));
            tm.clear_all_state()?;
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
                retained_events,
                retention_secs: retention_secs(self.retention.retention_ns),
                poisoned,
            },
        )
    }

    /// Returns the active policy source, version, and compiled rules.
    pub fn get_policies(&self) -> GetPoliciesResponse {
        let policy = read(&self.policy_swap);
        GetPoliciesResponse {
            source: policy.source.clone(),
            generation: policy.generation,
            policy_hash: policy.policy_hash.clone(),
            rule_count: policy.compiled.rules.len(),
            stable_ids: policy.compiled.stable_ids,
            rules: policy.compiled.rules.clone(),
        }
    }

    /// Replays snapshots off the serving path, then catches up and swaps all groups atomically.
    pub fn put_policies(&self, source: String) -> Result<PutPoliciesResponse, ApiError> {
        self.put_policies_with_options(PutPoliciesRequest::new(source))
    }

    /// Replays snapshots off the serving path with optional CAS precondition and history metadata,
    /// archives the previous version, and swaps all groups atomically.
    pub fn put_policies_with_options(
        &self,
        req: PutPoliciesRequest,
    ) -> Result<PutPoliciesResponse, ApiError> {
        self.apply_policy_update(
            req.source,
            req.expected_generation,
            req.author,
            req.comment,
            None,
        )
    }

    fn apply_policy_update(
        &self,
        source: String,
        expected_generation: Option<u64>,
        author: Option<String>,
        comment: Option<String>,
        restored_from: Option<u64>,
    ) -> Result<PutPoliciesResponse, ApiError> {
        let compiled =
            compile_and_shadow_validate(&source, &self.schemas, self.retention.retention_ns)?;
        let _update = lock(&self.update_lock);
        let mut blocking_active = self.options.blocking_policy_replay.then(|| {
            self.policy_swap
                .write()
                .unwrap_or_else(|err| err.into_inner())
        });
        let (current_generation, prev_history_entry) = match &blocking_active {
            Some(active) => (active.generation, active.to_history_entry()),
            None => {
                let active = read(&self.policy_swap);
                (active.generation, active.to_history_entry())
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
        let generation = current_generation.saturating_add(1);
        let created_at_ns = now_ns().max(self.high_water());
        let candidate = ActivePolicy::new_with_meta(
            source,
            compiled,
            generation,
            created_at_ns,
            author
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty()),
            comment
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty()),
            restored_from,
        );
        let mut shadows = HashMap::new();
        let mut replayed_events = 0;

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
            let mut shadow = Self::shadow(&candidate, history, &self.batch_log, self.retention)
                .map_err(|err| ApiError::new(error_code::POLICY_ENGINE_REJECTED, err))?;
            replayed_events += shadow.replay(&snapshot);
            shadow.last_offset = last_offset;
            shadows.insert(group, shadow);
        }

        let (next_history, history_bytes) = self
            .policy_history
            .stage_transition(prev_history_entry, candidate.to_history_entry())
            .map_err(storage_error)?;

        self.batch_log
            .commit_policy_meta_with_history(
                &candidate.source,
                generation,
                self.high_water(),
                Some(history_bytes),
            )
            .map_err(storage_error)?;

        let mut active = blocking_active.take().unwrap_or_else(|| {
            self.policy_swap
                .write()
                .unwrap_or_else(|err| err.into_inner())
        });
        // Update stateless Cedar_nt under policy_swap(write) -> delegation lock order before
        // touching shards; never clear or reset TaintManager across hot policy updates.
        if let Some(dm) = &self.delegation
            && let Err(reason) = dm.update_policy(&candidate.source)
        {
            return Err(self.rollback_policy(&mut active, reason, false));
        }
        let groups = read(&self.shards).clone();
        let mut retired = Vec::with_capacity(groups.len());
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
                        return Err(self.rollback_policy(&mut active, reason, !retired.is_empty()));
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
        let response = PutPoliciesResponse {
            generation,
            policy_hash: candidate.policy_hash.clone(),
            rule_count: candidate.compiled.rules.len(),
            stable_ids: candidate.compiled.stable_ids,
            replayed_events,
            warnings: Vec::new(),
        };
        let previous = std::mem::replace(&mut *active, candidate);
        self.policy_history.commit(next_history);
        drop(active);
        drop(retired);
        drop(previous);
        self.replayed_events_total
            .fetch_add(replayed_events as u64, Ordering::Relaxed);
        Ok(response)
    }

    /// Returns archived policy version summaries newest-first under a consistent `policy_swap`
    /// read snapshot.
    pub fn policy_history(&self) -> PolicyHistoryResponse {
        let active = read(&self.policy_swap);
        let active_entry = active.to_history_entry();
        self.policy_history.list(&active_entry)
    }

    /// Returns the full Dogwood `.dw` source and metadata for a specific policy `generation`
    /// under a consistent `policy_swap` read snapshot.
    pub fn policy_history_version(
        &self,
        generation: u64,
    ) -> Result<PolicyHistoryVersionResponse, ApiError> {
        let active = read(&self.policy_swap);
        let active_entry = active.to_history_entry();
        self.policy_history
            .get(generation, &active_entry)
            .ok_or_else(|| {
                ApiError::new(
                    error_code::NOT_FOUND,
                    format!("policy generation {generation} not found in history"),
                )
            })
    }

    /// Restores a previously archived policy generation via the standard 5-stage validation,
    /// shadow replay, and atomic swap pipeline, assigning a new monotonic generation number.
    pub fn rollback_policies(
        &self,
        req: RollbackPolicyRequest,
    ) -> Result<RollbackPolicyResponse, ApiError> {
        let target = self.policy_history_version(req.target_generation)?;
        let resp = self.apply_policy_update(
            target.source,
            req.expected_generation,
            req.author,
            req.comment,
            Some(req.target_generation),
        )?;
        Ok(RollbackPolicyResponse {
            generation: resp.generation,
            restored_from: req.target_generation,
            policy_hash: resp.policy_hash,
            rule_count: resp.rule_count,
            stable_ids: resp.stable_ids,
            replayed_events: resp.replayed_events,
            warnings: resp.warnings,
        })
    }

    /// Dry-run validates a candidate policy through all 5 compilation stages without touching live
    /// serving state, and optionally replays retained events on off-lock shadow authorizers to
    /// compute `newly_denied` / `newly_allowed` impact diffs.
    pub fn validate_policies(
        &self,
        req: ValidatePolicyRequest,
    ) -> Result<ValidatePolicyResponse, ApiError> {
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

        let replay_diff = if req.replay_diff {
            let max_samples = req
                .max_samples
                .unwrap_or(DEFAULT_REPLAY_DIFF_MAX_SAMPLES)
                .min(MAX_REPLAY_DIFF_MAX_SAMPLES);
            // Hold `policy_swap.read()` while capturing BOTH `active_lowered` and read-only shard
            // event snapshots (strictly obeying `policy_swap -> shards -> GroupShard -> GroupHistory`)
            // so concurrent hot updates cannot skew old policy vs. captured events, and NEVER mutate
            // live shard history (`prune_expired` is prohibited on dry-run).
            let (active_lowered, mut snapshots) = {
                let active = read(&self.policy_swap);
                let active_lowered = active.compiled.lowered.clone();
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
                (active_lowered, snaps)
            };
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
                    let old_res = old_auth.submit(&entry.event);
                    let new_res = new_auth.submit(&entry.event);
                    if entry.event.kind() != KIND_REQUEST {
                        continue;
                    }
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
        })
    }

    fn rollback_policy(
        &self,
        active: &mut ActivePolicy,
        mut reason: String,
        partial: bool,
    ) -> ApiError {
        let prev_history = self.policy_history.serialize_current().ok();
        let rollback = self.batch_log.commit_policy_meta_with_history(
            &active.source,
            active.generation,
            self.high_water(),
            prev_history,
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
    ) -> Result<TaintInspectOutcome, ApiError> {
        let (newly_quarantined_agents, mut staged_taint) =
            tm.stage_quarantine_tasks(agent_id, task_ids, now_ns)?;
        if let Some(ref mut t_commit) = staged_taint {
            let mut staged_deleg = if let Some(dm) = &self.delegation {
                dm.stage_quarantine_agents(&newly_quarantined_agents)?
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
        self.decide_as_with_caller_options(req, bound, allow_message_declass_override, false)
    }

    pub(crate) fn decide_as_with_caller_options(
        &self,
        req: DecideRequest,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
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
        self.decide_with_envelope_with_options(event, envelope, bound, true, false)
    }

    fn decide_with_envelope_with_options(
        &self,
        event: Event,
        envelope: Option<&RequestEnvelope>,
        bound: Option<&NodeIdentity>,
        allow_message_declass_override: bool,
        force_non_ambient: bool,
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
        if force_non_ambient && envelope.and_then(|e| e.delegation.as_deref()).is_none() {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "non-ambient token requires a valid delegation token",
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
            ro_candidate,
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
            delegation: audit_ctx.delegation,
            taints: audit_ctx.taints,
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
        ro_candidate: bool,
    ) -> Result<(DecideResponse, AuditDecisionContext), ApiError> {
        let policy = self.read_policy_tracked();
        if let Some(reason) = &policy.poisoned {
            return Err(ApiError::new(
                error_code::AUTHORIZER_POISONED,
                reason.clone(),
            ));
        }
        self.ensure_not_poisoned()?;

        let admin_quarantined = self.quarantine.is_quarantined(&agent_id);
        let admin_quarantine_reason = admin_quarantined.then(|| self.quarantine.reason(&agent_id));

        let has_pending_delete_permits =
            action == ACTION_FS_DELETE && !lock(&self.admitted_requests).entries.is_empty();
        let sec_needed =
            self.delegation.is_some() || self.taint.is_some() || has_pending_delete_permits;

        // Pure Dogwood path (no delegation, IFC, or delete permits): lock-free across groups,
        // with  single-transaction commit when HTTP egress budgeting is active.
        if !sec_needed {
            return self.decide_pure_dogwood(
                &policy,
                &group,
                key,
                event,
                budget,
                bytes,
                admin_quarantined,
                admin_quarantine_reason.as_ref().and_then(|r| r.as_deref()),
                ro_candidate,
            );
        }

        // concurrent read-lock fast path: requests that require no security or budget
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
                &group,
                &key,
                &action,
                &event,
                envelope,
                allow_message_declass_override,
                admin_quarantined,
                admin_quarantine_reason.as_ref().and_then(|r| r.as_deref()),
                ro_candidate,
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
        // re-check poisoned flag AFTER acquiring `security_eval_lock` so threads queued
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
        let raw_token = envelope.and_then(|e| e.delegation.as_deref());
        let (mut effective_task_id, verified_envelope_tok) =
            self.resolve_decide_task_id(&event, envelope, inspect_now_ns)?;

        // Read pass 1: inspect taint state across caller's global active epoch union and atomically
        // mirror newly expired task quarantines into delegation via `set_meta_batch`.
        let mut taint_outcome: Option<TaintInspectOutcome> = match &self.taint {
            Some(tm) => Some(self.inspect_taint_with_atomic_quarantine(
                tm,
                &agent_id,
                &group,
                &action,
                &event,
                envelope,
                &[effective_task_id.as_str()],
                inspect_now_ns,
                allow_message_declass_override,
            )?),
            None => None,
        };

        // Read pass 2: evaluate delegation (may read taint via callbacks under delegation -> taint).
        let mut handoff_child_token: Option<(String, String, String)> = None;
        let deleg_outcome: Option<DelegationEvalOutcome> = if let Some(dm) = &self.delegation {
            let res_conf = taint_outcome
                .as_ref()
                .and_then(|o| o.resource_conf.as_ref());
            let has_integ = |subject: &str| {
                self.taint
                    .as_ref()
                    .is_some_and(|tm| tm.has_any_active_integrity_defect(subject))
            };
            let build_upstream_dbox = |up_agent: &str,
                                       up_group: &str,
                                       deleg_ctx: &DboxDelegationCtx,
                                       up_risk: u32|
             -> Value {
                self.build_upstream_dbox_value(
                    up_agent,
                    up_group,
                    &action,
                    &event,
                    envelope,
                    deleg_ctx,
                    up_risk,
                    inspect_now_ns,
                    allow_message_declass_override,
                )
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
                        "agent:handoff with delegation token must bind the child token to the handoff target",
                    ));
                }
            }
            if is_child_handoff {
                let (to_a, to_g) = handoff_target.expect("handoff target present");
                let raw = raw_token.expect("delegation token present");
                let outcome = dm.evaluate_handoff_child_token_staged(
                    &agent_id,
                    &group,
                    to_a,
                    to_g,
                    &event,
                    raw,
                    &has_integ,
                    &build_upstream_dbox,
                    inspect_now_ns,
                )?;
                handoff_child_token = Some((to_a.to_string(), to_g.to_string(), raw.to_string()));
                Some(outcome)
            } else {
                Some(dm.evaluate_request_staged(
                    &agent_id,
                    &group,
                    &action,
                    &event,
                    raw_token,
                    res_conf,
                    &has_integ,
                    &build_upstream_dbox,
                    inspect_now_ns,
                )?)
            }
        } else {
            None
        };

        // merge taint across ALL tasks surfaced by active delegation obligations
        // without overwriting prior outcomes, committing any newly triggered quarantines atomically.
        if let Some(ref outcome) = deleg_outcome {
            let extra_tasks: Vec<&str> = outcome
                .task_ids
                .iter()
                .map(String::as_str)
                .filter(|tid| *tid != effective_task_id.as_str())
                .collect();
            if !extra_tasks.is_empty()
                && let Some(tm) = &self.taint
            {
                let mut all_tasks: Vec<&str> = Vec::with_capacity(extra_tasks.len() + 1);
                all_tasks.push(effective_task_id.as_str());
                all_tasks.extend(extra_tasks);
                let extra_out = self.inspect_taint_with_atomic_quarantine(
                    tm,
                    &agent_id,
                    &group,
                    &action,
                    &event,
                    envelope,
                    &all_tasks,
                    inspect_now_ns,
                    allow_message_declass_override,
                )?;
                taint_outcome = Some(match taint_outcome {
                    Some(prev) => merge_taint_outcomes(prev, extra_out),
                    None => extra_out,
                });
            }
            if effective_task_id == "default"
                && let Some(resolved_tid) = outcome.task_id.as_deref()
            {
                effective_task_id = resolved_tid.to_string();
            }
        }
        // build the complete deduplicated set of effective active task IDs.
        let effective_task_ids = collect_effective_task_ids(
            &effective_task_id,
            deleg_outcome
                .as_ref()
                .map_or(&[], |o| o.task_ids.as_slice()),
        );

        let deleg_hard_deny = deleg_outcome.as_ref().is_some_and(|o| {
            !o.in_scope || !o.chain_policies_ok || !o.clearance_ok || o.deny_reason.is_some()
        });
        let taint_hard_deny = taint_outcome
            .as_ref()
            .is_some_and(|o| !o.flow_ok || o.quarantined);
        let security_hard_deny = deleg_hard_deny || taint_hard_deny || admin_quarantined;

        let event = build_security_event(
            event,
            self.delegation.is_some() || self.taint.is_some(),
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
        );

        let shard_arc = self.shard(&group, &policy)?;
        let generation = policy.generation;
        let policy_hash = policy.policy_hash.clone();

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
                            self.taint
                                .as_ref()
                                .and_then(|tm| tm.find_peer_agent(&event))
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

                if !self.options.bench_options.skip_pre_allow_taint()
                    && let Some(tm) = &self.taint
                {
                    let (ver, commit) = tm.stage_prepropagate_on_allow_with_override(
                        &agent_id,
                        &group,
                        &action,
                        &event,
                        envelope,
                        effective_task_ids.as_slice(),
                        ts_ns,
                        allow_message_declass_override,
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

                // durably persist `fs:delete` admission permits together with the
                // decide-time `(ObjectKey, ObjectRecord.version)` snapshot.
                if action == ACTION_FS_DELETE && self.taint.is_some() {
                    let norm_path = event_input_str(&event, "path").and_then(normalize_fs_path);
                    let expected_obj = norm_path.as_deref().and_then(|p| {
                        if let Some(ref st) = staged_taint {
                            st.snapshot_fs_path_object(p)
                        } else {
                            self.taint
                                .as_ref()
                                .and_then(|tm| tm.snapshot_fs_path_object(p))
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
        if let (Some(tm), Some(t_commit)) = (&self.taint, staged_taint) {
            tm.commit_staged_taint(t_commit);
        }
        if let Some(next_store) = staged_admitted {
            *lock(&self.admitted_requests) = next_store;
        }
        if let Some(ver) = updated_ver {
            final_taint_version = Some(ver);
        }

        let audit_ctx = build_audit_context(
            self.delegation.is_some() || self.taint.is_some() || admin_quarantined,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            admin_quarantined,
        );

        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            &policy,
            decision,
            &errors,
            &action,
            Some(&event),
            envelope,
            deleg_outcome.as_ref(),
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
        let raw_token = envelope.and_then(|e| e.delegation.as_deref());

        if let Some(raw) = raw_token {
            let Some(dm) = &self.delegation else {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "delegation token presented while delegation is not enabled on this server",
                ));
            };
            let verified = dm.verify_envelope_token(raw, inspect_now_ns)?;
            if let Some(et) = env_task_id
                && et != verified.task_id
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "envelope.task_id '{et}' does not match delegation token task_id '{}'",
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
                        "event input.task_id '{it}' does not match delegation token task_id '{}'",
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
                .unwrap_or("default")
                .to_string();
            if tid != "default"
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
        up_agent: &str,
        up_group: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        deleg_ctx: &DboxDelegationCtx,
        up_risk: u32,
        inspect_now_ns: i64,
        allow_message_declass_override: bool,
    ) -> Value {
        if let Some(tm) = &self.taint {
            let snap = tm.inspect_upstream_for_cedar_nt(
                up_agent,
                up_group,
                action,
                event,
                envelope,
                &deleg_ctx.task_id,
                inspect_now_ns,
                allow_message_declass_override,
            );
            let taint_risk: u32 = if snap.quarantined {
                100
            } else if !snap.principal_integ.is_empty() {
                2
            } else {
                0
            };
            let combined_risk = up_risk.max(taint_risk);
            build_dbox_context_value(
                Some(deleg_ctx),
                &snap.principal_conf,
                &snap.principal_integ,
                snap.resource_conf.as_ref(),
                i64::from(combined_risk),
                snap.flow_ok,
            )
        } else {
            let empty = BTreeSet::new();
            build_dbox_context_value(
                Some(deleg_ctx),
                &empty,
                &empty,
                None,
                i64::from(up_risk),
                true,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_pure_dogwood(
        &self,
        policy: &ActivePolicy,
        group: &str,
        key: ReservationKey,
        event: Event,
        budget: Option<EgressBudgetConfig>,
        bytes: Option<u64>,
        admin_quarantined: bool,
        admin_quarantine_reason: Option<&str>,
        ro_candidate: bool,
    ) -> Result<(DecideResponse, AuditDecisionContext), ApiError> {
        let shard_arc = self.shard(group, policy)?;
        let generation = policy.generation;
        let policy_hash = policy.policy_hash.clone();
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
        let audit_ctx = build_audit_context(admin_quarantined, None, None, admin_quarantined);
        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            policy,
            decision,
            &errors,
            ACTION_FS_READ,
            None,
            None,
            None,
        );
        Ok((
            DecideResponse {
                decision,
                ts_ns,
                request_id: key.1,
                generation,
                policy_hash,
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
        group: &str,
        key: &ReservationKey,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        allow_message_declass_override: bool,
        admin_quarantined: bool,
        admin_quarantine_reason: Option<&str>,
        ro_candidate: bool,
    ) -> Result<Option<(DecideResponse, AuditDecisionContext)>, ApiError> {
        let agent_id = key.0.as_str();
        let sec_read = read(&self.security_eval_lock);
        self.ensure_not_poisoned()?;

        let inspect_now_ns = now_ns().max(self.high_water());
        let raw_token = envelope.and_then(|e| e.delegation.as_deref());
        let (mut effective_task_id, _) =
            self.resolve_decide_task_id(event, envelope, inspect_now_ns)?;

        let mut taint_outcome: Option<TaintInspectOutcome> = if let Some(tm) = &self.taint {
            if tm.has_pending_quarantine(agent_id, &[effective_task_id.as_str()], inspect_now_ns)? {
                return Ok(None);
            }
            Some(tm.inspect_decide_readonly(
                agent_id,
                group,
                action,
                event,
                envelope,
                &[effective_task_id.as_str()],
                inspect_now_ns,
                allow_message_declass_override,
            )?)
        } else {
            None
        };

        let deleg_outcome: Option<DelegationEvalOutcome> = if let Some(dm) = &self.delegation {
            let res_conf = taint_outcome
                .as_ref()
                .and_then(|o| o.resource_conf.as_ref());
            let has_integ = |subject: &str| {
                self.taint
                    .as_ref()
                    .is_some_and(|tm| tm.has_any_active_integrity_defect(subject))
            };
            let build_upstream_dbox = |up_agent: &str,
                                       up_group: &str,
                                       deleg_ctx: &DboxDelegationCtx,
                                       up_risk: u32|
             -> Value {
                self.build_upstream_dbox_value(
                    up_agent,
                    up_group,
                    action,
                    event,
                    envelope,
                    deleg_ctx,
                    up_risk,
                    inspect_now_ns,
                    allow_message_declass_override,
                )
            };
            let outcome = dm.evaluate_request_staged(
                agent_id,
                group,
                action,
                event,
                raw_token,
                res_conf,
                &has_integ,
                &build_upstream_dbox,
                inspect_now_ns,
            )?;
            if !outcome.pending_fanout.is_empty() {
                return Ok(None);
            }
            if action == ACTION_HTTP_REQUEST
                && self
                    .taint
                    .as_ref()
                    .is_some_and(|tm| tm.find_peer_agent(event).is_some())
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
            if !extra_tasks.is_empty()
                && let Some(tm) = &self.taint
            {
                let mut all_tasks: Vec<&str> = Vec::with_capacity(extra_tasks.len() + 1);
                all_tasks.push(effective_task_id.as_str());
                all_tasks.extend(extra_tasks);
                if tm.has_pending_quarantine(agent_id, &all_tasks, inspect_now_ns)? {
                    return Ok(None);
                }
                let extra_out = tm.inspect_decide_readonly(
                    agent_id,
                    group,
                    action,
                    event,
                    envelope,
                    &all_tasks,
                    inspect_now_ns,
                    allow_message_declass_override,
                )?;
                taint_outcome = Some(match taint_outcome {
                    Some(prev) => merge_taint_outcomes(prev, extra_out),
                    None => extra_out,
                });
            }
            if effective_task_id == "default"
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
        let taint_hard_deny = taint_outcome
            .as_ref()
            .is_some_and(|o| !o.flow_ok || o.quarantined);
        let security_hard_deny = deleg_hard_deny || taint_hard_deny || admin_quarantined;

        let mut final_taint_version = taint_outcome.as_ref().map(|o| o.taint_version);
        if !security_hard_deny
            && !self.options.bench_options.skip_pre_allow_taint()
            && let Some(tm) = &self.taint
        {
            let Some(noop_ver) = tm.prepropagate_noop_version(
                agent_id,
                action,
                event,
                envelope,
                effective_task_ids.as_slice(),
                allow_message_declass_override,
            )?
            else {
                return Ok(None);
            };
            final_taint_version = Some(noop_ver);
        }

        let enriched = build_security_event(
            event.clone(),
            self.delegation.is_some() || self.taint.is_some(),
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
        );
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
            self.delegation.is_some() || self.taint.is_some() || admin_quarantined,
            taint_outcome.as_ref(),
            deleg_outcome.as_ref(),
            admin_quarantined,
        );
        let ro_runtime_cacheable = self.ro_runtime_cacheable(
            ro_candidate,
            policy,
            decision,
            &errors,
            action,
            Some(event),
            envelope,
            deleg_outcome.as_ref(),
        );
        drop(sec_read);

        Ok(Some((
            DecideResponse {
                decision,
                ts_ns,
                request_id: key.1.clone(),
                generation: policy.generation,
                policy_hash: policy.policy_hash.clone(),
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
    /// policy free of temporal leaves touching `fs:read`, no delegation token or delegation
    /// context, and, when IFC is enabled, a provably label-free target. Must be evaluated while
    /// the caller still holds the security evaluation lock.
    #[allow(clippy::too_many_arguments)]
    fn ro_runtime_cacheable(
        &self,
        ro_candidate: bool,
        policy: &ActivePolicy,
        decision: DecisionKind,
        errors: &[String],
        action: &str,
        event: Option<&Event>,
        envelope: Option<&RequestEnvelope>,
        deleg_outcome: Option<&DelegationEvalOutcome>,
    ) -> bool {
        if !ro_candidate
            || action != ACTION_FS_READ
            || decision != DecisionKind::Allow
            || !errors.is_empty()
            || policy.poisoned.is_some()
            || policy.ro_runtime_temporal_sensitive
            || envelope.and_then(|e| e.delegation.as_deref()).is_some()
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
        match (&self.taint, event) {
            (None, _) => true,
            (Some(tm), Some(event)) => tm.fs_read_is_label_free(action, event, envelope),
            (Some(_), None) => false,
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
        self.record_with_envelope_with_options(event, envelope, bound, true)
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
        let raw_token = envelope.and_then(|e| e.delegation.as_deref());

        // verify HMAC signature on `/v1/record` before using `task_id`
        // and enforce strict cross-field task_id consistency.
        let effective_task_id = if let Some(raw) = raw_token {
            let Some(dm) = &self.delegation else {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "delegation token presented while delegation is not enabled on this server",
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
                        "envelope.task_id '{et}' does not match delegation token task_id '{}'",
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
                        "event input.task_id '{it}' does not match delegation token task_id '{}'",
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
                .unwrap_or("default")
                .to_string();
            if tid != "default"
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

        // always unify primary verified task_id with all active caller obligations
        // regardless of whether an explicit delegation token was presented.
        let effective_task_ids = if let Some(dm) = &self.delegation {
            let active_obs = dm.active_obligation_task_ids(agent_id, verify_now_ns);
            if raw_token.is_none() && effective_task_id == "default" && !active_obs.is_empty() {
                active_obs
            } else {
                collect_effective_task_ids(&effective_task_id, &active_obs)
            }
        } else {
            vec![effective_task_id]
        };

        // independently enforce delegation task closure/revocation (even
        // when IFC taint is disabled) AND IFC task closure. Closed-task in-flight egress settlement
        // is deferred to the write-lock + single GroupShard critical section when `budget.is_some()`.
        let mut closed_err: Option<ApiError> = None;
        let mut closed_task_ids: Vec<String> = Vec::new();
        let mut push_closed = |tid: &str| {
            if tid != "default" && !closed_task_ids.iter().any(|existing| existing == tid) {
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
                if tid != "default" && dm.is_task_closed_or_revoked(tid, verify_now_ns) {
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

        if let Some(tm) = &self.taint
            && let Err(err) = tm.ensure_tasks_not_closed(effective_task_ids.as_slice())
        {
            if err.error.code != error_code::DELEGATION_REVOKED {
                return Err(err);
            }
            for tid in &effective_task_ids {
                if tid != "default" && tm.is_task_closed(tid) {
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

        let has_pending_delete_permits =
            action == ACTION_FS_DELETE && !lock(&self.admitted_requests).entries.is_empty();
        let sec_needed =
            self.delegation.is_some() || self.taint.is_some() || has_pending_delete_permits;

        // Pure Dogwood `/v1/record` or  read-lock fast path when no security metadata writes
        // are needed: commits event + optional settled egress snapshot in a single redb transaction.
        let try_read_fast = sec_needed
            && !self.options.bench_options.skip_pre_allow_taint()
            && action != ACTION_FS_DELETE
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
                // closed-task settlement NEVER runs under `security_eval_lock.read()`.
                closed_settlement.is_none()
                    && self.taint.as_ref().is_none_or(|tm| {
                        tm.record_is_noop(
                            &agent_id,
                            &action,
                            &kind,
                            &event,
                            envelope,
                            effective_task_ids.as_slice(),
                        )
                        .unwrap_or(false)
                    })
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
        // re-check poisoned flag AFTER acquiring `security_eval_lock`.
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

        // Fast idempotency check before staging taint mutations (preserves GroupHistory dedupe
        // without re-applying side effects on duplicate retries); skipped for closed-task
        // settlement so the atomic GroupShard check always enforces unconsumed reservation binding.
        if closed_settlement.is_none() && self.taint.is_some() {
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

        // verify prior `decide(Allow)` permit for `fs:delete::response`,
        // stage IFC taint changes (skipped when settling a closed task's in-flight egress response)
        // and delete-permit consumption WITHOUT mutating memory or disk, and commit them atomically
        // with the event append + settled egress reservation in a single redb transaction.
        let mut staged_taint = None;
        let mut staged_admitted_remove = None;
        let mut meta_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(3);
        if closed_settlement.is_none()
            && let Some(tm) = &self.taint
        {
            let delete_permit = if action == ACTION_FS_DELETE && kind == KIND_RESPONSE {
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
            staged_taint = tm.stage_apply_on_record_with_override(
                &agent_id,
                &action,
                &kind,
                &event,
                envelope,
                effective_task_ids.as_slice(),
                expected_delete,
                verify_now_ns,
                allow_message_declass_override,
            )?;
            if let Some(ref mut t_commit) = staged_taint {
                meta_entries.extend(t_commit.take_meta_entries());
            }
        }
        // consume any persisted matching delete permit atomically even if IFC is disabled
        // on this restart, preventing stale permits from surviving until IFC is re-enabled.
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
        // Durable transaction succeeded; publish staged IFC and delete-permit state to memory
        // after releasing GroupShard lock while still holding `security_eval_lock`.
        if let (Some(tm), Some(t_commit)) = (&self.taint, staged_taint) {
            tm.commit_staged_taint(t_commit);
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
        if let Some(tm) = &self.taint
            && tm.is_task_closed(&req.task_id)
        {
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

    /// Closes a task across enabled delegation and IFC managers atomically in a single durable
    /// metadata transaction, revoking delegation tokens and sealing task taint state.
    pub fn close_task(&self, task_id: &str) -> Result<CloseTaskResponse, ApiError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "task_id must not be empty",
            ));
        }
        if self.delegation.is_none() && self.taint.is_none() {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "neither delegation nor IFC is enabled on this server",
            ));
        }
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        let ts = now_ns().max(self.high_water());
        let resp = match (&self.delegation, &self.taint) {
            (Some(dm), Some(tm)) => {
                let mut deleg_staged = dm.stage_close_task(task_id, ts)?;
                if deleg_staged.is_none() && !tm.has_task(task_id) {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        format!("unknown delegation task '{task_id}'"),
                    ));
                }
                let mut taint_staged = tm.stage_close_task(task_id, ts)?;
                let mut meta_entries = Vec::with_capacity(4);
                if let Some((_, ref mut d_commit)) = deleg_staged {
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
                let resp = match deleg_staged {
                    Some((resp, d_commit)) => {
                        dm.commit_staged_deleg(d_commit);
                        resp
                    }
                    None => CloseTaskResponse {
                        task_id: task_id.to_string(),
                        closed: true,
                    },
                };
                if let Some(t_commit) = taint_staged {
                    tm.commit_staged_taint(t_commit);
                }
                resp
            }
            (Some(dm), None) => dm.close_task(task_id, ts)?,
            (None, Some(tm)) => {
                tm.close_task(task_id, ts)?;
                CloseTaskResponse {
                    task_id: task_id.to_string(),
                    closed: true,
                }
            }
            (None, None) => unreachable!("checked above"),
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
        let Some(tm) = &self.taint else {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                "IFC taint tracking is not enabled on this server",
            ));
        };
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        tm.advance_epoch(
            agent_id,
            req.task_id.as_deref(),
            now_ns().max(self.high_water()),
        )
    }

    /// Issues a single-use signed approval token bound to
    /// `(object_id, content_sha256, to_label, requester)`.
    pub fn issue_approval(
        &self,
        req: IssueApprovalRequest,
    ) -> Result<IssueApprovalResponse, ApiError> {
        let Some(tm) = &self.taint else {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "IFC taint tracking is not enabled on this server",
            ));
        };
        let _sec = write(&self.security_eval_lock);
        self.ensure_not_poisoned()?;
        tm.issue_approval(req, now_ns().max(self.high_water()))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_taint_transition_with_audit<T>(
        &self,
        tm: &TaintManager,
        action: &str,
        approver: &str,
        object_id: &str,
        content_sha256: &str,
        requester: &str,
        reason: &str,
        stage_fn: impl FnOnce(i64) -> Result<(T, crate::taint::StagedTaintCommit), ApiError>,
    ) -> Result<T, ApiError> {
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
        let ts_ns = self.next_ts_ns();
        let (resp, mut staged) = stage_fn(ts_ns)?;
        let meta_entries = staged.take_meta_entries();
        let req_id = format!("audit-{action}-{ts_ns}");
        let id = NodeIdentity::new(approver, DEFAULT_GROUP_ID);
        let audit_event = build_event(
            &id,
            action,
            KIND_RESPONSE,
            &req_id,
            &[
                ("object_id", Value::String(object_id.to_string())),
                ("content_sha256", Value::String(content_sha256.to_string())),
                ("requester", Value::String(requester.to_string())),
                ("approver", Value::String(approver.to_string())),
                ("reason", Value::String(reason.to_string())),
            ],
            None,
        )
        .into_builder()
        .timestamp(ts_ns)
        .build();
        let shard_arc = self.shard(DEFAULT_GROUP_ID, &policy)?;
        {
            let mut shard = lock(&shard_arc);
            self.ensure_not_poisoned()?;
            shard.submit_with_meta(&audit_event, meta_entries)?;
        }
        tm.commit_staged_taint(staged);
        Ok(resp)
    }

    /// Performs controlled, robust data-object confidentiality declassification and commits
    /// both taint metadata and the `taint:declassify::response` audit event atomically.
    pub fn declassify(
        &self,
        caller_agent: Option<&str>,
        req: DeclassifyRequest,
    ) -> Result<DeclassifyResponse, ApiError> {
        let Some(tm) = &self.taint else {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "IFC taint tracking is not enabled on this server",
            ));
        };
        let (approver, submitter) =
            resolve_taint_approver(caller_agent, req.approval_token.is_some())?;
        let audit_object_id = req.object_id.clone();
        let audit_sha256 = req.content_sha256.clone();
        let audit_requester = req.requester.clone();
        let audit_reason = req.reason.clone();
        self.commit_taint_transition_with_audit(
            tm,
            ACTION_TAINT_DECLASSIFY,
            approver,
            &audit_object_id,
            &audit_sha256,
            &audit_requester,
            &audit_reason,
            |ts_ns| tm.stage_declassify(approver, submitter, req, ts_ns),
        )
    }

    /// Performs controlled, transparent data-object integrity endorsement and commits
    /// both taint metadata and the `taint:endorse::response` audit event atomically.
    pub fn endorse(
        &self,
        caller_agent: Option<&str>,
        req: EndorseRequest,
    ) -> Result<EndorseResponse, ApiError> {
        let Some(tm) = &self.taint else {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "IFC taint tracking is not enabled on this server",
            ));
        };
        let (approver, submitter) =
            resolve_taint_approver(caller_agent, req.approval_token.is_some())?;
        let audit_object_id = req.object_id.clone();
        let audit_sha256 = req.content_sha256.clone();
        let audit_requester = req.requester.clone();
        let audit_reason = req.reason.clone();
        self.commit_taint_transition_with_audit(
            tm,
            ACTION_TAINT_ENDORSE,
            approver,
            &audit_object_id,
            &audit_sha256,
            &audit_requester,
            &audit_reason,
            |ts_ns| tm.stage_endorse(approver, submitter, req, ts_ns),
        )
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
        let Some(tm) = &self.taint else {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                "IFC taint tracking is not enabled on this server",
            ));
        };
        self.ensure_not_poisoned()?;
        let mut summary = tm.state_summary();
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
        let mut taint_by_agent: HashMap<String, (BTreeSet<String>, BTreeSet<String>, bool)> =
            HashMap::new();
        if let Some(tm) = &self.taint {
            for p in tm.state_summary().principals {
                let entry = taint_by_agent.entry(p.agent_id).or_default();
                entry.0.extend(p.label.conf);
                entry.1.extend(p.label.integ);
                entry.2 |= p.quarantined;
            }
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
            let (conf_set, integ_set, taint_q) =
                taint_by_agent.remove(&rec.agent_id).unwrap_or_default();
            let admin_q = self.quarantine.is_quarantined(&rec.agent_id);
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
            let deny_count = deny_counts.get(&rec.agent_id).copied().unwrap_or(0);

            agents.push(AgentSummary {
                agent_id: rec.agent_id,
                group_id: rec.group_id,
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
                deny_count,
            });
        }
        agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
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

    /// Issues a dynamic scoped Bearer token persisted as a SHA-256 hash in `META`.
    pub fn create_token(&self, req: CreateTokenRequest) -> Result<CreateTokenResponse, ApiError> {
        self.ensure_not_poisoned()?;
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.create_token(req, now, &self.batch_log)
    }

    /// Lists all dynamic tokens (metadata only; plaintext secrets are never stored or returned).
    pub fn list_tokens(&self) -> ListTokensResponse {
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.list_tokens(now)
    }

    /// Immediately revokes a dynamically issued token by `token_id` and persists to `META`.
    pub fn revoke_token(&self, token_id: &str) -> Result<RevokeTokenResponse, ApiError> {
        self.ensure_not_poisoned()?;
        self.dynamic_tokens.revoke_token(token_id, &self.batch_log)
    }

    /// Authenticates a Bearer token against dynamically issued tokens.
    pub(crate) fn authenticate_dynamic_token(&self, bearer_token: &str) -> DynamicTokenAuth {
        let now = now_ns().max(self.high_water());
        self.dynamic_tokens.authenticate(bearer_token, now)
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
}

fn build_audit_context(
    include_taints: bool,
    taint_outcome: Option<&TaintInspectOutcome>,
    deleg_outcome: Option<&DelegationEvalOutcome>,
    admin_quarantined: bool,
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
        let conf: Vec<String> = taint_outcome
            .map(|o| o.principal_conf.iter().cloned().collect())
            .unwrap_or_default();
        let integ: Vec<String> = taint_outcome
            .map(|o| o.principal_integ.iter().cloned().collect())
            .unwrap_or_default();
        let flow_ok = taint_outcome.is_none_or(|o| o.flow_ok);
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
            conf,
            integ,
            flow_ok,
            risk,
        })
    } else {
        None
    };
    AuditDecisionContext { delegation, taints }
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
    taint_outcome: Option<&TaintInspectOutcome>,
    deleg_outcome: Option<&DelegationEvalOutcome>,
) -> Event {
    if !attach_dbox {
        return event;
    }
    let empty_tags = BTreeSet::new();
    let principal_conf = taint_outcome.map_or(&empty_tags, |o| &o.principal_conf);
    let principal_integ = taint_outcome.map_or(&empty_tags, |o| &o.principal_integ);
    let res_conf = taint_outcome.and_then(|o| o.resource_conf.as_ref());
    let flow_ok = taint_outcome.is_none_or(|o| o.flow_ok);
    let taint_risk: u32 = match taint_outcome {
        Some(o) if o.quarantined => 100,
        Some(o) if !o.principal_integ.is_empty() => 2,
        _ => 0,
    };
    let combined_risk = deleg_outcome.map_or(0, |o| o.risk).max(taint_risk);
    let dbox_val = build_dbox_context_value(
        deleg_outcome.and_then(|o| o.delegation_ctx.as_ref()),
        principal_conf,
        principal_integ,
        res_conf,
        i64::from(combined_risk),
        flow_ok,
    );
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
                id: "ifc_flow_control".into(),
                revision: "builtin".into(),
            });
            let msg = if taint_outcome.is_some_and(|o| o.quarantined) {
                "task exceeded max_task_ttl and is quarantined"
            } else {
                "principal taint label is not cleared for target sink"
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
    a.resource_conf = match (a.resource_conf, b.resource_conf) {
        (Some(mut lhs), Some(rhs)) => {
            lhs.extend(rhs);
            Some(lhs)
        }
        (Some(lhs), None) => Some(lhs),
        (None, Some(rhs)) => Some(rhs),
        (None, None) => None,
    };
    a.flow_ok = a.flow_ok && b.flow_ok;
    a.quarantined = a.quarantined || b.quarantined;
    a.taint_version = a.taint_version.max(b.taint_version);
    a.newly_quarantined_agents
        .extend(b.newly_quarantined_agents);
    a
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
        "declassification/endorsement without approval_token requires a scoped agent identity",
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

/// Scans Dogwood `source` outside comments and string literals for temporal keywords.
fn source_mentions_temporal_keyword(source: &str) -> bool {
    const KEYWORDS: [&str; 6] = ["temporal", "formerly", "within", "previous", "since", "tp"];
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
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| KEYWORDS.contains(&tok))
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
        config.retention.retention_ns = 0;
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

    const DELEGATION_AND_IFC_EXAMPLE: &str =
        include_str!("../../../examples/delegation_and_ifc.dw");
    const IFC_CONFIG_EXAMPLE: &str = include_str!("../../../examples/ifc_config.toml");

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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE)
            .expect("examples/ifc_config.toml must parse and validate");
        assert_eq!(ifc_cfg.sources.len(), 3);
        assert_eq!(ifc_cfg.sinks.len(), 4);
        assert_eq!(ifc_cfg.peers.len(), 2);
        assert_eq!(ifc_cfg.peers[0].host, "agent-b.internal");
        assert_eq!(ifc_cfg.peers[0].port, Some(8443));
        assert_eq!(ifc_cfg.declassifiers.len(), 2);
        assert_eq!(ifc_cfg.declassifiers[0].from_conf, vec!["secret:env:*"]);
        assert_eq!(ifc_cfg.declassifiers[0].to_conf, vec!["public"]);
        assert_eq!(ifc_cfg.typed_channels.len(), 1);
        assert_eq!(ifc_cfg.typed_channels[0].max_enum_size, 3);

        let deleg_cfg = DelegationConfig::with_key("k1", b"example-hmac-key-0123456789".to_vec())
            .with_non_ambient("redactor");
        let service = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg_cfg),
                ifc: Some(ifc_cfg),
                approval_key: None,
            },
        )
        .expect("open PDP with example delegation_and_ifc.dw and ifc_config.toml");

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
            delegation: Some(root.token.clone()),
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
                    delegation: Some(child_tok),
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
                ifc: Some(IfcConfig::default()),
                approval_key: None,
            },
        )
        .expect("open service");

        // 1. Self-reported context.dbox must fail with 400 SELF_REPORTED_CONTEXT_FORBIDDEN.
        let empty = BTreeSet::new();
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
        .request_context_field(
            "dbox",
            build_dbox_context_value(None, &empty, &empty, None, 0, true),
        )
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
        .request_context_field(
            "dbox",
            build_dbox_context_value(None, &empty, &empty, None, 0, true),
        )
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        let deleg_cfg = DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec())
            .with_non_ambient("redactor");

        let mut pdp_cfg = PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            egress_budget: Some(EgressBudgetConfig::new(100, 60)),
            ..PdpConfig::default()
        };
        let sec_cfg = SecurityConfig {
            delegation: Some(deleg_cfg),
            ifc: Some(ifc_cfg),
            approval_key: Some(b"approval-secret-key".to_vec()),
        };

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
            delegation: Some(root.token.clone()),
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
                object_id: "msg-1".to_string(),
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
                    content_sha256: "deadbeef".to_string(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "human approved".to_string(),
                    approval_token: Some(approval.approval_token),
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
        assert_eq!(audit_events.events.len(), 1);
        assert_eq!(audit_events.events[0].kind, KIND_RESPONSE);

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

        pdp_cfg.egress_budget = None;
        pdp_cfg.retention.retention_ns = 0;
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        let deleg_cfg = DelegationConfig::with_key("k1", b"audit-test-key-0123456789".to_vec())
            .with_non_ambient("redactor");
        PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                egress_budget: egress,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(deleg_cfg),
                ifc: Some(ifc_cfg),
                approval_key: Some(b"audit-approval-secret-key".to_vec()),
            },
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
                    delegation: Some(root1.token.clone()),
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
                    delegation: Some(root1.token.clone()),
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
                    delegation: Some(format!("{}tamper", root1.token)),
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
                    delegation: Some(root1.token),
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
                    delegation: Some(root.token.clone()),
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
                    delegation: Some(root.token.clone()),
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
                    delegation: Some(root.token),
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
        let mut ifc_short = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
        ifc_short.max_task_ttl_secs = 60;
        let svc_ttl = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key(
                    "k1",
                    b"ttl-mirror-key-0123456789".to_vec(),
                )),
                ifc: Some(ifc_short),
                approval_key: None,
            },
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
            delegation: Some(root_ttl.token.clone()),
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
                    delegation: Some(fresh_root.token),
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
                object_id: "msg-holder".to_string(),
                content_sha256: sha.clone(),
                to_label: dbox_proto::TaintLabel::from_tags(["public"], Vec::<&str>::new()),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let redeemed = service
            .declassify(
                Some("agent-a"),
                DeclassifyRequest {
                    object_id: "msg-holder".to_string(),
                    content_sha256: sha,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::from_tags(["public"], Vec::<&str>::new()),
                    requester: "agent-a".to_string(),
                    reason: "admin approved".to_string(),
                    approval_token: Some(appr.approval_token),
                },
            )
            .expect("clean object holder redeeming admin approval_token must succeed");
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
        // `approval_token` MUST fail with 403 DECLASSIFY_FORBIDDEN!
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
                object_id: "msg-holder-2".to_string(),
                content_sha256: sha2.clone(),
                to_label: dbox_proto::TaintLabel::from_tags(["public"], Vec::<&str>::new()),
                requester: Some("agent-clean".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err_sub_defect = service
            .declassify(
                Some("agent-sub"),
                DeclassifyRequest {
                    object_id: "msg-holder-2".to_string(),
                    content_sha256: sha2,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::from_tags(["public"], Vec::<&str>::new()),
                    requester: "agent-clean".to_string(),
                    reason: "submitter tainted".to_string(),
                    approval_token: Some(appr2.approval_token),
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
        let mut ifc_cap = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
        ifc_cap.max_objects = 1;
        let svc_cap = PdpService::open_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                egress_budget: Some(EgressBudgetConfig::new(100, 60)),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                ifc: Some(ifc_cap),
                approval_key: None,
            },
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
            let mut ifc = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
            ifc.max_objects = max_objects;
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    egress_budget: Some(EgressBudgetConfig::new(100, 60)),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    ifc: Some(ifc),
                    approval_key: None,
                },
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
                ifc: Some(parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap()),
                approval_key: None,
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
                    ifc: Some(parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap()),
                    approval_key: None,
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
                ifc: Some(parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap()),
                approval_key: None,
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
                .as_ref()
                .unwrap()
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
                    .as_ref()
                    .unwrap()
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
                .as_ref()
                .unwrap()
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
                object_id: "o".to_string(),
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
                    content_sha256: "00".to_string(),
                    from_label: dbox_proto::TaintLabel::empty(),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "a".to_string(),
                    reason: "r".to_string(),
                    approval_token: None,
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
                    content_sha256: "00".to_string(),
                    remove_defects: vec!["untrusted:*".to_string()],
                    requester: "a".to_string(),
                    reason: "r".to_string(),
                    approval_token: None,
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
            let mut ifc = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
            ifc.max_task_ttl_secs = 60;
            let deleg = DelegationConfig::with_key("k1", b"a06-key-0123456789".to_vec());
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(path.to_path_buf()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(deleg),
                    ifc: Some(ifc),
                    approval_key: None,
                },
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
                        delegation: Some(root.token.clone()),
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
                    .as_ref()
                    .unwrap()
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
                    .as_ref()
                    .unwrap()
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
                    delegation: Some(root_q.token.clone()),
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
                        delegation: Some(root_q.token.clone()),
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
                        delegation: Some(root_q.token),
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
                .as_ref()
                .unwrap()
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
                    delegation: Some(child_tok),
                    ..Default::default()
                },
            ))
            .unwrap_err();
        assert_eq!(err_multi.error.code, error_code::DELEGATION_INVALID);
    }

    #[test]
    fn parse_ifc_config_toml_supports_ipv6_shorthand_and_rejects_malformed() {
        let cfg = parse_ifc_config_toml(
            r#"
[[peers]]
host = "[::1]:443"
agent_id = "peer-v6-port"

[[peers]]
host = "::1"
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
        assert_eq!(cfg.peers.len(), 4);
        assert_eq!(cfg.peers[0].host, "::1");
        assert_eq!(cfg.peers[0].port, Some(443));
        assert_eq!(cfg.peers[1].host, "::1");
        assert_eq!(cfg.peers[1].port, None);
        assert_eq!(cfg.peers[2].host, "2001:db8::1");
        assert_eq!(cfg.peers[2].port, Some(8443));
        assert_eq!(cfg.peers[3].host, "agent-b.internal");
        assert_eq!(cfg.peers[3].port, Some(8080));

        // Verify malformed peer hosts fail closed.
        for bad in [
            "[[peers]]\nhost = \"[::1:443\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"api.internal:0\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"api.internal:99999\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"a:b:c\"\nagent_id = \"p\"",
            "[[peers]]\nhost = \"[::1]:443\"\nport = 443\nagent_id = \"p\"",
        ] {
            assert!(
                parse_ifc_config_toml(bad).is_err(),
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
            delegation: Some(t1.token.clone()),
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
            delegation: Some(t2.token),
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
        let mut ifc = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
        ifc.typed_channels.push(dbox_proto::TypedChannelRule {
            name: "status-2bit-pdp".to_string(),
            max_enum_size: 4,
            max_bits: 2.0,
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
                ifc: Some(ifc),
                approval_key: None,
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
                delegation: Some(t1.token.clone()),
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
                delegation: Some(t1.token.clone()),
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
                    delegation: Some(t1.token),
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
                    ifc: Some(parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap()),
                    approval_key: None,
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
                .as_ref()
                .unwrap()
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
                .as_ref()
                .unwrap()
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
                .as_ref()
                .unwrap()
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
                    .as_ref()
                    .unwrap()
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
                    .as_ref()
                    .unwrap()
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
                .as_ref()
                .unwrap()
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
                    .as_ref()
                    .unwrap()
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
                    ifc: Some(parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap()),
                    approval_key: None,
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                ifc: Some(ifc_cfg),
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
                    delegation: Some(denied_child),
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
                    delegation: Some(ok_child),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");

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
                    ifc: Some(ifc_cfg.clone()),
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
                        delegation: Some(root.token),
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
                        delegation: Some(child),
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
                    content_sha256: "deadbeef".to_string(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "try".to_string(),
                    approval_token: None,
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let mut ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        ifc_cfg.max_objects = 2_000;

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
                    ifc: Some(ifc_cfg.clone()),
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
        let mut ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        ifc_cfg.sinks.insert(
            0,
            dbox_proto::SinkRule {
                match_spec: "http:request:host=kv.internal".to_string(),
                clear: vec!["*".to_string()],
                tol: vec!["*".to_string()],
            },
        );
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
                    ifc: Some(ifc_cfg.clone()),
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
                    object_id: "~/proj/plain.txt".to_string(),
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
                    content_sha256: file_sha.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-clean".to_string(),
                    reason: "snapshot-check".to_string(),
                    approval_token: Some(approval.approval_token),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                        ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                ifc: Some(ifc_cfg),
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
                object_id: "obj-f01".to_string(),
                content_sha256: sha.clone(),
                to_label: dbox_proto::TaintLabel::from_tags(["public"], std::iter::empty::<&str>()),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        let err = svc
            .declassify(
                None,
                DeclassifyRequest {
                    object_id: "obj-f01".to_string(),
                    content_sha256: sha.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: dbox_proto::TaintLabel::from_tags(
                        ["public"],
                        std::iter::empty::<&str>(),
                    ),
                    requester: "agent-a".to_string(),
                    reason: "test atomicity".to_string(),
                    approval_token: Some(appr.approval_token),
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
            delegation: Some(root.token.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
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
                    ifc: Some(ifc_cfg),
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
                ifc: None,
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
                    ifc: None,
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
                        delegation: Some(root.token.clone()),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).unwrap();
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
                    ifc: Some(ifc_cfg.clone()),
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
            delegation: Some(tok_ttl.token.clone()),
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
            delegation: Some(tok_t2.token.clone()),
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
            delegation: Some(tok_t1.token.clone()),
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
            delegation: Some(tok_t3.token.clone()),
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
                        ifc: None,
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

        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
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
                    ifc: Some(ifc_cfg.clone()),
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
                    content_sha256: dbox_proto::sha256_hex(b"redacted"),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-b".to_string(),
                    reason: "try-t4".to_string(),
                    approval_token: None,
                },
            )
            .expect_err("B2d-T4 must reject declassify");
        assert_eq!(decl_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 4. B2d-prec (`disable_precision_escapes_only`): keeps T4 declassify (and lets
        // declassified empty-label objects pass `flow_ok(&[], &[])`), while disabling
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
        // object stays clean and passes outbound `flow_ok(&[], &[])`!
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
                object_id: "~/proj/summary.txt".to_string(),
                content_sha256: report_sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-c".to_string()),
                ttl_secs: 60,
            })
            .expect("issue approval");
        svc_prec
            .declassify(
                Some("redactor"),
                dbox_proto::DeclassifyRequest {
                    object_id: "~/proj/summary.txt".to_string(),
                    content_sha256: report_sha,
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env"],
                        Vec::<&str>::new(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-c".to_string(),
                    reason: "t4-summary".to_string(),
                    approval_token: Some(appr.approval_token),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        let sec = PdpService::open_with_security(
            PdpConfig {
                db_path: None,
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                ifc: Some(ifc_cfg),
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
        let ifc_cfg = parse_ifc_config_toml(IFC_CONFIG_EXAMPLE).expect("parse example ifc");
        let svc = PdpService::open_with_security(
            PdpConfig {
                db_path: None,
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                ifc: Some(ifc_cfg),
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
    !context.dbox.flow_ok
};
"#;

        for taint_enabled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let ifc_config = taint_enabled.then(|| dbox_proto::IfcConfig {
                sources: vec![dbox_proto::SourceRule {
                    match_spec: "fs:read:path=/workspace/secret.env".to_string(),
                    conf: vec!["secret:env".to_string()],
                    integ: vec![],
                    meta_conf: vec![],
                }],
                sinks: vec![dbox_proto::SinkRule {
                    match_spec: "http:request:host=evil.example".to_string(),
                    clear: vec!["public".to_string()],
                    tol: vec![],
                }],
                ..dbox_proto::IfcConfig::default()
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
                    ifc: ifc_config,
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
}
