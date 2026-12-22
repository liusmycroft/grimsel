//! Cross-agent Information Flow Control (IFC) taint state machine, pre-propagation engine,
//! durable metadata persistence, and robust declassification / transparent endorsement.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_SHELL_SPAWN,
    ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE, ACTION_WEBSOCKET_CONNECT, AdvanceEpochResponse,
    AgentRestriction, AgentRestrictionSource, ApiError, DEFAULT_TASK_ID, DeclassifyRequest,
    EndorseRequest, Event, EventClassification, FileCompletionRecord, FileObjectMeta,
    FileReviewStatus, IssueApprovalRequest, IssueApprovalResponse, KIND_ERROR, KIND_RESPONSE,
    PrincipalTaintSummary, ReleaseAuditItem, RequestEnvelope, RuntimeControlsConfig, StoreOp,
    TaintAlert, TaintLabel, TaintStateResponse, Value, WorldClassifier, error_code,
    extract_entity_id, extract_namespaced_mcp_action, normalize_host, normalize_lexical_path,
    normalize_url_path, random_nonce_hex, tag_matches,
};
use ring::hmac::{HMAC_SHA256, Key, sign, verify};
use serde::{Deserialize, Serialize};

use crate::NANOS_PER_SEC;
use crate::engine::{BatchLog, RecoveredTaintState};
use crate::pdp::{ObjectSnapshot, SecurityBenchOptions, SecuritySnapshot};
use crate::schema::DboxTransitionCtx;
use crate::world::RegistryStore;

/// Legacy monolithic durable log metadata key storing serialized IFC taint state.
pub(crate) const META_TAINT_STATE: &str = "dbox.taint.state";
/// Sharded durable log metadata key storing lightweight non-object IFC core state.
pub(crate) const META_TAINT_CORE: &str = "dbox.taint.core";
/// Durable log metadata key prefix for sharded IFC object/path/principal buckets.
pub(crate) const META_TAINT_BUCKET_PREFIX: &str = "dbox.taint.bucket.";
/// Sharded durable log metadata key storing the bounded IFC declassification/endorsement audit trail.
pub(crate) const META_TAINT_AUDIT: &str = "dbox.taint.audit";
/// Sharded durable log metadata key storing bounded IFC alerts.
pub(crate) const META_TAINT_ALERTS: &str = "dbox.taint.alerts";
/// Sharded durable log metadata key storing the 8-byte big-endian monotonic object version counter.
pub(crate) const META_TAINT_SEQ: &str = "dbox.taint.seq";
/// Fixed number of deterministic FNV-1a object/path/principal shards (`dbox.taint.bucket.00..63`).
pub(crate) const TAINT_BUCKET_COUNT: usize = 64;

const TAINT_STATE_VERSION: u8 = 1;
const APPROVAL_DOMAIN_TAG_V2: &[u8] = b"grimsel-release-approval-v2";
const APPROVAL_DOMAIN_TAG_LEGACY_V1: &[u8] = b"dbox-approval-v1";
const META_TAG_PREFIX: &str = "meta:";
const HMAC_LEN: usize = 32;
const MAX_AUDIT_TRAIL_LEN: usize = 10_000;
const MAX_ALERTS_LEN: usize = 2_048;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

/// Returns the durable metadata key for object/path shard `idx` (`0..64`).
pub(crate) fn taint_bucket_key(idx: usize) -> String {
    debug_assert!(idx < TAINT_BUCKET_COUNT);
    format!("{META_TAINT_BUCKET_PREFIX}{idx:02}")
}

/// Parses a `dbox.taint.bucket.NN` metadata key, accepting strictly two ASCII digits `< 64`.
pub(crate) fn parse_taint_bucket_key(key: &str) -> Option<usize> {
    let suffix = key.strip_prefix(META_TAINT_BUCKET_PREFIX)?;
    if suffix.len() != 2 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = suffix.parse::<usize>().ok()?;
    (idx < TAINT_BUCKET_COUNT).then_some(idx)
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn bucket_idx_str(s: &str) -> usize {
    (fnv1a_update(FNV1A_OFFSET_BASIS, s.as_bytes()) as usize) & (TAINT_BUCKET_COUNT - 1)
}

fn bucket_idx_object_key(key: &ObjectKey) -> usize {
    match key {
        ObjectKey::Path(p) => bucket_idx_str(p),
        ObjectKey::Message(sha) => bucket_idx_str(sha),
        ObjectKey::Inode { dev, inode, r#gen } => {
            let mut h = fnv1a_update(FNV1A_OFFSET_BASIS, &[1]);
            h = fnv1a_update(h, &dev.to_be_bytes());
            h = fnv1a_update(h, &inode.to_be_bytes());
            h = fnv1a_update(h, &r#gen.to_be_bytes());
            (h as usize) & (TAINT_BUCKET_COUNT - 1)
        }
        ObjectKey::External { host, path } => {
            let mut h = fnv1a_update(FNV1A_OFFSET_BASIS, &[4]);
            h = fnv1a_update(h, host.as_bytes());
            h = fnv1a_update(h, &[0]);
            h = fnv1a_update(h, path.as_bytes());
            (h as usize) & (TAINT_BUCKET_COUNT - 1)
        }
        ObjectKey::Mount(m) => bucket_idx_str(m),
    }
}

fn default_bucket_count() -> u16 {
    TAINT_BUCKET_COUNT as u16
}

/// Accepts either a single task ID (`&str` / `&String`) or a slice of task IDs (`&[String]` /
/// `&[&str]`) for multi-obligation IFC taint propagation.
pub(crate) trait TaskIdsArg {
    fn into_normalized_task_ids(self) -> Vec<String>;
}

impl TaskIdsArg for &str {
    fn into_normalized_task_ids(self) -> Vec<String> {
        vec![normalize_task_id(self)]
    }
}

impl TaskIdsArg for &&str {
    fn into_normalized_task_ids(self) -> Vec<String> {
        vec![normalize_task_id(self)]
    }
}

impl TaskIdsArg for &String {
    fn into_normalized_task_ids(self) -> Vec<String> {
        vec![normalize_task_id(self)]
    }
}

impl TaskIdsArg for &[String] {
    fn into_normalized_task_ids(self) -> Vec<String> {
        normalize_task_id_list(self.iter().map(String::as_str))
    }
}

impl TaskIdsArg for &[&str] {
    fn into_normalized_task_ids(self) -> Vec<String> {
        normalize_task_id_list(self.iter().copied())
    }
}

#[derive(Debug, Clone)]
enum StagedSizeUpdate {
    Ephemeral,
    Monolithic(u64),
    Sharded {
        core: Option<u64>,
        audit: Option<u64>,
        alerts: Option<u64>,
        seq: Option<u64>,
        buckets: Vec<(usize, u64)>,
        cleared_full_sync: bool,
    },
}

/// Staged IFC taint metadata mutation awaiting atomic durable commit before in-memory publication.
pub(crate) struct StagedTaintCommit {
    state: TaintState,
    meta_entries: Option<Vec<(String, Vec<u8>)>>,
    size_update: StagedSizeUpdate,
    written_bytes: u64,
}

impl StagedTaintCommit {
    /// Takes all dirty `(meta_key, serialized_bytes)` entries for inclusion in an atomic
    /// [`BatchLog::set_meta_batch`] or [`BatchLog::append_with_meta`] commit.
    pub(crate) fn take_meta_entries(&mut self) -> Vec<(String, Vec<u8>)> {
        self.meta_entries
            .take()
            .expect("staged taint metadata entries already consumed")
    }

    /// Snapshots the currently tracked `(encoded_object_key, version)` for `normalized_path`
    /// in the staged state.
    pub(crate) fn snapshot_fs_path_object(&self, normalized_path: &str) -> Option<(String, u64)> {
        self.state.snapshot_fs_path_object(normalized_path)
    }

    /// Returns `(canonical_object_ref, object_version, effective_label)` for a completed
    /// filesystem write/move from the staged post-record state.
    pub(crate) fn fs_completion_object_info(
        &self,
        classifier: &WorldClassifier,
        normalized_path: &str,
        file_meta: Option<FileObjectMeta>,
        file_content_sha256: Option<&str>,
    ) -> (String, u64, TaintLabel) {
        fs_object_completion_info_from_state(
            &self.state,
            classifier,
            normalized_path,
            file_meta,
            file_content_sha256,
        )
    }
}

/// Read-only IFC inspection computed before Cedar policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaintInspectOutcome {
    /// Principal confidentiality tags (`context.dbox.conf`).
    pub(crate) principal_conf: BTreeSet<String>,
    /// Principal integrity defect tags (`context.dbox.integ`).
    pub(crate) principal_integ: BTreeSet<String>,
    /// Outbound payload confidentiality tags (`context.dbox.payload_conf`).
    pub(crate) payload_conf: BTreeSet<String>,
    /// Outbound payload integrity defect tags (`context.dbox.payload_integ`).
    pub(crate) payload_integ: BTreeSet<String>,
    /// Target resource object confidentiality tags (`context.dbox.res_conf`), when applicable.
    pub(crate) resource_conf: Option<BTreeSet<String>>,
    /// Target resource object integrity defect tags (`context.dbox.res_integ`), when applicable.
    pub(crate) resource_integ: Option<BTreeSet<String>>,
    /// Current taint state version observed for this principal.
    pub(crate) taint_version: u64,
    /// Whether any active task associated with this principal exceeded `max_task_ttl` and is quarantined.
    pub(crate) quarantined: bool,
    /// Agents belonging to tasks that newly transitioned into TTL quarantine during this inspection.
    pub(crate) newly_quarantined_agents: Vec<String>,
}

/// Read-only upstream IFC snapshot used to inject `context.dbox` into stateless `Cedar_nt` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpstreamTaintSnapshot {
    pub(crate) principal_conf: BTreeSet<String>,
    pub(crate) principal_integ: BTreeSet<String>,
    pub(crate) payload_conf: BTreeSet<String>,
    pub(crate) payload_integ: BTreeSet<String>,
    pub(crate) resource_conf: Option<BTreeSet<String>>,
    pub(crate) resource_integ: Option<BTreeSet<String>>,
    pub(crate) quarantined: bool,
}

#[derive(Debug, Clone)]
struct TaskEndorseTarget {
    task_id: String,
    principal_versions: BTreeMap<PrincipalKey, u64>,
    expected_task_revision: u64,
}

/// Step-1 prepared state for internal PDP evaluation of `taint:declassify` / `taint:endorse`.
#[derive(Debug, Clone)]
pub(crate) struct PreparedTransition {
    pub(crate) action: String,
    pub(crate) workspace_id: String,
    pub(crate) raw_object_id: String,
    pub(crate) canonical_object_ref: String,
    resolved_key: Option<ObjectKey>,
    task_endorse_target: Option<TaskEndorseTarget>,
    pub(crate) path_hints: Vec<String>,
    pub(crate) expected_version: Option<u64>,
    pub(crate) content_sha256: String,
    pub(crate) from_label: TaintLabel,
    pub(crate) to_label: TaintLabel,
    pub(crate) pre_send_source_label: Option<TaintLabel>,
    pub(crate) approver: String,
    pub(crate) submitter: Option<String>,
    pub(crate) requester: String,
    pub(crate) reason: String,
    pub(crate) provenance: BTreeSet<String>,
    pub(crate) consumed_nonce: Option<(String, i64)>,
    pub(crate) principal_conf: BTreeSet<String>,
    pub(crate) principal_integ: BTreeSet<String>,
    pub(crate) transition_ctx: DboxTransitionCtx,
}

/// Result returned by Step-3/4 [`TaintManager::stage_commit_transition`].
#[derive(Debug, Clone)]
pub(crate) struct TransitionCommitResult {
    pub(crate) object_id: String,
    pub(crate) object_ref: String,
    pub(crate) version: u64,
    pub(crate) label: TaintLabel,
    pub(crate) path_hints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct PrincipalKey {
    agent_id: String,
    task_id: String,
    epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[allow(dead_code)]
enum ObjectKey {
    Inode { dev: u64, inode: u64, r#gen: u64 },
    Path(String),
    Message(String),
    External { host: String, path: String },
    Mount(String),
}

impl From<FileObjectMeta> for ObjectKey {
    fn from(meta: FileObjectMeta) -> Self {
        Self::Inode {
            dev: meta.dev,
            inode: meta.inode,
            r#gen: meta.r#gen,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct TypedChannelKey {
    agent_id: String,
    epoch: u64,
    channel: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VersionedLabel {
    label: TaintLabel,
    version: u64,
    #[allow(dead_code)]
    updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObjectRecord {
    label: TaintLabel,
    version: u64,
    #[allow(dead_code)]
    updated_ns: i64,
    #[serde(default)]
    provenance: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_sha256: Option<String>,
    #[serde(default)]
    explicitly_declassified: bool,
    /// Authoritative pre-send source label bound to an untracked `ObjectKey::Message(...)`
    /// record on `taint:declassify`, persisted alongside `provenance` for restart/replay auditing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pre_send_source_label: Option<TaintLabel>,
}

/// Backward-compatible wire wrapper for persisted alerts so legacy string-only entries
/// recover losslessly alongside structured [`TaintAlert`] records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum PersistedAlertEntry {
    Structured(TaintAlert),
    Legacy(String),
}

impl From<PersistedAlertEntry> for TaintAlert {
    fn from(entry: PersistedAlertEntry) -> Self {
        match entry {
            PersistedAlertEntry::Structured(alert) => alert,
            PersistedAlertEntry::Legacy(message) => TaintAlert::legacy(message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingMove {
    label: TaintLabel,
    #[serde(default)]
    provenance: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    src_key: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    src_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    src_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dst_path: Option<String>,
    #[allow(dead_code)]
    updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
struct AuditRecord {
    action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    workspace_id: String,
    object_id: String,
    content_sha256: String,
    from: TaintLabel,
    to: TaintLabel,
    approver: String,
    requester: String,
    reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    model_hash: String,
    ts_ns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TransitionOverrideCoverage {
    #[serde(default)]
    removed_conf: BTreeSet<String>,
    #[serde(default)]
    removed_integ: BTreeSet<String>,
}

mod btreemap_entries {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S, K, V>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Serialize,
        V: Serialize,
    {
        let entries: Vec<(&K, &V)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        let entries = Vec::<(K, V)>::deserialize(deserializer)?;
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            if map.insert(k, v).is_some() {
                return Err(serde::de::Error::custom(
                    "duplicate key in persisted taint map",
                ));
            }
        }
        Ok(map)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaintPersistedState {
    #[serde(default, with = "btreemap_entries")]
    principals: BTreeMap<PrincipalKey, VersionedLabel>,
    #[serde(default)]
    agent_epochs: BTreeMap<String, u64>,
    #[serde(default, with = "btreemap_entries")]
    principal_union_versions: BTreeMap<(String, u64), u64>,
    #[serde(default, with = "btreemap_entries")]
    objects: BTreeMap<ObjectKey, ObjectRecord>,
    #[serde(default)]
    next_object_version: u64,
    #[serde(default, with = "btreemap_entries")]
    declassified_hashes: BTreeMap<ObjectKey, (String, TaintLabel)>,
    #[serde(
        default,
        with = "btreemap_entries",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    declassified_coverage: BTreeMap<ObjectKey, (String, TransitionOverrideCoverage)>,
    #[serde(default)]
    path_index: BTreeMap<String, ObjectKey>,
    #[serde(default)]
    object_index: BTreeMap<String, ObjectKey>,
    #[serde(default)]
    pending_moves: BTreeMap<String, PendingMove>,
    #[serde(default, with = "btreemap_entries")]
    typed_channel_bits: BTreeMap<TypedChannelKey, f64>,
    #[serde(default)]
    task_opened_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_parents: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    closed_tasks: BTreeMap<String, i64>,
    #[serde(default)]
    quarantined_tasks: BTreeSet<String>,
    #[serde(default)]
    consumed_nonces: BTreeMap<String, i64>,
    #[serde(default)]
    alerts: Vec<PersistedAlertEntry>,
    #[serde(default)]
    audit_trail: Vec<AuditRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaintCoreState {
    #[serde(default = "default_bucket_count")]
    bucket_count: u16,
    nonempty_buckets: u64,
    #[serde(default)]
    agent_epochs: BTreeMap<String, u64>,
    #[serde(default)]
    mount_objects: BTreeMap<String, ObjectRecord>,
    #[serde(default)]
    pending_moves: BTreeMap<String, PendingMove>,
    #[serde(default, with = "btreemap_entries")]
    typed_channel_bits: BTreeMap<TypedChannelKey, f64>,
    #[serde(default)]
    task_opened_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_parents: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    task_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    closed_tasks: BTreeMap<String, i64>,
    #[serde(default)]
    quarantined_tasks: BTreeSet<String>,
    #[serde(default)]
    consumed_nonces: BTreeMap<String, i64>,
}

/// Deserialization wire representation for `dbox.taint.core`, accepting both compact  cores
/// and legacy v1 sharded cores that embedded `principals`, `next_object_version`, `alerts`, or
/// `audit_trail` inside `dbox.taint.core`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaintCoreWire {
    #[serde(default = "default_bucket_count")]
    bucket_count: u16,
    nonempty_buckets: u64,
    #[serde(default, with = "btreemap_entries")]
    principals: BTreeMap<PrincipalKey, VersionedLabel>,
    #[serde(default)]
    agent_epochs: BTreeMap<String, u64>,
    #[serde(default, with = "btreemap_entries")]
    principal_union_versions: BTreeMap<(String, u64), u64>,
    #[serde(default)]
    next_object_version: u64,
    #[serde(default)]
    mount_objects: BTreeMap<String, ObjectRecord>,
    #[serde(default)]
    pending_moves: BTreeMap<String, PendingMove>,
    #[serde(default, with = "btreemap_entries")]
    typed_channel_bits: BTreeMap<TypedChannelKey, f64>,
    #[serde(default)]
    task_opened_ns: BTreeMap<String, i64>,
    #[serde(default)]
    task_parents: BTreeMap<String, String>,
    #[serde(default)]
    task_workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    task_revisions: BTreeMap<String, u64>,
    #[serde(default)]
    closed_tasks: BTreeMap<String, i64>,
    #[serde(default)]
    quarantined_tasks: BTreeSet<String>,
    #[serde(default)]
    consumed_nonces: BTreeMap<String, i64>,
    #[serde(default)]
    alerts: Vec<PersistedAlertEntry>,
    #[serde(default)]
    audit_trail: Vec<AuditRecord>,
}

impl Default for TaintCoreState {
    fn default() -> Self {
        Self {
            bucket_count: TAINT_BUCKET_COUNT as u16,
            nonempty_buckets: 0,
            agent_epochs: BTreeMap::new(),
            mount_objects: BTreeMap::new(),
            pending_moves: BTreeMap::new(),
            typed_channel_bits: BTreeMap::new(),
            task_opened_ns: BTreeMap::new(),
            task_parents: BTreeMap::new(),
            task_workspaces: BTreeMap::new(),
            task_revisions: BTreeMap::new(),
            closed_tasks: BTreeMap::new(),
            quarantined_tasks: BTreeSet::new(),
            consumed_nonces: BTreeMap::new(),
        }
    }
}

impl TaintCoreState {
    fn is_empty(&self) -> bool {
        self.nonempty_buckets == 0
            && self.agent_epochs.is_empty()
            && self.mount_objects.is_empty()
            && self.pending_moves.is_empty()
            && self.typed_channel_bits.is_empty()
            && self.task_opened_ns.is_empty()
            && self.task_parents.is_empty()
            && self.task_workspaces.is_empty()
            && self.task_revisions.is_empty()
            && self.closed_tasks.is_empty()
            && self.quarantined_tasks.is_empty()
            && self.consumed_nonces.is_empty()
    }

    fn is_reclaimable_closed(&self, task_id: &str, now_ns: i64, max_task_ttl_secs: u64) -> bool {
        let max_ttl_ns = i128::from(max_task_ttl_secs).saturating_mul(i128::from(NANOS_PER_SEC));
        task_id != DEFAULT_TASK_ID
            && !self.quarantined_tasks.contains(task_id)
            && self
                .closed_tasks
                .get(task_id)
                .is_some_and(|&closed_ns| i128::from(now_ns) - i128::from(closed_ns) > max_ttl_ns)
    }

    fn has_prunable_core(&self, now_ns: i64, max_task_ttl_secs: u64) -> bool {
        if self.consumed_nonces.values().any(|exp| *exp <= now_ns) {
            return true;
        }
        let max_ttl_ns = i128::from(max_task_ttl_secs).saturating_mul(i128::from(NANOS_PER_SEC));
        if self
            .pending_moves
            .values()
            .any(|pm| i128::from(now_ns) - i128::from(pm.updated_ns) > max_ttl_ns)
        {
            return true;
        }
        self.task_opened_ns
            .keys()
            .any(|tid| self.is_reclaimable_closed(tid, now_ns, max_task_ttl_secs))
    }

    fn prune_core_bounded(&mut self, now_ns: i64, max_task_ttl_secs: u64) {
        self.consumed_nonces.retain(|_, exp| *exp > now_ns);
        let max_ttl_ns = i128::from(max_task_ttl_secs).saturating_mul(i128::from(NANOS_PER_SEC));
        self.pending_moves
            .retain(|_, pm| i128::from(now_ns) - i128::from(pm.updated_ns) <= max_ttl_ns);
        // Safely reclaim historical task_opened_ns for non-quarantined closed tasks past
        // max_task_ttl while keeping `closed_tasks` intact for  rejection.
        let closed_tasks = &self.closed_tasks;
        let quarantined_tasks = &self.quarantined_tasks;
        self.task_opened_ns.retain(|tid, _| {
            !(tid != DEFAULT_TASK_ID
                && !quarantined_tasks.contains(tid)
                && closed_tasks.get(tid).is_some_and(|&closed_ns| {
                    i128::from(now_ns) - i128::from(closed_ns) > max_ttl_ns
                }))
        });
        self.task_parents
            .retain(|tid, _| !closed_tasks.contains_key(tid));
        self.task_workspaces
            .retain(|tid, _| !closed_tasks.contains_key(tid));
        self.task_revisions
            .retain(|tid, _| !closed_tasks.contains_key(tid));
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaintObjectBucket {
    #[serde(default, with = "btreemap_entries")]
    objects: BTreeMap<ObjectKey, ObjectRecord>,
    #[serde(default, with = "btreemap_entries")]
    declassified_hashes: BTreeMap<ObjectKey, (String, TaintLabel)>,
    #[serde(
        default,
        with = "btreemap_entries",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    declassified_coverage: BTreeMap<ObjectKey, (String, TransitionOverrideCoverage)>,
    #[serde(default)]
    path_index: BTreeMap<String, ObjectKey>,
    #[serde(default)]
    object_index: BTreeMap<String, ObjectKey>,
    #[serde(
        default,
        with = "btreemap_entries",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    principals: BTreeMap<PrincipalKey, VersionedLabel>,
    #[serde(
        default,
        with = "btreemap_entries",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    principal_union_versions: BTreeMap<(String, u64), u64>,
}

impl TaintObjectBucket {
    fn is_empty(&self) -> bool {
        self.objects.is_empty()
            && self.declassified_hashes.is_empty()
            && self.declassified_coverage.is_empty()
            && self.path_index.is_empty()
            && self.object_index.is_empty()
            && self.principals.is_empty()
            && self.principal_union_versions.is_empty()
    }
}

#[derive(Debug, Clone)]
struct TaintState {
    core: Arc<TaintCoreState>,
    audit_trail: Arc<VecDeque<AuditRecord>>,
    alerts: Arc<VecDeque<TaintAlert>>,
    next_object_version: u64,
    buckets: [Arc<TaintObjectBucket>; TAINT_BUCKET_COUNT],
}

impl Default for TaintState {
    fn default() -> Self {
        let empty_bucket = Arc::new(TaintObjectBucket::default());
        Self {
            core: Arc::new(TaintCoreState::default()),
            audit_trail: Arc::new(VecDeque::new()),
            alerts: Arc::new(VecDeque::new()),
            next_object_version: 0,
            buckets: std::array::from_fn(|_| Arc::clone(&empty_bucket)),
        }
    }
}

impl TaintState {
    fn is_empty(&self) -> bool {
        self.core.is_empty()
            && self.audit_trail.is_empty()
            && self.alerts.is_empty()
            && self.next_object_version == 0
            && self.buckets.iter().all(|b| b.is_empty())
    }

    fn compute_nonempty_buckets(&self) -> u64 {
        let mut mask = 0u64;
        for (i, bucket) in self.buckets.iter().enumerate() {
            if !bucket.is_empty() {
                mask |= 1u64 << i;
            }
        }
        mask
    }

    fn validate_taint_state_integrity(&self) -> Result<(), String> {
        if usize::from(self.core.bucket_count) != TAINT_BUCKET_COUNT {
            return Err(format!(
                "corrupt persisted taint state: unsupported bucket_count {} (expected {TAINT_BUCKET_COUNT})",
                self.core.bucket_count
            ));
        }
        let actual_nonempty = self.compute_nonempty_buckets();
        if self.core.nonempty_buckets != actual_nonempty {
            return Err(format!(
                "corrupt persisted taint state: nonempty_buckets mask {:#018x} does not match actual non-empty buckets {:#018x}",
                self.core.nonempty_buckets, actual_nonempty
            ));
        }
        for (idx, bucket) in self.buckets.iter().enumerate() {
            for (path, target_key) in &bucket.path_index {
                if !self.contains_object(target_key) {
                    return Err(format!(
                        "corrupt persisted taint state: dangling path_index '{path}' in bucket {idx:02} references missing object"
                    ));
                }
            }
        }
        Ok(())
    }

    fn from_persisted(persisted: TaintPersistedState) -> Self {
        let mut raw_buckets: [TaintObjectBucket; TAINT_BUCKET_COUNT] =
            std::array::from_fn(|_| TaintObjectBucket::default());
        let mut mount_objects = BTreeMap::new();
        for (key, rec) in persisted.objects {
            match key {
                ObjectKey::Mount(m) => {
                    mount_objects.insert(m, rec);
                }
                other => {
                    let idx = bucket_idx_object_key(&other);
                    raw_buckets[idx].objects.insert(other, rec);
                }
            }
        }
        for (key, val) in persisted.declassified_hashes {
            let idx = bucket_idx_object_key(&key);
            raw_buckets[idx].declassified_hashes.insert(key, val);
        }
        for (key, val) in persisted.declassified_coverage {
            let idx = bucket_idx_object_key(&key);
            raw_buckets[idx].declassified_coverage.insert(key, val);
        }
        for (path, key) in persisted.path_index {
            let idx = bucket_idx_str(&path);
            raw_buckets[idx].path_index.insert(path, key);
        }
        for (id, key) in persisted.object_index {
            let idx = bucket_idx_str(&id);
            raw_buckets[idx].object_index.insert(id, key);
        }
        for (key, val) in persisted.principals {
            let idx = bucket_idx_str(&key.agent_id);
            raw_buckets[idx].principals.insert(key, val);
        }
        for ((agent_id, epoch), ver) in persisted.principal_union_versions {
            let idx = bucket_idx_str(&agent_id);
            raw_buckets[idx]
                .principal_union_versions
                .insert((agent_id, epoch), ver);
        }
        let buckets = raw_buckets.map(Arc::new);
        let mut nonempty_buckets = 0u64;
        for (i, bucket) in buckets.iter().enumerate() {
            if !bucket.is_empty() {
                nonempty_buckets |= 1u64 << i;
            }
        }
        let core = TaintCoreState {
            bucket_count: TAINT_BUCKET_COUNT as u16,
            nonempty_buckets,
            agent_epochs: persisted.agent_epochs,
            mount_objects,
            pending_moves: persisted.pending_moves,
            typed_channel_bits: persisted.typed_channel_bits,
            task_opened_ns: persisted.task_opened_ns,
            task_parents: persisted.task_parents,
            task_workspaces: persisted.task_workspaces,
            task_revisions: persisted.task_revisions,
            closed_tasks: persisted.closed_tasks,
            quarantined_tasks: persisted.quarantined_tasks,
            consumed_nonces: persisted.consumed_nonces,
        };
        Self {
            core: Arc::new(core),
            audit_trail: Arc::new(persisted.audit_trail.into_iter().collect()),
            alerts: Arc::new(persisted.alerts.into_iter().map(TaintAlert::from).collect()),
            next_object_version: persisted.next_object_version,
            buckets,
        }
    }

    fn to_persisted_state(&self) -> TaintPersistedState {
        let mut objects = BTreeMap::new();
        for (m, rec) in &self.core.mount_objects {
            objects.insert(ObjectKey::Mount(m.clone()), rec.clone());
        }
        let mut principals = BTreeMap::new();
        let mut principal_union_versions = BTreeMap::new();
        let mut declassified_hashes = BTreeMap::new();
        let mut declassified_coverage = BTreeMap::new();
        let mut path_index = BTreeMap::new();
        let mut object_index = BTreeMap::new();
        for bucket in &self.buckets {
            for (k, v) in &bucket.principals {
                principals.insert(k.clone(), v.clone());
            }
            for (k, &v) in &bucket.principal_union_versions {
                principal_union_versions.insert(k.clone(), v);
            }
            for (k, v) in &bucket.objects {
                objects.insert(k.clone(), v.clone());
            }
            for (k, v) in &bucket.declassified_hashes {
                declassified_hashes.insert(k.clone(), v.clone());
            }
            for (k, v) in &bucket.declassified_coverage {
                declassified_coverage.insert(k.clone(), v.clone());
            }
            for (k, v) in &bucket.path_index {
                path_index.insert(k.clone(), v.clone());
            }
            for (k, v) in &bucket.object_index {
                object_index.insert(k.clone(), v.clone());
            }
        }
        TaintPersistedState {
            principals,
            agent_epochs: self.core.agent_epochs.clone(),
            principal_union_versions,
            objects,
            next_object_version: self.next_object_version,
            declassified_hashes,
            declassified_coverage,
            path_index,
            object_index,
            pending_moves: self.core.pending_moves.clone(),
            typed_channel_bits: self.core.typed_channel_bits.clone(),
            task_opened_ns: self.core.task_opened_ns.clone(),
            task_parents: self.core.task_parents.clone(),
            task_workspaces: self.core.task_workspaces.clone(),
            task_revisions: self.core.task_revisions.clone(),
            closed_tasks: self.core.closed_tasks.clone(),
            quarantined_tasks: self.core.quarantined_tasks.clone(),
            consumed_nonces: self.core.consumed_nonces.clone(),
            alerts: self
                .alerts
                .iter()
                .cloned()
                .map(PersistedAlertEntry::Structured)
                .collect(),
            audit_trail: self.audit_trail.iter().cloned().collect(),
        }
    }

    fn get_principal(&self, key: &PrincipalKey) -> Option<&VersionedLabel> {
        self.buckets[bucket_idx_str(&key.agent_id)]
            .principals
            .get(key)
    }

    fn alerts_contains(&self, alert: &TaintAlert) -> bool {
        self.alerts.iter().any(|existing| existing == alert)
    }

    #[cfg(test)]
    fn alerts_contains_message(&self, message: &str) -> bool {
        self.alerts
            .iter()
            .any(|existing| existing.message == message)
    }

    fn object_count(&self) -> usize {
        self.core.mount_objects.len() + self.buckets.iter().map(|b| b.objects.len()).sum::<usize>()
    }

    fn max_object_version(&self) -> u64 {
        let mount_max = self
            .core
            .mount_objects
            .values()
            .map(|r| r.version)
            .max()
            .unwrap_or(0);
        let bucket_max = self
            .buckets
            .iter()
            .filter_map(|b| b.objects.values().map(|r| r.version).max())
            .max()
            .unwrap_or(0);
        mount_max.max(bucket_max)
    }

    fn get_object(&self, key: &ObjectKey) -> Option<&ObjectRecord> {
        match key {
            ObjectKey::Mount(m) => self.core.mount_objects.get(m),
            other => self.buckets[bucket_idx_object_key(other)]
                .objects
                .get(other),
        }
    }

    fn contains_object(&self, key: &ObjectKey) -> bool {
        self.get_object(key).is_some()
    }

    fn get_declassified_hash(&self, key: &ObjectKey) -> Option<&(String, TaintLabel)> {
        self.buckets[bucket_idx_object_key(key)]
            .declassified_hashes
            .get(key)
    }

    fn get_declassified_coverage(
        &self,
        key: &ObjectKey,
    ) -> Option<&(String, TransitionOverrideCoverage)> {
        self.buckets[bucket_idx_object_key(key)]
            .declassified_coverage
            .get(key)
    }

    fn contains_declassified_hash(&self, key: &ObjectKey) -> bool {
        self.get_declassified_hash(key).is_some()
    }

    fn paths_for_key(&self, key: &ObjectKey) -> Vec<String> {
        let mut paths = BTreeSet::new();
        match key {
            ObjectKey::Path(p) => {
                paths.insert(p.clone());
            }
            ObjectKey::Inode { .. } => {
                for bucket in &self.buckets {
                    for (p, target) in &bucket.path_index {
                        if target == key {
                            paths.insert(p.clone());
                        }
                    }
                }
            }
            _ => {}
        }
        paths.into_iter().collect()
    }

    fn get_path_index(&self, path: &str) -> Option<&ObjectKey> {
        self.buckets[bucket_idx_str(path)].path_index.get(path)
    }

    fn contains_path_index(&self, path: &str) -> bool {
        self.get_path_index(path).is_some()
    }

    fn path_index_references_key(&self, key: &ObjectKey) -> bool {
        self.buckets
            .iter()
            .any(|b| b.path_index.values().any(|k| k == key))
    }

    fn get_object_index(&self, object_id: &str) -> Option<&ObjectKey> {
        self.buckets[bucket_idx_str(object_id)]
            .object_index
            .get(object_id)
    }

    fn current_epoch(&self, agent_id: &str) -> u64 {
        self.core.agent_epochs.get(agent_id).copied().unwrap_or(0)
    }

    fn ensure_task_not_closed(&self, task_id: &str) -> Result<(), ApiError> {
        if task_id != DEFAULT_TASK_ID && self.core.closed_tasks.contains_key(task_id) {
            return Err(ApiError::new(
                error_code::DELEGATION_REVOKED,
                format!("task '{task_id}' is closed"),
            ));
        }
        Ok(())
    }

    fn is_task_active_for_union(&self, task_id: &str) -> bool {
        task_id == DEFAULT_TASK_ID
            || !self.core.closed_tasks.contains_key(task_id)
            || self.core.quarantined_tasks.contains(task_id)
    }

    fn principals_for_agent<'a>(
        &'a self,
        agent_id: &'a str,
    ) -> impl Iterator<Item = (&'a PrincipalKey, &'a VersionedLabel)> {
        let start = PrincipalKey {
            agent_id: agent_id.to_string(),
            task_id: String::new(),
            epoch: 0,
        };
        self.buckets[bucket_idx_str(agent_id)]
            .principals
            .range(start..)
            .take_while(move |(key, _)| key.agent_id == agent_id)
    }

    fn principal_active_union_label(&self, agent_id: &str) -> TaintLabel {
        let epoch = self.current_epoch(agent_id);
        let mut merged = TaintLabel::empty();
        for (key, entry) in self.principals_for_agent(agent_id) {
            if key.epoch == epoch && self.is_task_active_for_union(&key.task_id) {
                merged.join_in_place(&entry.label);
            }
        }
        merged
    }

    fn principal_union_version(&self, agent_id: &str, epoch: u64) -> u64 {
        self.buckets[bucket_idx_str(agent_id)]
            .principal_union_versions
            .get(&(agent_id.to_string(), epoch))
            .copied()
            .unwrap_or(0)
    }

    /// Computes the lattice join across every active task bucket of `agent_id` in its current
    /// global `ctx_epoch`, along with the monotonic union version for `(agent_id, epoch)`.
    fn principal_active_union(&self, agent_id: &str) -> (TaintLabel, u64) {
        let epoch = self.current_epoch(agent_id);
        let merged = self.principal_active_union_label(agent_id);
        let ver = self.principal_union_version(agent_id, epoch);
        (merged, ver)
    }

    fn active_tasks_for_agent(&self, agent_id: &str) -> Vec<String> {
        let epoch = self.current_epoch(agent_id);
        let mut tasks = Vec::new();
        for (key, _) in self.principals_for_agent(agent_id) {
            if key.epoch == epoch && self.is_task_active_for_union(&key.task_id) {
                tasks.push(key.task_id.clone());
            }
        }
        tasks
    }

    fn agents_in_task(&self, task_id: &str) -> Vec<String> {
        let mut agents = BTreeSet::new();
        for bucket in &self.buckets {
            for key in bucket.principals.keys() {
                if key.task_id == task_id && key.epoch == self.current_epoch(&key.agent_id) {
                    agents.insert(key.agent_id.clone());
                }
            }
        }
        agents.into_iter().collect()
    }

    fn snapshot_fs_path_object(&self, normalized_path: &str) -> Option<(String, u64)> {
        if let Some(key) = self.get_path_index(normalized_path)
            && let Some(rec) = self.get_object(key)
        {
            return encode_object_key(key).map(|encoded| (encoded, rec.version));
        }
        let pk = ObjectKey::Path(normalized_path.to_string());
        self.get_object(&pk)
            .and_then(|rec| encode_object_key(&pk).map(|encoded| (encoded, rec.version)))
    }

    fn has_any_active_integrity_defect(&self, agent_id: &str) -> bool {
        !self.principal_active_union(agent_id).0.integ.is_empty()
    }
}

/// Copy-on-Write mutation context tracking exactly which core/audit/alerts/seq/bucket keys changed.
struct StagedTaintMut<'a> {
    state: TaintState,
    dirty_core: bool,
    dirty_audit: bool,
    dirty_alerts: bool,
    dirty_seq: bool,
    dirty_buckets: u64,
    clone_counter: &'a AtomicU64,
}

impl<'a> StagedTaintMut<'a> {
    fn from_state(state: &TaintState, clone_counter: &'a AtomicU64) -> Self {
        Self {
            state: state.clone(),
            dirty_core: false,
            dirty_audit: false,
            dirty_alerts: false,
            dirty_seq: false,
            dirty_buckets: 0,
            clone_counter,
        }
    }

    fn core_mut(&mut self) -> &mut TaintCoreState {
        self.dirty_core = true;
        if Arc::strong_count(&self.state.core) > 1 {
            self.clone_counter.fetch_add(1, Ordering::Relaxed);
        }
        Arc::make_mut(&mut self.state.core)
    }

    fn audit_mut(&mut self) -> &mut VecDeque<AuditRecord> {
        self.dirty_audit = true;
        if Arc::strong_count(&self.state.audit_trail) > 1 {
            self.clone_counter.fetch_add(1, Ordering::Relaxed);
        }
        Arc::make_mut(&mut self.state.audit_trail)
    }

    fn alerts_mut(&mut self) -> &mut VecDeque<TaintAlert> {
        self.dirty_alerts = true;
        if Arc::strong_count(&self.state.alerts) > 1 {
            self.clone_counter.fetch_add(1, Ordering::Relaxed);
        }
        Arc::make_mut(&mut self.state.alerts)
    }

    fn bucket_mut(&mut self, idx: usize) -> &mut TaintObjectBucket {
        self.dirty_buckets |= 1u64 << idx;
        if Arc::strong_count(&self.state.buckets[idx]) > 1 {
            self.clone_counter.fetch_add(1, Ordering::Relaxed);
        }
        Arc::make_mut(&mut self.state.buckets[idx])
    }

    fn get_object_mut(&mut self, key: &ObjectKey) -> Option<&mut ObjectRecord> {
        match key {
            ObjectKey::Mount(m) => self.core_mut().mount_objects.get_mut(m),
            other => {
                let idx = bucket_idx_object_key(other);
                self.bucket_mut(idx).objects.get_mut(other)
            }
        }
    }

    fn insert_object(&mut self, key: ObjectKey, rec: ObjectRecord) -> Option<ObjectRecord> {
        match key {
            ObjectKey::Mount(m) => self.core_mut().mount_objects.insert(m, rec),
            other => {
                let idx = bucket_idx_object_key(&other);
                self.bucket_mut(idx).objects.insert(other, rec)
            }
        }
    }

    fn remove_object(&mut self, key: &ObjectKey) -> Option<ObjectRecord> {
        if !self.state.contains_object(key) {
            return None;
        }
        match key {
            ObjectKey::Mount(m) => self.core_mut().mount_objects.remove(m),
            other => {
                let idx = bucket_idx_object_key(other);
                self.bucket_mut(idx).objects.remove(other)
            }
        }
    }

    fn insert_declassified_hash_with_coverage(
        &mut self,
        key: ObjectKey,
        sha: String,
        label: TaintLabel,
        removed_conf: BTreeSet<String>,
        removed_integ: BTreeSet<String>,
    ) {
        let idx = bucket_idx_object_key(&key);
        let bucket = self.bucket_mut(idx);
        match bucket.declassified_coverage.get_mut(&key) {
            Some((existing_sha, existing_cov)) if existing_sha == &sha => {
                existing_cov.removed_conf.extend(removed_conf);
                existing_cov.removed_integ.extend(removed_integ);
            }
            _ => {
                bucket.declassified_coverage.insert(
                    key.clone(),
                    (
                        sha.clone(),
                        TransitionOverrideCoverage {
                            removed_conf,
                            removed_integ,
                        },
                    ),
                );
            }
        }
        bucket.declassified_hashes.insert(key, (sha, label));
    }

    fn remove_declassified_hash(&mut self, key: &ObjectKey) -> Option<(String, TaintLabel)> {
        let idx = bucket_idx_object_key(key);
        let has_hash = self.state.contains_declassified_hash(key);
        let has_cov = self.state.get_declassified_coverage(key).is_some();
        if !has_hash && !has_cov {
            return None;
        }
        let bucket = self.bucket_mut(idx);
        bucket.declassified_coverage.remove(key);
        bucket.declassified_hashes.remove(key)
    }

    fn insert_path_index(&mut self, path: String, key: ObjectKey) {
        let idx = bucket_idx_str(&path);
        self.bucket_mut(idx).path_index.insert(path, key);
    }

    fn remove_path_index(&mut self, path: &str) -> Option<ObjectKey> {
        if !self.state.contains_path_index(path) {
            return None;
        }
        let idx = bucket_idx_str(path);
        self.bucket_mut(idx).path_index.remove(path)
    }

    fn insert_object_index(&mut self, object_id: String, key: ObjectKey) {
        let idx = bucket_idx_str(&object_id);
        self.bucket_mut(idx).object_index.insert(object_id, key);
    }

    fn bump_principal_union_version(&mut self, agent_id: &str, epoch: u64) {
        let idx = bucket_idx_str(agent_id);
        let entry = self
            .bucket_mut(idx)
            .principal_union_versions
            .entry((agent_id.to_string(), epoch))
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn ensure_task_opened(&mut self, task_id: &str, now_ns: i64) -> Result<bool, ApiError> {
        self.state.ensure_task_not_closed(task_id)?;
        // Long-lived direct `"default"` sessions never start a TTL timer; they are
        // lifecycle-managed via Admin `POST /v1/agent/{id}/epoch`.
        if task_id == DEFAULT_TASK_ID {
            return Ok(false);
        }
        if self.state.core.task_opened_ns.contains_key(task_id) {
            return Ok(false);
        }
        self.core_mut()
            .task_opened_ns
            .insert(task_id.to_string(), now_ns);
        Ok(true)
    }

    fn ensure_principal(
        &mut self,
        agent_id: &str,
        task_id: &str,
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        self.state.ensure_task_not_closed(task_id)?;
        let epoch = self.state.current_epoch(agent_id);
        let key = PrincipalKey {
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            epoch,
        };
        if self.state.get_principal(&key).is_some() {
            return Ok(false);
        }
        let idx = bucket_idx_str(agent_id);
        self.bucket_mut(idx).principals.insert(
            key,
            VersionedLabel {
                label: TaintLabel::empty(),
                version: 0,
                updated_ns: now_ns,
            },
        );
        Ok(true)
    }

    fn join_principal(
        &mut self,
        agent_id: &str,
        task_id: &str,
        delta: &TaintLabel,
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        self.state.ensure_task_not_closed(task_id)?;
        let before_union = self.state.principal_active_union_label(agent_id);
        let mut changed = self.ensure_task_opened(task_id, now_ns)?;
        let epoch = self.state.current_epoch(agent_id);
        let key = PrincipalKey {
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            epoch,
        };
        let idx = bucket_idx_str(agent_id);
        if let Some(entry) = self.state.get_principal(&key) {
            if !delta.leq(&entry.label) {
                let entry_mut = self
                    .bucket_mut(idx)
                    .principals
                    .get_mut(&key)
                    .expect("checked above");
                entry_mut.label.join_in_place(delta);
                entry_mut.label.normalize();
                entry_mut.version = entry_mut.version.saturating_add(1);
                entry_mut.updated_ns = now_ns;
                changed = true;
            }
        } else {
            let mut label = delta.clone();
            label.normalize();
            let version = u64::from(!label.is_empty());
            self.bucket_mut(idx).principals.insert(
                key,
                VersionedLabel {
                    label,
                    version,
                    updated_ns: now_ns,
                },
            );
            changed = true;
        }
        if changed {
            let after_union = self.state.principal_active_union_label(agent_id);
            if after_union != before_union {
                self.bump_principal_union_version(agent_id, epoch);
            }
        }
        Ok(changed)
    }

    fn join_principal_tasks(
        &mut self,
        agent_id: &str,
        task_ids: &[String],
        delta: &TaintLabel,
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        for tid in task_ids {
            self.state.ensure_task_not_closed(tid)?;
        }
        let mut changed = false;
        for tid in task_ids {
            changed |= self.join_principal(agent_id, tid, delta, now_ns)?;
        }
        Ok(changed)
    }

    fn alloc_object_version(&mut self) -> u64 {
        if self.state.next_object_version == 0 && self.state.object_count() > 0 {
            let max_existing = self.state.max_object_version();
            if self.state.next_object_version < max_existing {
                self.state.next_object_version = max_existing;
            }
        }
        self.state.next_object_version = self.state.next_object_version.saturating_add(1);
        self.dirty_seq = true;
        self.state.next_object_version
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_or_join_object(
        &mut self,
        max_objects: usize,
        key: ObjectKey,
        delta: &TaintLabel,
        provenance_agent: Option<&str>,
        clear_content_hash: bool,
        bump_version_always: bool,
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        let mut normalized = delta.clone();
        normalized.normalize();
        if let Some(existing) = self.state.get_object(&key) {
            let needs_label_join = !normalized.leq(&existing.label);
            let needs_prov = provenance_agent.is_some_and(|a| !existing.provenance.contains(a));
            let needs_clear = clear_content_hash
                && (existing.content_sha256.is_some() || existing.explicitly_declassified);
            let needs_ver = needs_label_join || bump_version_always;
            let mut changed = false;
            if needs_label_join || needs_ver || needs_prov || needs_clear {
                let next_ver = needs_ver.then(|| self.alloc_object_version());
                let rec = self.get_object_mut(&key).expect("checked above");
                if needs_label_join {
                    rec.label.join_in_place(&normalized);
                    rec.label.normalize();
                    changed = true;
                }
                if let Some(ver) = next_ver {
                    rec.version = ver;
                    rec.updated_ns = now_ns;
                    changed = true;
                }
                if let Some(agent) = provenance_agent
                    && rec.provenance.insert(agent.to_string())
                {
                    changed = true;
                }
                if clear_content_hash {
                    if rec.content_sha256.take().is_some() {
                        changed = true;
                    }
                    if rec.explicitly_declassified {
                        rec.explicitly_declassified = false;
                        changed = true;
                    }
                }
            }
            if clear_content_hash && self.remove_declassified_hash(&key).is_some() {
                changed = true;
            }
            Ok(changed)
        } else {
            if self.state.object_count() >= max_objects {
                return Err(ApiError::new(
                    error_code::TAINT_CAPACITY_EXCEEDED,
                    format!("tainted object capacity limit ({max_objects}) reached"),
                ));
            }
            let version = self.alloc_object_version();
            let mut provenance = BTreeSet::new();
            if let Some(agent) = provenance_agent {
                provenance.insert(agent.to_string());
            }
            if clear_content_hash {
                self.remove_declassified_hash(&key);
            }
            self.insert_object(
                key,
                ObjectRecord {
                    label: normalized,
                    version,
                    updated_ns: now_ns,
                    provenance,
                    content_sha256: None,
                    explicitly_declassified: false,
                    pre_send_source_label: None,
                },
            );
            Ok(true)
        }
    }

    fn push_alert(&mut self, alert: TaintAlert) -> bool {
        if self.state.alerts_contains(&alert) {
            return false;
        }
        let alerts = self.alerts_mut();
        alerts.push_back(alert);
        while alerts.len() > MAX_ALERTS_LEN {
            alerts.pop_front();
        }
        true
    }

    fn push_audit(&mut self, record: AuditRecord) {
        let audit = self.audit_mut();
        audit.push_back(record);
        while audit.len() > MAX_AUDIT_TRAIL_LEN {
            audit.pop_front();
        }
    }

    fn prune_bounded(&mut self, now_ns: i64, max_task_ttl_secs: u64) {
        if self.state.core.has_prunable_core(now_ns, max_task_ttl_secs) {
            self.core_mut()
                .prune_core_bounded(now_ns, max_task_ttl_secs);
        }
        if self.state.audit_trail.len() > MAX_AUDIT_TRAIL_LEN {
            let audit = self.audit_mut();
            while audit.len() > MAX_AUDIT_TRAIL_LEN {
                audit.pop_front();
            }
        }
        if self.state.alerts.len() > MAX_ALERTS_LEN {
            let alerts = self.alerts_mut();
            while alerts.len() > MAX_ALERTS_LEN {
                alerts.pop_front();
            }
        }
        if !self.state.core.closed_tasks.is_empty() {
            let core_snap = Arc::clone(&self.state.core);
            for idx in 0..TAINT_BUCKET_COUNT {
                let has_reclaimable = self.state.buckets[idx].principals.keys().any(|key| {
                    core_snap.is_reclaimable_closed(&key.task_id, now_ns, max_task_ttl_secs)
                });
                if has_reclaimable {
                    self.bucket_mut(idx).principals.retain(|key, _| {
                        !core_snap.is_reclaimable_closed(&key.task_id, now_ns, max_task_ttl_secs)
                    });
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PersistedMetaTracker {
    core_persisted: bool,
    needs_full_shard_sync: bool,
    needs_audit_sync: bool,
    needs_alerts_sync: bool,
    needs_seq_sync: bool,
    core_bytes: u64,
    audit_bytes: u64,
    alerts_bytes: u64,
    seq_bytes: u64,
    bucket_bytes: [u64; TAINT_BUCKET_COUNT],
    monolithic_bytes: u64,
}

impl Default for PersistedMetaTracker {
    fn default() -> Self {
        Self {
            core_persisted: false,
            needs_full_shard_sync: false,
            needs_audit_sync: false,
            needs_alerts_sync: false,
            needs_seq_sync: false,
            core_bytes: 0,
            audit_bytes: 0,
            alerts_bytes: 0,
            seq_bytes: 0,
            bucket_bytes: [0; TAINT_BUCKET_COUNT],
            monolithic_bytes: 0,
        }
    }
}

impl PersistedMetaTracker {
    fn apply(&mut self, update: &StagedSizeUpdate) {
        match update {
            StagedSizeUpdate::Ephemeral => {}
            StagedSizeUpdate::Monolithic(bytes) => {
                self.monolithic_bytes = *bytes;
            }
            StagedSizeUpdate::Sharded {
                core,
                audit,
                alerts,
                seq,
                buckets,
                cleared_full_sync,
            } => {
                if let Some(cb) = core {
                    self.core_persisted = true;
                    self.core_bytes = *cb;
                }
                if let Some(ab) = audit {
                    self.audit_bytes = *ab;
                    self.needs_audit_sync = false;
                }
                if let Some(alb) = alerts {
                    self.alerts_bytes = *alb;
                    self.needs_alerts_sync = false;
                }
                if let Some(sb) = seq {
                    self.seq_bytes = *sb;
                    self.needs_seq_sync = false;
                }
                for &(idx, bb) in buckets {
                    self.bucket_bytes[idx] = bb;
                }
                if *cleared_full_sync {
                    self.needs_full_shard_sync = false;
                }
            }
        }
    }

    fn total_bytes(&self, monolithic: bool, nonempty_buckets: u64) -> u64 {
        if monolithic {
            self.monolithic_bytes
        } else if self.core_persisted {
            let active_bucket_bytes: u64 = self
                .bucket_bytes
                .iter()
                .enumerate()
                .filter(|&(idx, _)| (nonempty_buckets & (1u64 << idx)) != 0)
                .map(|(_, &bytes)| bytes)
                .sum();
            self.core_bytes
                .saturating_add(self.audit_bytes)
                .saturating_add(self.alerts_bytes)
                .saturating_add(self.seq_bytes)
                .saturating_add(active_bucket_bytes)
        } else {
            self.monolithic_bytes
        }
    }
}

struct LockedTaintState {
    state: TaintState,
    tracker: PersistedMetaTracker,
}

#[derive(Debug, Serialize)]
struct PersistedEnvelopeRef<'a> {
    v: u8,
    state: &'a TaintPersistedState,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedEnvelope {
    v: u8,
    state: TaintPersistedState,
}

#[derive(Debug, Serialize)]
struct PersistedCoreEnvelopeRef<'a> {
    v: u8,
    state: &'a TaintCoreState,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedCoreEnvelope {
    v: u8,
    state: TaintCoreWire,
}

#[derive(Debug, Serialize)]
struct PersistedAuditEnvelopeRef<'a> {
    v: u8,
    audit_trail: &'a VecDeque<AuditRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAuditEnvelope {
    v: u8,
    audit_trail: VecDeque<AuditRecord>,
}

#[derive(Debug, Serialize)]
struct PersistedAlertsEnvelopeRef<'a> {
    v: u8,
    alerts: &'a VecDeque<TaintAlert>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAlertsEnvelope {
    v: u8,
    alerts: VecDeque<PersistedAlertEntry>,
}

#[derive(Debug, Serialize)]
struct PersistedBucketEnvelopeRef<'a> {
    v: u8,
    bucket: &'a TaintObjectBucket,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedBucketEnvelope {
    v: u8,
    bucket: TaintObjectBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalTokenPayload {
    #[serde(default = "default_approval_version")]
    v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_id: Option<String>,
    object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_label: Option<TaintLabel>,
    content_sha256: String,
    to_label: TaintLabel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requester: Option<String>,
    nonce: String,
    expires_at_ns: i64,
    signature: String,
}

fn default_approval_version() -> u8 {
    1
}

/// Stateful cross-agent Information Flow Control (IFC) taint manager.
///
/// Tracks dual-component `(conf, integ)` labels for principals and data objects, classifies
/// events uniformly through the live [`RegistryStore`]'s [`WorldClassifier`], enforces
/// pre-propagation before `decide` returns `Allow`, persists mutations across sharded dirty
/// metadata buckets (`dbox.taint.core` + `dbox.taint.bucket.00..63`, or legacy monolithic
/// `dbox.taint.state`) with atomic rollback on storage failure, and executes kernel-verified
/// `taint:declassify` / `taint:endorse` state transitions.
pub(crate) struct TaintManager {
    controls: RuntimeControlsConfig,
    registry: Arc<RegistryStore>,
    mcp_namespace_to_server: RwLock<BTreeMap<String, String>>,
    locked: RwLock<LockedTaintState>,
    log: Arc<BatchLog>,
    approval_key: Vec<u8>,
    bench_options: SecurityBenchOptions,
    persisted_bytes: AtomicU64,
    written_bytes_total: AtomicU64,
    state_clone_count: AtomicU64,
}

impl TaintManager {
    fn classifier(&self) -> Arc<WorldClassifier> {
        self.registry.classifier()
    }

    /// Updates the `namespace -> server` lookup map used when classifying per-tool
    /// namespaced MCP actions (`<ServerNs>::Action::"<tool>"`).
    pub(crate) fn set_mcp_namespace_map(&self, map: BTreeMap<String, String>) {
        *self
            .mcp_namespace_to_server
            .write()
            .unwrap_or_else(|err| err.into_inner()) = map;
    }

    fn classify_event(
        &self,
        classifier: &WorldClassifier,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> EventClassification {
        let map = self
            .mcp_namespace_to_server
            .read()
            .unwrap_or_else(|err| err.into_inner());
        classifier.classify_event_with_mcp_servers(action, event, envelope, Some(&map))
    }

    /// Opens a [`TaintManager`] from an optional legacy monolithic blob (unit tests).
    #[cfg(test)]
    pub(crate) fn open(
        controls: RuntimeControlsConfig,
        registry: Arc<RegistryStore>,
        persisted_bytes: Option<Vec<u8>>,
        log: impl Into<Arc<BatchLog>>,
        approval_key: Vec<u8>,
    ) -> Result<Self, String> {
        Self::open_recovered(
            controls,
            registry,
            RecoveredTaintState {
                legacy_state: persisted_bytes,
                core: None,
                buckets: Vec::new(),
                audit: None,
                alerts: None,
                seq: None,
            },
            log,
            approval_key,
            SecurityBenchOptions::default(),
        )
    }

    /// Opens a [`TaintManager`] from recovered durable metadata (sharded or legacy monolithic),
    /// failing closed whenever any persisted metadata key is corrupt, incompatible, or orphaned.
    pub(crate) fn open_recovered(
        controls: RuntimeControlsConfig,
        registry: Arc<RegistryStore>,
        recovered: RecoveredTaintState,
        log: impl Into<Arc<BatchLog>>,
        approval_key: Vec<u8>,
        bench_options: SecurityBenchOptions,
    ) -> Result<Self, String> {
        controls.validate()?;
        let has_any_sharded = recovered.core.is_some()
            || !recovered.buckets.is_empty()
            || recovered.audit.is_some()
            || recovered.alerts.is_some()
            || recovered.seq.is_some();
        if bench_options.monolithic_taint_meta && has_any_sharded {
            return Err(
                "cannot open sharded taint database in monolithic_taint_meta mode".to_string(),
            );
        }
        let (mut state, mut tracker) = match (
            recovered.legacy_state,
            recovered.core,
            recovered.buckets,
            recovered.audit,
            recovered.alerts,
            recovered.seq,
        ) {
            (None, None, buckets, None, None, None) if buckets.is_empty() => {
                (TaintState::default(), PersistedMetaTracker::default())
            }
            (Some(legacy_bytes), None, buckets, None, None, None) if buckets.is_empty() => {
                let legacy_len = legacy_bytes.len() as u64;
                let persisted = deserialize_state(&legacy_bytes)?;
                let state = TaintState::from_persisted(persisted);
                state.validate_taint_state_integrity()?;
                let tracker = PersistedMetaTracker {
                    core_persisted: false,
                    needs_full_shard_sync: !bench_options.monolithic_taint_meta,
                    needs_audit_sync: !bench_options.monolithic_taint_meta
                        && !state.audit_trail.is_empty(),
                    needs_alerts_sync: !bench_options.monolithic_taint_meta
                        && !state.alerts.is_empty(),
                    needs_seq_sync: !bench_options.monolithic_taint_meta
                        && state.next_object_version > 0,
                    core_bytes: 0,
                    audit_bytes: 0,
                    alerts_bytes: 0,
                    seq_bytes: 0,
                    bucket_bytes: [0; TAINT_BUCKET_COUNT],
                    monolithic_bytes: legacy_len,
                };
                (state, tracker)
            }
            (_, None, _, _, _, _) => {
                return Err(
                    "corrupt persisted taint state: found bucket metadata without `dbox.taint.core`"
                        .to_string(),
                );
            }
            (legacy_opt, Some(core_bytes), buckets, audit_opt, alerts_opt, seq_opt) => {
                // Always validate legacy `dbox.taint.state` if present so corrupt legacy keys
                // fail closed even after sharded persistence is active.
                let legacy_len = if let Some(legacy_bytes) = legacy_opt {
                    let len = legacy_bytes.len() as u64;
                    let persisted_legacy = deserialize_state(&legacy_bytes)?;
                    TaintState::from_persisted(persisted_legacy)
                        .validate_taint_state_integrity()?;
                    len
                } else {
                    0
                };
                let core_wire = deserialize_core_wire(&core_bytes)?;
                let (audit_trail, audit_bytes, needs_audit_sync) = match audit_opt {
                    Some(b) => {
                        let len = b.len() as u64;
                        (deserialize_audit(&b)?, len, false)
                    }
                    None => {
                        let migrated: VecDeque<AuditRecord> =
                            core_wire.audit_trail.into_iter().collect();
                        let need_sync = !migrated.is_empty();
                        (migrated, 0, need_sync)
                    }
                };
                let (alerts, alerts_bytes, needs_alerts_sync) = match alerts_opt {
                    Some(b) => {
                        let len = b.len() as u64;
                        (deserialize_alerts(&b)?, len, false)
                    }
                    None => {
                        let migrated: VecDeque<TaintAlert> =
                            core_wire.alerts.into_iter().map(TaintAlert::from).collect();
                        let need_sync = !migrated.is_empty();
                        (migrated, 0, need_sync)
                    }
                };
                let (seq_from_key, seq_bytes) = match seq_opt {
                    Some(b) => (deserialize_seq(&b)?, b.len() as u64),
                    None => (0, 0),
                };
                let mut tracker = PersistedMetaTracker {
                    core_persisted: true,
                    needs_full_shard_sync: false,
                    needs_audit_sync,
                    needs_alerts_sync,
                    needs_seq_sync: seq_bytes == 0 && core_wire.next_object_version > 0,
                    core_bytes: core_bytes.len() as u64,
                    audit_bytes,
                    alerts_bytes,
                    seq_bytes,
                    bucket_bytes: [0; TAINT_BUCKET_COUNT],
                    monolithic_bytes: legacy_len,
                };
                let empty_bucket = Arc::new(TaintObjectBucket::default());
                let mut arr: [Arc<TaintObjectBucket>; TAINT_BUCKET_COUNT] =
                    std::array::from_fn(|_| Arc::clone(&empty_bucket));
                let mut present_buckets = [false; TAINT_BUCKET_COUNT];
                for (idx, bucket_bytes) in buckets {
                    if idx >= TAINT_BUCKET_COUNT {
                        return Err(format!(
                            "corrupt persisted taint state: bucket index {idx} out of range"
                        ));
                    }
                    if present_buckets[idx] {
                        return Err(format!(
                            "corrupt persisted taint state: duplicate bucket {idx:02}"
                        ));
                    }
                    tracker.bucket_bytes[idx] = bucket_bytes.len() as u64;
                    let decoded = deserialize_bucket(&bucket_bytes, idx)?;
                    arr[idx] = Arc::new(decoded);
                    present_buckets[idx] = true;
                }
                for idx in 0..TAINT_BUCKET_COUNT {
                    let expected_nonempty = (core_wire.nonempty_buckets & (1u64 << idx)) != 0;
                    let actual_nonempty = !arr[idx].is_empty();
                    if expected_nonempty && (!present_buckets[idx] || !actual_nonempty) {
                        return Err(format!(
                            "corrupt persisted taint state: missing non-empty taint bucket {idx:02} (`{}`)",
                            taint_bucket_key(idx)
                        ));
                    }
                    if !expected_nonempty && actual_nonempty {
                        return Err(format!(
                            "corrupt persisted taint state: unexpected non-empty taint bucket {idx:02} (`{}`) not recorded in nonempty_buckets",
                            taint_bucket_key(idx)
                        ));
                    }
                }

                // Transparently migrate any legacy v1 core-embedded principals into the 64 buckets.
                let mut migrated_principals = false;
                if !core_wire.principals.is_empty()
                    || !core_wire.principal_union_versions.is_empty()
                {
                    migrated_principals = true;
                    for (key, val) in core_wire.principals {
                        let idx = bucket_idx_str(&key.agent_id);
                        Arc::make_mut(&mut arr[idx])
                            .principals
                            .entry(key)
                            .or_insert(val);
                    }
                    for ((agent_id, epoch), ver) in core_wire.principal_union_versions {
                        let idx = bucket_idx_str(&agent_id);
                        let slot = Arc::make_mut(&mut arr[idx])
                            .principal_union_versions
                            .entry((agent_id, epoch))
                            .or_insert(0);
                        *slot = (*slot).max(ver);
                    }
                }
                let mut nonempty_buckets = core_wire.nonempty_buckets;
                if migrated_principals {
                    nonempty_buckets = 0;
                    for (i, b) in arr.iter().enumerate() {
                        if !b.is_empty() {
                            nonempty_buckets |= 1u64 << i;
                        }
                    }
                    tracker.needs_full_shard_sync = true;
                }
                let core = TaintCoreState {
                    bucket_count: core_wire.bucket_count,
                    nonempty_buckets,
                    agent_epochs: core_wire.agent_epochs,
                    mount_objects: core_wire.mount_objects,
                    pending_moves: core_wire.pending_moves,
                    typed_channel_bits: core_wire.typed_channel_bits,
                    task_opened_ns: core_wire.task_opened_ns,
                    task_parents: core_wire.task_parents,
                    task_workspaces: core_wire.task_workspaces,
                    task_revisions: core_wire.task_revisions,
                    closed_tasks: core_wire.closed_tasks,
                    quarantined_tasks: core_wire.quarantined_tasks,
                    consumed_nonces: core_wire.consumed_nonces,
                };
                let mut state = TaintState {
                    core: Arc::new(core),
                    audit_trail: Arc::new(audit_trail),
                    alerts: Arc::new(alerts),
                    next_object_version: seq_from_key.max(core_wire.next_object_version),
                    buckets: arr,
                };
                state.validate_taint_state_integrity()?;
                let max_obj_ver = state.max_object_version();
                let max_pending_ver = state
                    .core
                    .pending_moves
                    .values()
                    .filter_map(|pm| pm.src_version)
                    .max()
                    .unwrap_or(0);
                let version_floor = max_obj_ver.max(max_pending_ver);
                if state.next_object_version < version_floor {
                    state.next_object_version = version_floor;
                }
                (state, tracker)
            }
        };
        if bench_options.omit_durable_taint() {
            state = TaintState::default();
            tracker = PersistedMetaTracker::default();
        }
        let initial_bytes = tracker.total_bytes(
            bench_options.monolithic_taint_meta,
            state.core.nonempty_buckets,
        );
        Ok(Self {
            controls,
            registry,
            mcp_namespace_to_server: RwLock::new(BTreeMap::new()),
            locked: RwLock::new(LockedTaintState { state, tracker }),
            log: log.into(),
            approval_key,
            bench_options,
            persisted_bytes: AtomicU64::new(initial_bytes),
            written_bytes_total: AtomicU64::new(0),
            state_clone_count: AtomicU64::new(0),
        })
    }

    fn read_locked(&self) -> RwLockReadGuard<'_, LockedTaintState> {
        self.locked.read().unwrap_or_else(|err| err.into_inner())
    }

    fn write_locked(&self) -> RwLockWriteGuard<'_, LockedTaintState> {
        self.locked.write().unwrap_or_else(|err| err.into_inner())
    }

    /// Returns the latest total persisted taint metadata size in bytes.
    pub(crate) fn persisted_bytes(&self) -> u64 {
        self.persisted_bytes.load(Ordering::Relaxed)
    }

    /// Returns the cumulative serialized taint metadata bytes written to durable storage.
    pub(crate) fn written_bytes_total(&self) -> u64 {
        self.written_bytes_total.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of state/bucket clones performed by this [`TaintManager`].
    pub(crate) fn clone_count(&self) -> u64 {
        self.state_clone_count.load(Ordering::Relaxed)
    }

    fn finalize_staged(
        &self,
        mut staged: StagedTaintMut<'_>,
        tracker: &PersistedMetaTracker,
    ) -> Result<StagedTaintCommit, ApiError> {
        if self.bench_options.omit_durable_taint() {
            let new_nonempty_mask = staged.state.compute_nonempty_buckets();
            if staged.state.core.nonempty_buckets != new_nonempty_mask {
                staged.core_mut().nonempty_buckets = new_nonempty_mask;
            }
            return Ok(StagedTaintCommit {
                state: staged.state,
                meta_entries: Some(Vec::new()),
                size_update: StagedSizeUpdate::Ephemeral,
                written_bytes: 0,
            });
        }
        if self.bench_options.monolithic_taint_meta {
            let persisted = staged.state.to_persisted_state();
            let bytes = serialize_state(&persisted)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let len = bytes.len() as u64;
            return Ok(StagedTaintCommit {
                state: staged.state,
                meta_entries: Some(vec![(META_TAINT_STATE.to_string(), bytes)]),
                size_update: StagedSizeUpdate::Monolithic(len),
                written_bytes: len,
            });
        }

        let new_nonempty_mask = staged.state.compute_nonempty_buckets();
        let nonempty_changed = staged.state.core.nonempty_buckets != new_nonempty_mask;
        if nonempty_changed {
            staged.core_mut().nonempty_buckets = new_nonempty_mask;
        }

        let mut dirty_core = staged.dirty_core
            || nonempty_changed
            || !tracker.core_persisted
            || tracker.needs_full_shard_sync;
        let dirty_audit = staged.dirty_audit || tracker.needs_audit_sync;
        let dirty_alerts = staged.dirty_alerts || tracker.needs_alerts_sync;
        let dirty_seq = staged.dirty_seq || tracker.needs_seq_sync;
        let mut dirty_buckets = staged.dirty_buckets;
        if tracker.needs_full_shard_sync {
            dirty_buckets |= new_nonempty_mask;
        }
        if !dirty_core && !dirty_audit && !dirty_alerts && !dirty_seq && dirty_buckets == 0 {
            dirty_core = true;
        }

        let bucket_count_dirty = dirty_buckets.count_ones() as usize;
        let mut entries = Vec::with_capacity(
            usize::from(dirty_core)
                + usize::from(dirty_audit)
                + usize::from(dirty_alerts)
                + usize::from(dirty_seq)
                + bucket_count_dirty,
        );
        let core_size = if dirty_core {
            let bytes = serialize_core(&staged.state.core)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let len = bytes.len() as u64;
            entries.push((META_TAINT_CORE.to_string(), bytes));
            Some(len)
        } else {
            None
        };
        let audit_size = if dirty_audit {
            let bytes = serialize_audit(&staged.state.audit_trail)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let len = bytes.len() as u64;
            entries.push((META_TAINT_AUDIT.to_string(), bytes));
            Some(len)
        } else {
            None
        };
        let alerts_size = if dirty_alerts {
            let bytes = serialize_alerts(&staged.state.alerts)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let len = bytes.len() as u64;
            entries.push((META_TAINT_ALERTS.to_string(), bytes));
            Some(len)
        } else {
            None
        };
        let seq_size = if dirty_seq {
            let bytes = staged.state.next_object_version.to_be_bytes().to_vec();
            let len = bytes.len() as u64;
            entries.push((META_TAINT_SEQ.to_string(), bytes));
            Some(len)
        } else {
            None
        };
        let mut bucket_sizes = Vec::with_capacity(bucket_count_dirty);
        if dirty_buckets != 0 {
            for (idx, bucket) in staged.state.buckets.iter().enumerate() {
                if (dirty_buckets & (1u64 << idx)) != 0 {
                    let bytes = serialize_bucket(bucket)
                        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                    let len = bytes.len() as u64;
                    entries.push((taint_bucket_key(idx), bytes));
                    bucket_sizes.push((idx, len));
                }
            }
        }
        let written_bytes = core_size
            .unwrap_or(0)
            .saturating_add(audit_size.unwrap_or(0))
            .saturating_add(alerts_size.unwrap_or(0))
            .saturating_add(seq_size.unwrap_or(0))
            .saturating_add(bucket_sizes.iter().map(|&(_, b)| b).sum::<u64>());

        Ok(StagedTaintCommit {
            state: staged.state,
            meta_entries: Some(entries),
            size_update: StagedSizeUpdate::Sharded {
                core: core_size,
                audit: audit_size,
                alerts: alerts_size,
                seq: seq_size,
                buckets: bucket_sizes,
                cleared_full_sync: tracker.needs_full_shard_sync,
            },
            written_bytes,
        })
    }

    /// Publishes a previously staged taint mutation into in-memory state after durable commit.
    pub(crate) fn commit_staged_taint(&self, staged: StagedTaintCommit) {
        let mut guard = self.write_locked();
        guard.state = staged.state;
        guard.tracker.apply(&staged.size_update);
        let total = guard.tracker.total_bytes(
            self.bench_options.monolithic_taint_meta,
            guard.state.core.nonempty_buckets,
        );
        self.persisted_bytes.store(total, Ordering::Relaxed);
        self.written_bytes_total
            .fetch_add(staged.written_bytes, Ordering::Relaxed);
    }

    /// Clears all in-memory and persisted taint state atomically (used only by
    /// `omit_durable_taint` ablations on time-based log pruning).
    pub(crate) fn clear_all_state(&self) -> Result<(), String> {
        let mut guard = self.write_locked();
        let total_before = guard.tracker.total_bytes(
            self.bench_options.monolithic_taint_meta,
            guard.state.core.nonempty_buckets,
        );
        if guard.state.is_empty() && total_before == 0 {
            return Ok(());
        }
        let empty = TaintState::default();
        if self.bench_options.omit_durable_taint() {
            guard.state = empty;
            return Ok(());
        }
        if self.bench_options.monolithic_taint_meta {
            let bytes = serialize_state(&TaintPersistedState::default())?;
            let len = bytes.len() as u64;
            self.log.set_meta(META_TAINT_STATE.to_string(), bytes)?;
            guard.state = empty;
            guard.tracker.monolithic_bytes = len;
            self.persisted_bytes.store(len, Ordering::Relaxed);
            self.written_bytes_total.fetch_add(len, Ordering::Relaxed);
            return Ok(());
        }
        let core_bytes = serialize_core(&empty.core)?;
        let core_len = core_bytes.len() as u64;
        let empty_bucket_bytes = serialize_bucket(&TaintObjectBucket::default())?;
        let empty_bucket_len = empty_bucket_bytes.len() as u64;
        let mut entries = vec![(META_TAINT_CORE.to_string(), core_bytes)];
        let audit_cleared = if guard.tracker.audit_bytes > 0 || !guard.state.audit_trail.is_empty()
        {
            let b = serialize_audit(&empty.audit_trail)?;
            let len = b.len() as u64;
            entries.push((META_TAINT_AUDIT.to_string(), b));
            Some(len)
        } else {
            None
        };
        let alerts_cleared = if guard.tracker.alerts_bytes > 0 || !guard.state.alerts.is_empty() {
            let b = serialize_alerts(&empty.alerts)?;
            let len = b.len() as u64;
            entries.push((META_TAINT_ALERTS.to_string(), b));
            Some(len)
        } else {
            None
        };
        let seq_cleared = if guard.tracker.seq_bytes > 0 || guard.state.next_object_version > 0 {
            let b = 0u64.to_be_bytes().to_vec();
            let len = b.len() as u64;
            entries.push((META_TAINT_SEQ.to_string(), b));
            Some(len)
        } else {
            None
        };
        let mut cleared_buckets = Vec::new();
        for idx in 0..TAINT_BUCKET_COUNT {
            if guard.tracker.bucket_bytes[idx] > 0 || !guard.state.buckets[idx].is_empty() {
                entries.push((taint_bucket_key(idx), empty_bucket_bytes.clone()));
                cleared_buckets.push((idx, empty_bucket_len));
            }
        }
        let written_bytes: u64 = entries.iter().map(|(_, v)| v.len() as u64).sum();
        self.log.set_meta_batch(entries)?;
        guard.state = empty;
        guard.tracker.apply(&StagedSizeUpdate::Sharded {
            core: Some(core_len),
            audit: audit_cleared,
            alerts: alerts_cleared,
            seq: seq_cleared,
            buckets: cleared_buckets,
            cleared_full_sync: true,
        });
        let total = guard
            .tracker
            .total_bytes(false, guard.state.core.nonempty_buckets);
        self.persisted_bytes.store(total, Ordering::Relaxed);
        self.written_bytes_total
            .fetch_add(written_bytes, Ordering::Relaxed);
        Ok(())
    }

    /// Returns whether any runtime taint, object, channel, or audit state exists.
    pub(crate) fn has_any_state(&self) -> bool {
        !self.read_locked().state.is_empty()
    }

    /// Snapshots the currently tracked `(encoded_object_key, version)` for `normalized_path`.
    pub(crate) fn snapshot_fs_path_object(&self, normalized_path: &str) -> Option<(String, u64)> {
        self.read_locked()
            .state
            .snapshot_fs_path_object(normalized_path)
    }

    /// Verifies that none of `task_ids` is a closed non-default task (`403 DELEGATION_REVOKED`).
    pub(crate) fn ensure_tasks_not_closed<T: TaskIdsArg>(
        &self,
        task_ids: T,
    ) -> Result<(), ApiError> {
        let norm_tasks = task_ids.into_normalized_task_ids();
        let locked = self.read_locked();
        for tid in &norm_tasks {
            locked.state.ensure_task_not_closed(tid)?;
        }
        Ok(())
    }

    fn stage_mutate<T, F>(&self, mutator: F) -> Result<(T, StagedTaintCommit), ApiError>
    where
        F: FnOnce(&mut StagedTaintMut<'_>) -> Result<T, ApiError>,
    {
        let locked = self.read_locked();
        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(&locked.state, &self.state_clone_count);
        drop(locked);
        let output = mutator(&mut staged)?;
        let commit = self.finalize_staged(staged, &tracker)?;
        Ok((output, commit))
    }

    fn mutate_and_persist<T, F>(&self, mutator: F) -> Result<T, ApiError>
    where
        F: FnOnce(&mut StagedTaintMut<'_>) -> Result<(bool, T), ApiError>,
    {
        let mut guard = self.write_locked();
        let mut staged = StagedTaintMut::from_state(&guard.state, &self.state_clone_count);
        let (changed, output) = mutator(&mut staged)?;
        if changed {
            let mut commit = self.finalize_staged(staged, &guard.tracker)?;
            let entries = commit.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            guard.state = commit.state;
            guard.tracker.apply(&commit.size_update);
            let total = guard.tracker.total_bytes(
                self.bench_options.monolithic_taint_meta,
                guard.state.core.nonempty_buckets,
            );
            self.persisted_bytes.store(total, Ordering::Relaxed);
            self.written_bytes_total
                .fetch_add(commit.written_bytes, Ordering::Relaxed);
        }
        Ok(output)
    }

    fn task_exceeded_ttl(&self, state: &TaintState, task_id: &str, now_ns: i64) -> bool {
        if task_id == DEFAULT_TASK_ID {
            return false;
        }
        // Check `quarantined_tasks` BEFORE `closed_tasks` so closing a
        // timed-out task never clears its quarantine status.
        if state.core.quarantined_tasks.contains(task_id) {
            return true;
        }
        if state.core.closed_tasks.contains_key(task_id) {
            return false;
        }
        let Some(&opened_ns) = state.core.task_opened_ns.get(task_id) else {
            return false;
        };
        let max_ttl_ns =
            i128::from(self.controls.max_task_ttl_secs).saturating_mul(i128::from(NANOS_PER_SEC));
        i128::from(now_ns) - i128::from(opened_ns) > max_ttl_ns
    }

    /// Computes outbound payload `(payload_conf, payload_integ)` separated from principal taint.
    ///
    /// For digest-bound explicitly declassified `agent:message` / `agent:handoff` payloads,
    /// `payload_conf` reflects the approved payload's confidentiality while ALWAYS preserving
    /// the sender's integrity defect tags in `payload_integ`. For standard outbound actions
    /// (`http:request`, `net:connect`, `websocket:connect`, `mcp:call`, etc.), `payload_*`
    /// defaults to the principal's taint label (joined with any tracked message digest).
    #[allow(clippy::too_many_arguments)]
    fn compute_payload_label(
        &self,
        state: &TaintState,
        principal_label: &TaintLabel,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        allow_message_declass_override: bool,
    ) -> TaintLabel {
        let msg_sha = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| input_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let allow_msg_declass = allow_message_declass_override
            && matches!(action, ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE);
        let mut payload = if allow_msg_declass
            && let Some(sha) = msg_sha
            && let Some(msg) = state.get_object(&ObjectKey::Message(sha.to_string()))
            && msg.explicitly_declassified
        {
            TaintLabel {
                conf: msg.label.conf.clone(),
                integ: principal_label
                    .integ
                    .union(&msg.label.integ)
                    .cloned()
                    .collect(),
            }
        } else {
            let mut merged = principal_label.clone();
            if let Some(sha) = msg_sha
                && let Some(msg) = state.get_object(&ObjectKey::Message(sha.to_string()))
            {
                merged.join_in_place(&msg.label);
            }
            merged
        };
        payload.normalize();
        payload
    }

    /// Computes read-only IFC context (`conf`, `integ`, `payload_*`, `res_conf`, `res_integ`,
    /// `taint_version`, `quarantined`) for `(agent_id, action, event)` before Cedar evaluation.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_decide(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_id: &str,
        now_ns: i64,
    ) -> Result<TaintInspectOutcome, ApiError> {
        self.inspect_decide_tasks(
            agent_id,
            group_id,
            action,
            event,
            envelope,
            &[task_id],
            now_ns,
        )
    }

    /// Stages newly triggered TTL quarantines across `agent_id`'s active tasks and supplied
    /// `task_ids` without writing to disk or publishing to memory.
    pub(crate) fn stage_quarantine_tasks(
        &self,
        agent_id: &str,
        workspace_id: Option<&str>,
        task_ids: &[&str],
        now_ns: i64,
    ) -> Result<(Vec<String>, Option<StagedTaintCommit>), ApiError> {
        let explicit_tasks = normalize_task_id_list(task_ids.iter().copied());
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &explicit_tasks {
            state.ensure_task_not_closed(tid)?;
        }

        let mut tasks_to_check: BTreeSet<String> = explicit_tasks.into_iter().collect();
        for active_tid in state.active_tasks_for_agent(agent_id) {
            tasks_to_check.insert(active_tid);
        }
        let newly_exceeded: Vec<String> = tasks_to_check
            .iter()
            .filter(|tid| {
                self.task_exceeded_ttl(state, tid, now_ns)
                    && !state.core.quarantined_tasks.contains(tid.as_str())
            })
            .cloned()
            .collect();

        if newly_exceeded.is_empty() {
            return Ok((Vec::new(), None));
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(state, &self.state_clone_count);
        drop(locked);
        let mut changed = false;
        let mut agents = BTreeSet::new();
        for tid in &newly_exceeded {
            if self.task_exceeded_ttl(&staged.state, tid, now_ns)
                && staged.core_mut().quarantined_tasks.insert(tid.clone())
            {
                changed = true;
                staged.push_alert(TaintAlert::new(
                    format!(
                        "task '{tid}' exceeded max_task_ttl ({}s) and entered quarantine",
                        self.controls.max_task_ttl_secs
                    ),
                    Some(agent_id.to_string()),
                    workspace_id.map(ToString::to_string),
                    Some(tid.clone()),
                ));
                agents.insert(agent_id.to_string());
                for a in staged.state.agents_in_task(tid) {
                    agents.insert(a);
                }
            }
        }
        if !changed {
            return Ok((Vec::new(), None));
        }
        staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);
        let commit = self.finalize_staged(staged, &tracker)?;
        Ok((agents.into_iter().collect(), Some(commit)))
    }

    /// Read-only pre-check for  read-lock fast path: returns `Ok(true)` if any active or
    /// explicit task exceeded `max_task_ttl` and needs a durable quarantine transition under the
    /// write lock.
    pub(crate) fn has_pending_quarantine(
        &self,
        agent_id: &str,
        task_ids: &[&str],
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        let explicit_tasks = normalize_task_id_list(task_ids.iter().copied());
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &explicit_tasks {
            state.ensure_task_not_closed(tid)?;
        }
        for tid in &explicit_tasks {
            if self.task_exceeded_ttl(state, tid, now_ns)
                && !state.core.quarantined_tasks.contains(tid.as_str())
            {
                return Ok(true);
            }
        }
        for active_tid in state.active_tasks_for_agent(agent_id) {
            if self.task_exceeded_ttl(state, &active_tid, now_ns)
                && !state.core.quarantined_tasks.contains(active_tid.as_str())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Read-only pre-check for  read-lock fast path: returns `Ok(Some(ver))` when
    /// `stage_prepropagate_on_allow_with_override` would be a zero-mutation no-op.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepropagate_noop_version<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Result<Option<u64>, ApiError> {
        validate_fs_event_paths(action, event, envelope)?;
        let classifier = self.classifier();
        let norm_tasks = task_ids.into_normalized_task_ids();
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &norm_tasks {
            state.ensure_task_not_closed(tid)?;
        }
        Ok(self.prepropagate_would_be_noop(
            &classifier,
            state,
            agent_id,
            &norm_tasks,
            action,
            event,
            envelope,
            allow_message_declass_override,
            extra_source,
        ))
    }

    /// Returns `true` only when an `fs:read` of `event`'s path is provably label-free: the
    /// read's IFC delta is empty, no tracked object, path index entry, declassification digest,
    /// or labeled mount covers the path or `envelope.file_meta`, and no configured registry
    /// selector or legacy source rule matches the path. Any parse failure returns `false`.
    pub(crate) fn fs_read_is_label_free(
        &self,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> bool {
        if action != ACTION_FS_READ || validate_fs_event_paths(action, event, envelope).is_err() {
            return false;
        }
        let Some(path) = input_str(event, "path").and_then(normalize_path) else {
            return false;
        };
        let classifier = self.classifier();
        if classifier.is_dynamic_fs_path(&path) {
            return false;
        }
        let ev_cls = self.classify_event(&classifier, action, event, envelope);
        if !ev_cls.content_label.is_empty()
            || !ev_cls.metadata_label.is_empty()
            || !ev_cls.res_tags.is_empty()
        {
            return false;
        }
        let locked = self.read_locked();
        let state = &locked.state;
        let has_entry =
            |key: &ObjectKey| state.contains_object(key) || state.contains_declassified_hash(key);
        if envelope
            .and_then(|e| e.file_meta)
            .map(ObjectKey::from)
            .is_some_and(|key| has_entry(&key))
            || state.contains_path_index(&path)
            || has_entry(&ObjectKey::Path(path.clone()))
            || state
                .core
                .mount_objects
                .keys()
                .any(|prefix| path_under_mount(&path, prefix))
        {
            return false;
        }
        self.compute_fs_read_delta(&classifier, state, action, event, envelope, None)
            .is_empty()
    }

    /// Read-only pre-check for  read-lock fast path on `/v1/record`: returns `Ok(true)`
    /// when `stage_apply_on_record` would be a zero-mutation no-op.
    #[cfg(test)]
    pub(crate) fn record_is_noop<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
    ) -> Result<bool, ApiError> {
        self.record_is_noop_with_source(agent_id, action, kind, event, envelope, task_ids, None)
    }

    /// Read-only pre-check for `/v1/record`, accounting for dynamic resource-group source labels.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_is_noop_with_source<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        extra_source: Option<&TaintLabel>,
    ) -> Result<bool, ApiError> {
        validate_fs_event_paths(action, event, envelope)?;
        let classifier = self.classifier();
        let norm_tasks = task_ids.into_normalized_task_ids();
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &norm_tasks {
            state.ensure_task_not_closed(tid)?;
        }
        if kind == KIND_ERROR || kind != KIND_RESPONSE {
            return Ok(true);
        }
        if self.bench_options.skip_pre_allow_taint() {
            return Ok(false);
        }
        if !matches!(
            action,
            ACTION_FS_READ
                | ACTION_FS_WRITE
                | ACTION_FS_DELETE
                | ACTION_HTTP_REQUEST
                | ACTION_MCP_CALL
                | ACTION_FS_MOVE
        ) && !is_mcp_action(action, event)
        {
            return Ok(true);
        }
        Ok(self.record_would_be_noop(
            &classifier,
            state,
            agent_id,
            &norm_tasks,
            action,
            event,
            envelope,
            None,
            extra_source,
        ))
    }

    /// Computes read-only IFC context after any newly triggered TTL quarantines have already
    /// been atomically committed.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_decide_readonly(
        &self,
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
        let _ = group_id;
        validate_fs_event_paths(action, event, envelope)?;
        let classifier = self.classifier();
        let explicit_tasks = normalize_task_id_list(task_ids.iter().copied());
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &explicit_tasks {
            state.ensure_task_not_closed(tid)?;
        }

        let mut tasks_to_check: BTreeSet<String> = explicit_tasks.into_iter().collect();
        for active_tid in state.active_tasks_for_agent(agent_id) {
            tasks_to_check.insert(active_tid);
        }
        let quarantined = tasks_to_check
            .iter()
            .any(|tid| self.task_exceeded_ttl(state, tid, now_ns));
        let (principal_label, taint_version) = state.principal_active_union(agent_id);
        let (res_label, has_res_obj) =
            self.inspect_resource_label(&classifier, state, action, event, envelope, extra_source);
        let payload_label = self.compute_payload_label(
            state,
            &principal_label,
            action,
            event,
            envelope,
            allow_message_declass_override,
        );

        let resource_conf = if has_res_obj || !res_label.conf.is_empty() {
            Some(res_label.conf)
        } else {
            None
        };
        let resource_integ = if has_res_obj || !res_label.integ.is_empty() {
            Some(res_label.integ)
        } else {
            None
        };

        Ok(TaintInspectOutcome {
            principal_conf: principal_label.conf,
            principal_integ: principal_label.integ,
            payload_conf: payload_label.conf,
            payload_integ: payload_label.integ,
            resource_conf,
            resource_integ,
            taint_version,
            quarantined,
            newly_quarantined_agents: Vec::new(),
        })
    }

    /// Inspects IFC state across `agent_id`'s global active `ctx_epoch` union and ALL supplied
    /// `task_ids`, persisting newly triggered task TTL quarantines durably.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_decide_tasks(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: &[&str],
        now_ns: i64,
    ) -> Result<TaintInspectOutcome, ApiError> {
        let (newly_quarantined_agents, staged) =
            self.stage_quarantine_tasks(agent_id, Some(group_id), task_ids, now_ns)?;
        if let Some(mut commit) = staged {
            let entries = commit.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.commit_staged_taint(commit);
        }
        let mut outcome = self.inspect_decide_readonly(
            agent_id, group_id, action, event, envelope, task_ids, now_ns, true, None,
        )?;
        outcome.newly_quarantined_agents = newly_quarantined_agents;
        Ok(outcome)
    }

    /// Read-only upstream IFC snapshot used to populate `context.dbox` for stateless `Cedar_nt`
    /// evaluation of an upstream delegator.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_upstream_for_cedar_nt(
        &self,
        up_agent: &str,
        _up_group: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_id: &str,
        now_ns: i64,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> UpstreamTaintSnapshot {
        let classifier = self.classifier();
        let locked = self.read_locked();
        let state = &locked.state;
        let norm_task = normalize_task_id(task_id);
        let mut quarantined = self.task_exceeded_ttl(state, &norm_task, now_ns);
        if !quarantined {
            quarantined = state
                .active_tasks_for_agent(up_agent)
                .iter()
                .any(|tid| self.task_exceeded_ttl(state, tid, now_ns));
        }
        let (principal_label, _) = state.principal_active_union(up_agent);
        let (res_label, has_res_obj) =
            self.inspect_resource_label(&classifier, state, action, event, envelope, extra_source);
        let payload_label = self.compute_payload_label(
            state,
            &principal_label,
            action,
            event,
            envelope,
            allow_message_declass_override,
        );
        let resource_conf = if has_res_obj || !res_label.conf.is_empty() {
            Some(res_label.conf)
        } else {
            None
        };
        let resource_integ = if has_res_obj || !res_label.integ.is_empty() {
            Some(res_label.integ)
        } else {
            None
        };
        UpstreamTaintSnapshot {
            principal_conf: principal_label.conf,
            principal_integ: principal_label.integ,
            payload_conf: payload_label.conf,
            payload_integ: payload_label.integ,
            resource_conf,
            resource_integ,
            quarantined,
        }
    }

    fn inspect_resource_label(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        extra_source: Option<&TaintLabel>,
    ) -> (TaintLabel, bool) {
        let mut label = TaintLabel::empty();
        let ev_cls = self.classify_event(classifier, action, event, envelope);

        if is_fs_action(action) {
            let path = if action == ACTION_FS_MOVE {
                envelope
                    .and_then(|e| e.move_src.as_deref())
                    .or_else(|| input_str(event, "path"))
                    .and_then(normalize_path)
            } else {
                input_str(event, "path").and_then(normalize_path)
            };
            let file_sha = envelope
                .and_then(|e| e.file_content_sha256.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (tracked, matched_declass, declass_coverage) = lookup_fs_object_with_declass(
                state,
                path.as_deref(),
                envelope.and_then(|e| e.file_meta),
                file_sha,
            );
            let metadata_only = !self.bench_options.disable_precision_escapes()
                && action == ACTION_FS_READ
                && is_metadata_only_read(event);
            if metadata_only {
                label.join_in_place(&filter_meta_only(&tracked));
                label.join_in_place(&ev_cls.metadata_label);
                if let Some(extra) = extra_source {
                    label.join_in_place(&filter_meta_only(extra));
                }
            } else {
                label.join_in_place(&tracked);
                apply_static_fs_label_with_declass(
                    &mut label,
                    &ev_cls.content_label,
                    extra_source,
                    matched_declass,
                    declass_coverage.as_ref(),
                );
            }
            return (label, true);
        }

        if action == ACTION_SHELL_SPAWN {
            for cred in input_string_list(event, "credential_reads") {
                let trimmed = cred.trim();
                if !trimmed.is_empty() {
                    label.conf.insert(format!("secret:cred:{trimmed}"));
                }
            }
            label.join_in_place(&ev_cls.content_label);
            label.normalize();
            return (label, false);
        }

        if is_mcp_action(action, event) {
            label.join_in_place(&ev_cls.content_label);
            if let Some(extra) = extra_source {
                label.join_in_place(extra);
            }
            label.normalize();
            return (label, false);
        }

        if action == ACTION_HTTP_REQUEST
            && let Some(host) = input_str(event, "host")
        {
            let norm_host = normalize_host(host);
            let norm_path = normalize_http_path(input_str(event, "path").unwrap_or("/"));
            if let Some((_, StoreOp::Read)) = ev_cls.external_store
                && let Some(rec) = state.get_object(&ObjectKey::External {
                    host: norm_host,
                    path: norm_path,
                })
            {
                label.join_in_place(&rec.label);
            }
            label.join_in_place(&ev_cls.content_label);
            if let Some(extra) = extra_source {
                label.join_in_place(extra);
            }
        } else if matches!(action, ACTION_NET_CONNECT | ACTION_WEBSOCKET_CONNECT) {
            label.join_in_place(&ev_cls.content_label);
            if let Some(extra) = extra_source {
                label.join_in_place(extra);
            }
        }

        if let Some(sha) = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| input_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(rec) = state.get_object(&ObjectKey::Message(sha.to_string()))
        {
            label.join_in_place(&rec.label);
        }

        (label, false)
    }

    fn compute_fs_read_delta_with_match(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        extra_source: Option<&TaintLabel>,
    ) -> (TaintLabel, bool) {
        let path = input_str(event, "path").and_then(normalize_path);
        let file_sha = envelope
            .and_then(|e| e.file_content_sha256.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (tracked, matched_declass, declass_coverage) = lookup_fs_object_with_declass(
            state,
            path.as_deref(),
            envelope.and_then(|e| e.file_meta),
            file_sha,
        );
        let ev_cls = self.classify_event(classifier, action, event, envelope);
        let mut delta = TaintLabel::empty();
        if !self.bench_options.disable_precision_escapes() && is_metadata_only_read(event) {
            delta.join_in_place(&filter_meta_only(&tracked));
            delta.join_in_place(&ev_cls.metadata_label);
            if let Some(extra) = extra_source {
                delta.join_in_place(&filter_meta_only(extra));
            }
        } else {
            delta.join_in_place(&tracked);
            apply_static_fs_label_with_declass(
                &mut delta,
                &ev_cls.content_label,
                extra_source,
                matched_declass,
                declass_coverage.as_ref(),
            );
        }
        (delta, matched_declass)
    }

    fn compute_fs_read_delta(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        extra_source: Option<&TaintLabel>,
    ) -> TaintLabel {
        self.compute_fs_read_delta_with_match(
            classifier,
            state,
            action,
            event,
            envelope,
            extra_source,
        )
        .0
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_fs_read_record_drift(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        agent_id: &str,
        norm_tasks: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        extra_source: Option<&TaintLabel>,
    ) -> (TaintLabel, Option<TaintAlert>) {
        let file_sha = envelope
            .and_then(|e| e.file_content_sha256.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let drift_unverifiable = envelope.is_some_and(|e| e.file_hash_drift_unverifiable);
        if file_sha.is_none() && !drift_unverifiable {
            return (TaintLabel::empty(), None);
        }
        let file_meta = envelope.and_then(|e| e.file_meta);
        let (delta, matched_declass) = if drift_unverifiable {
            let mut conservative_env = envelope.cloned().unwrap_or_default();
            conservative_env.file_content_sha256 = None;
            self.compute_fs_read_delta_with_match(
                classifier,
                state,
                action,
                event,
                Some(&conservative_env),
                extra_source,
            )
        } else {
            self.compute_fs_read_delta_with_match(
                classifier,
                state,
                action,
                event,
                envelope,
                extra_source,
            )
        };
        let path = input_str(event, "path").and_then(normalize_path);
        let meta_key = file_meta.map(ObjectKey::from);
        let has_hash_mismatch = file_sha.is_some_and(|actual_sha| {
            let key_mismatches = |k: &ObjectKey| {
                state
                    .get_declassified_hash(k)
                    .is_some_and(|(approved_sha, _)| approved_sha != actual_sha)
            };
            meta_key.as_ref().is_some_and(key_mismatches)
                || path.as_deref().is_some_and(|p| {
                    state.get_path_index(p).is_some_and(key_mismatches)
                        || key_mismatches(&ObjectKey::Path(p.to_string()))
                })
        });
        let needs_join =
            !delta.is_empty() && !principal_tasks_already_hold(state, agent_id, norm_tasks, &delta);
        let alert = if drift_unverifiable || has_hash_mismatch || (!matched_declass && needs_join) {
            let path_display = path.as_deref().unwrap_or("<unknown>");
            let primary_task = norm_tasks
                .first()
                .map(String::as_str)
                .unwrap_or(DEFAULT_TASK_ID);
            Some(TaintAlert::new(
                format!(
                    "fs_read_declass_toctou: agent '{agent_id}' task '{primary_task}' path '{path_display}' post-read hash drift detected"
                ),
                Some(agent_id.to_string()),
                extract_entity_id(event, "resource"),
                Some(primary_task.to_string()),
            ))
        } else {
            None
        };
        (delta, alert)
    }

    fn compute_shell_spawn_delta(
        &self,
        classifier: &WorldClassifier,
        action: &str,
        event: &Event,
    ) -> TaintLabel {
        let mut delta = TaintLabel::empty();
        for cred in input_string_list(event, "credential_reads") {
            let trimmed = cred.trim();
            if !trimmed.is_empty() {
                delta.conf.insert(format!("secret:cred:{trimmed}"));
            }
        }
        let ev_cls = self.classify_event(classifier, action, event, None);
        delta.join_in_place(&ev_cls.content_label);
        if !delta.is_empty() {
            delta.normalize();
        }
        delta
    }

    #[allow(clippy::too_many_arguments)]
    fn prepropagate_would_be_noop(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        agent_id: &str,
        norm_tasks: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Option<u64> {
        if !tasks_and_principal_ready(state, agent_id, norm_tasks) {
            return None;
        }
        let ver = state.principal_active_union(agent_id).1;
        let ev_cls = self.classify_event(classifier, action, event, envelope);
        match action {
            ACTION_FS_READ => {
                let delta = self.compute_fs_read_delta(
                    classifier,
                    state,
                    action,
                    event,
                    envelope,
                    extra_source,
                );
                principal_tasks_already_hold(state, agent_id, norm_tasks, &delta).then_some(ver)
            }
            ACTION_FS_WRITE => {
                if input_str(event, "operation") == Some("symlink") {
                    return Some(ver);
                }
                let Some(path) = input_str(event, "path").and_then(normalize_path) else {
                    return Some(ver);
                };
                if !state.principal_active_union_label(agent_id).is_empty() {
                    return None;
                }
                let meta = envelope.and_then(|e| e.file_meta);
                if meta.is_some() && fs_path_has_static_tags(classifier, &path) {
                    return None;
                }
                let meta_key = meta.map(ObjectKey::from);
                let path_key = ObjectKey::Path(path.clone());
                let indexed_key = state.get_path_index(&path);
                let has_existing = meta_key.as_ref().is_some_and(|k| {
                    state.contains_object(k) || state.contains_declassified_hash(k)
                }) || indexed_key.is_some_and(|k| {
                    state.contains_object(k) || state.contains_declassified_hash(k)
                }) || state.contains_object(&path_key)
                    || state.contains_declassified_hash(&path_key);
                (!has_existing).then_some(ver)
            }
            ACTION_HTTP_REQUEST => {
                let mut src_delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    src_delta.join_in_place(extra);
                }
                if !principal_tasks_already_hold(state, agent_id, norm_tasks, &src_delta) {
                    return None;
                }
                if let Some(host) = input_str(event, "host") {
                    let sender_label = state.principal_active_union_label(agent_id);
                    if let Some(ref peer) = ev_cls.peer {
                        if !tasks_and_principal_ready(state, &peer.agent_id, norm_tasks)
                            || !principal_tasks_already_hold(
                                state,
                                &peer.agent_id,
                                norm_tasks,
                                &sender_label,
                            )
                        {
                            return None;
                        }
                        let peer_label = state.principal_active_union_label(&peer.agent_id);
                        if !principal_tasks_already_hold(state, agent_id, norm_tasks, &peer_label) {
                            return None;
                        }
                    }
                    let norm_host = normalize_host(host);
                    let norm_path = normalize_http_path(input_str(event, "path").unwrap_or("/"));
                    if let Some((_, store_op)) = ev_cls.external_store {
                        let ext_key = ObjectKey::External {
                            host: norm_host,
                            path: norm_path,
                        };
                        if store_op == StoreOp::Write && !sender_label.is_empty() {
                            let mut norm_sender = sender_label.clone();
                            norm_sender.normalize();
                            let already = state.get_object(&ext_key).is_some_and(|rec| {
                                norm_sender.leq(&rec.label) && rec.provenance.contains(agent_id)
                            });
                            if !already {
                                return None;
                            }
                        }
                        if store_op == StoreOp::Read
                            && let Some(rec) = state.get_object(&ext_key)
                            && !rec.label.is_empty()
                            && !principal_tasks_already_hold(
                                state, agent_id, norm_tasks, &rec.label,
                            )
                        {
                            return None;
                        }
                    }
                }
                Some(ver)
            }
            ACTION_SHELL_SPAWN => {
                let delta = self.compute_shell_spawn_delta(classifier, action, event);
                if !principal_tasks_already_hold(state, agent_id, norm_tasks, &delta) {
                    return None;
                }
                let p_label = state.principal_active_union_label(agent_id);
                if p_label.is_empty() {
                    return Some(ver);
                }
                let mut norm_p = p_label;
                norm_p.normalize();
                let mounts = collect_shell_spawn_mounts(event, envelope);
                let all_mounts_unchanged = mounts.into_iter().all(|root| {
                    state.core.mount_objects.get(&root).is_some_and(|rec| {
                        norm_p.leq(&rec.label) && rec.provenance.contains(agent_id)
                    })
                });
                all_mounts_unchanged.then_some(ver)
            }
            act if is_mcp_action(act, event) => {
                let mut delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    delta.join_in_place(extra);
                }
                principal_tasks_already_hold(state, agent_id, norm_tasks, &delta).then_some(ver)
            }
            ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE => {
                if !principal_tasks_already_hold(state, agent_id, norm_tasks, &ev_cls.content_label)
                {
                    return None;
                }
                let sender_label = state.principal_active_union_label(agent_id);
                let content_sha = envelope
                    .and_then(|e| e.content_sha256.as_deref())
                    .or_else(|| input_str(event, "content_sha256"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let msg_key = content_sha.map(|sha| ObjectKey::Message(sha.to_string()));
                let existing_msg = msg_key.as_ref().and_then(|k| state.get_object(k));
                let is_explicit_declass_msg = allow_message_declass_override
                    && existing_msg.is_some_and(|rec| rec.explicitly_declassified);

                let mut payload_label = if let Some(existing) = existing_msg
                    && is_explicit_declass_msg
                {
                    TaintLabel {
                        conf: existing.label.conf.clone(),
                        integ: sender_label
                            .integ
                            .union(&existing.label.integ)
                            .cloned()
                            .collect(),
                    }
                } else {
                    let mut merged = sender_label;
                    if let Some(existing) = existing_msg {
                        merged.join_in_place(&existing.label);
                    }
                    merged
                };
                payload_label.normalize();

                if let (Some(sha), Some(mk)) = (content_sha, msg_key.as_ref()) {
                    if !payload_label.is_empty() && !is_explicit_declass_msg {
                        let already_recorded = existing_msg.is_some_and(|rec| {
                            payload_label.leq(&rec.label)
                                && rec.provenance.contains(agent_id)
                                && rec.content_sha256.as_deref() == Some(sha)
                        });
                        if !already_recorded {
                            return None;
                        }
                    }
                    if (!payload_label.is_empty() || is_explicit_declass_msg)
                        && let Some(msg_id) = input_str(event, "message_id")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        && state.get_object_index(msg_id) != Some(mk)
                    {
                        return None;
                    }
                }

                let Some(to_agent) = input_str(event, "to_agent")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(ver);
                };

                let mut target_tasks: Vec<String> = norm_tasks.to_vec();
                if let Some(tid) = input_str(event, "task_id")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !target_tasks.iter().any(|existing| existing == tid)
                {
                    target_tasks.push(tid.to_string());
                }
                for target_task in &target_tasks {
                    if state.ensure_task_not_closed(target_task).is_err() {
                        return None;
                    }
                }
                if !tasks_and_principal_ready(state, to_agent, &target_tasks) {
                    return None;
                }

                if !self.bench_options.disable_precision_escapes()
                    && let Some((ch_name, bits, max_bits)) =
                        resolve_typed_channel_bits(classifier, event, envelope, &payload_label)
                    && bits > 0.0
                {
                    let ch_key = TypedChannelKey {
                        agent_id: agent_id.to_string(),
                        epoch: state.current_epoch(agent_id),
                        channel: ch_name,
                    };
                    let used = state
                        .core
                        .typed_channel_bits
                        .get(&ch_key)
                        .copied()
                        .unwrap_or(0.0);
                    if used + bits <= max_bits {
                        return None;
                    }
                }

                principal_tasks_already_hold(state, to_agent, &target_tasks, &payload_label)
                    .then_some(ver)
            }
            ACTION_FS_MOVE => None,
            _ => principal_tasks_already_hold(state, agent_id, norm_tasks, &ev_cls.content_label)
                .then_some(ver),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_prepropagate_mutations(
        &self,
        classifier: &WorldClassifier,
        staged: &mut StagedTaintMut<'_>,
        agent_id: &str,
        norm_tasks: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        now_ns: i64,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Result<bool, ApiError> {
        let mut changed = false;
        let event_workspace = dbox_proto::extract_entity_id(event, "resource");
        for tid in norm_tasks {
            if tid != DEFAULT_TASK_ID {
                let newly_opened = staged.ensure_task_opened(tid, now_ns)?;
                changed |= newly_opened;
                changed |= staged.ensure_principal(agent_id, tid, now_ns)?;
                if let Some(ref ws) = event_workspace
                    && !ws.is_empty()
                    && !staged
                        .state
                        .core
                        .task_workspaces
                        .get(tid)
                        .is_some_and(|set| set.contains(ws))
                {
                    staged
                        .core_mut()
                        .task_workspaces
                        .entry(tid.clone())
                        .or_default()
                        .insert(ws.clone());
                    changed = true;
                }
            }
        }
        let ev_cls = self.classify_event(classifier, action, event, envelope);

        match action {
            ACTION_FS_READ => {
                let delta = self.compute_fs_read_delta(
                    classifier,
                    &staged.state,
                    action,
                    event,
                    envelope,
                    extra_source,
                );
                if !delta.is_empty() {
                    changed |= staged.join_principal_tasks(agent_id, norm_tasks, &delta, now_ns)?;
                }
            }
            ACTION_FS_WRITE => {
                if input_str(event, "operation") != Some("symlink")
                    && let Some(path) = input_str(event, "path").and_then(normalize_path)
                {
                    let p_label = staged.state.principal_active_union_label(agent_id);
                    let meta = envelope.and_then(|e| e.file_meta);
                    let static_tagged =
                        meta.is_some() && fs_path_has_static_tags(classifier, &path);
                    if !p_label.is_empty() || static_tagged {
                        changed |= write_fs_object(
                            staged,
                            self.controls.max_objects,
                            &path,
                            meta,
                            &p_label,
                            agent_id,
                            now_ns,
                        )?;
                    } else {
                        let mut existing_keys = BTreeSet::new();
                        if let Some(m) = meta {
                            existing_keys.insert(ObjectKey::from(m));
                        }
                        if let Some(indexed) = staged.state.get_path_index(&path) {
                            existing_keys.insert(indexed.clone());
                        }
                        existing_keys.insert(ObjectKey::Path(path));
                        for k in existing_keys {
                            if staged.state.contains_object(&k) {
                                let next_ver = staged.alloc_object_version();
                                let rec = staged.get_object_mut(&k).expect("checked above");
                                rec.version = next_ver;
                                rec.updated_ns = now_ns;
                                rec.content_sha256 = None;
                                rec.explicitly_declassified = false;
                                changed = true;
                            }
                            if staged.remove_declassified_hash(&k).is_some() {
                                changed = true;
                            }
                        }
                    }
                }
            }
            ACTION_FS_MOVE => {
                changed |=
                    self.propagate_fs_move(classifier, staged, agent_id, event, envelope, now_ns)?;
            }
            ACTION_SHELL_SPAWN => {
                let delta = self.compute_shell_spawn_delta(classifier, action, event);
                if !delta.is_empty() {
                    changed |= staged.join_principal_tasks(agent_id, norm_tasks, &delta, now_ns)?;
                }
                let p_label = staged.state.principal_active_union_label(agent_id);
                if !p_label.is_empty() {
                    for root in collect_shell_spawn_mounts(event, envelope) {
                        changed |= staged.insert_or_join_object(
                            self.controls.max_objects,
                            ObjectKey::Mount(root),
                            &p_label,
                            Some(agent_id),
                            false,
                            false,
                            now_ns,
                        )?;
                    }
                }
            }
            ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE => {
                changed |= self.propagate_a2a(
                    classifier,
                    staged,
                    agent_id,
                    norm_tasks,
                    action,
                    event,
                    envelope,
                    now_ns,
                    allow_message_declass_override,
                )?;
            }
            ACTION_HTTP_REQUEST => {
                changed |= self.propagate_http_request(
                    classifier,
                    staged,
                    agent_id,
                    norm_tasks,
                    action,
                    event,
                    now_ns,
                    extra_source,
                )?;
            }
            act if is_mcp_action(act, event) => {
                let mut delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    delta.join_in_place(extra);
                }
                if !delta.is_empty() {
                    changed |= staged.join_principal_tasks(agent_id, norm_tasks, &delta, now_ns)?;
                }
            }
            _ => {
                if !ev_cls.content_label.is_empty() {
                    changed |= staged.join_principal_tasks(
                        agent_id,
                        norm_tasks,
                        &ev_cls.content_label,
                        now_ns,
                    )?;
                }
            }
        }
        Ok(changed)
    }

    /// Stages pre-propagation of taint labels across all active `task_ids` before `decide`
    /// returns `Allow`, returning `(updated_monotonic_union_version, optional_staged_commit)`.
    ///
    /// Performs zero clones and zero writes when no taint state changes (including clean
    /// `"default"` requests, clean A2A handoff/message, and already-tainted non-default tasks
    /// repeating unchanged reads).
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(crate) fn stage_prepropagate_on_allow<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        now_ns: i64,
    ) -> Result<(u64, Option<StagedTaintCommit>), ApiError> {
        self.stage_prepropagate_on_allow_with_override(
            agent_id, group_id, action, event, envelope, task_ids, now_ns, true, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_prepropagate_on_allow_with_override<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        now_ns: i64,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Result<(u64, Option<StagedTaintCommit>), ApiError> {
        let _ = group_id;
        validate_fs_event_paths(action, event, envelope)?;
        let classifier = self.classifier();
        let norm_tasks = task_ids.into_normalized_task_ids();

        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &norm_tasks {
            state.ensure_task_not_closed(tid)?;
        }

        if let Some(ver) = self.prepropagate_would_be_noop(
            &classifier,
            state,
            agent_id,
            &norm_tasks,
            action,
            event,
            envelope,
            allow_message_declass_override,
            extra_source,
        ) {
            return Ok((ver, None));
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(state, &self.state_clone_count);
        drop(locked);

        let changed = self.apply_prepropagate_mutations(
            &classifier,
            &mut staged,
            agent_id,
            &norm_tasks,
            action,
            event,
            envelope,
            now_ns,
            allow_message_declass_override,
            extra_source,
        )?;

        let version = staged.state.principal_active_union(agent_id).1;
        if !changed {
            return Ok((version, None));
        }

        staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);
        let commit = self.finalize_staged(staged, &tracker)?;
        Ok((version, Some(commit)))
    }

    /// Pre-propagates taint labels before `decide` returns `Allow`, committing to durable
    /// metadata before returning the updated principal version.
    ///
    /// Rolls back all in-memory changes atomically on storage failure (`503 STORAGE_UNAVAILABLE`)
    /// and rejects new object allocations at `config.max_objects` (`429 TAINT_CAPACITY_EXCEEDED`).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepropagate_on_allow<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        now_ns: i64,
    ) -> Result<u64, ApiError> {
        let (version, staged) = self.stage_prepropagate_on_allow_with_override(
            agent_id, group_id, action, event, envelope, task_ids, now_ns, true, None,
        )?;
        if let Some(mut commit) = staged {
            let entries = commit.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.commit_staged_taint(commit);
        }
        Ok(version)
    }

    fn propagate_fs_move(
        &self,
        classifier: &WorldClassifier,
        staged: &mut StagedTaintMut<'_>,
        agent_id: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        now_ns: i64,
    ) -> Result<bool, ApiError> {
        let mut changed = false;
        let ev_path = input_str(event, "path").and_then(normalize_path);
        let file_meta = envelope.and_then(|e| e.file_meta);
        let move_id = envelope
            .and_then(|e| e.move_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let move_src = envelope
            .and_then(|e| e.move_src.as_deref())
            .and_then(normalize_path);
        let move_dst = envelope
            .and_then(|e| e.move_dst.as_deref())
            .and_then(normalize_path);
        let mover_label = staged.state.principal_active_union_label(agent_id);

        if let Some(mid) = move_id {
            let mut merged_label = mover_label;
            let mut merged_prov = BTreeSet::new();
            let mut src_key: Option<ObjectKey> = None;
            let mut src_version: Option<u64> = None;
            let mut effective_src = move_src.clone();
            let mut effective_dst = move_dst;

            if let Some(prev) = staged.state.core.pending_moves.get(mid).cloned() {
                merged_label.join_in_place(&prev.label);
                merged_prov.extend(prev.provenance);
                src_key = prev.src_key;
                src_version = prev.src_version;
                if effective_src.is_none() {
                    effective_src = prev.src_path;
                }
                if effective_dst.is_none() {
                    effective_dst = prev.dst_path;
                }
            }

            if let Some(ref sp) = move_src {
                let src_meta = if ev_path.as_deref() == Some(sp.as_str()) {
                    file_meta
                } else {
                    None
                };
                let (lbl, prov, key) =
                    lookup_fs_object_full(&staged.state, Some(sp.as_str()), src_meta);
                merged_label.join_in_place(&lbl);
                merged_prov.extend(prov);
                if src_key.is_none() {
                    src_key = key;
                }
                let static_src = source_label_for_fs_path(classifier, sp);
                merged_label.join_in_place(&static_src);
            } else if let Some(ref ep) = ev_path
                && effective_dst.as_deref() != Some(ep.as_str())
            {
                if effective_src.is_none() {
                    effective_src = Some(ep.clone());
                }
                let (lbl, prov, key) =
                    lookup_fs_object_full(&staged.state, Some(ep.as_str()), file_meta);
                merged_label.join_in_place(&lbl);
                merged_prov.extend(prov);
                if src_key.is_none() {
                    src_key = key;
                }
                let static_src = source_label_for_fs_path(classifier, ep);
                merged_label.join_in_place(&static_src);
            }

            if src_version.is_none()
                && let Some(ref sk) = src_key
            {
                src_version = staged.state.get_object(sk).map(|rec| rec.version);
            }

            if !merged_label.is_empty() {
                merged_prov.insert(agent_id.to_string());
            }

            let pending = PendingMove {
                label: merged_label.clone(),
                provenance: merged_prov.clone(),
                src_key: src_key.clone(),
                src_version,
                src_path: effective_src,
                dst_path: effective_dst.clone(),
                updated_ns: now_ns,
            };
            if staged.state.core.pending_moves.get(mid) != Some(&pending) {
                staged
                    .core_mut()
                    .pending_moves
                    .insert(mid.to_string(), pending);
                changed = true;
            }

            if let Some(dp) = effective_dst {
                let dst_existing = lookup_fs_object_label(&staged.state, Some(&dp), None);
                merged_label.join_in_place(&dst_existing);
                if !merged_label.is_empty() {
                    let target_key = match src_key {
                        Some(k @ ObjectKey::Inode { .. }) => k,
                        _ => staged
                            .state
                            .get_path_index(&dp)
                            .cloned()
                            .unwrap_or_else(|| ObjectKey::Path(dp.clone())),
                    };
                    changed |= staged.insert_or_join_object(
                        self.controls.max_objects,
                        target_key.clone(),
                        &merged_label,
                        Some(agent_id),
                        false,
                        true,
                        now_ns,
                    )?;
                    if let Some(rec) = staged.get_object_mut(&target_key) {
                        for p in merged_prov {
                            if rec.provenance.insert(p) {
                                changed = true;
                            }
                        }
                    }
                    if staged.state.get_path_index(&dp) != Some(&target_key) {
                        staged.insert_path_index(dp, target_key);
                        changed = true;
                    }
                }
            }
            return Ok(changed);
        }

        let mut conservative = mover_label;
        if let Some(ref sp) = move_src {
            conservative.join_in_place(&lookup_fs_object_label(&staged.state, Some(sp), file_meta));
            conservative.join_in_place(&source_label_for_fs_path(classifier, sp));
            conservative.join_in_place(&parent_dir_supremum_label(&staged.state, sp));
        }
        if let Some(ref ep) = ev_path {
            conservative.join_in_place(&lookup_fs_object_label(&staged.state, Some(ep), file_meta));
            conservative.join_in_place(&source_label_for_fs_path(classifier, ep));
            conservative.join_in_place(&parent_dir_supremum_label(&staged.state, ep));
        }
        if let Some(target_path) = move_dst.or(ev_path)
            && (!conservative.is_empty()
                || (file_meta.is_some() && fs_path_has_static_tags(classifier, &target_path)))
        {
            changed |= write_fs_object(
                staged,
                self.controls.max_objects,
                &target_path,
                file_meta,
                &conservative,
                agent_id,
                now_ns,
            )?;
        }
        Ok(changed)
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate_a2a(
        &self,
        classifier: &WorldClassifier,
        staged: &mut StagedTaintMut<'_>,
        agent_id: &str,
        task_ids: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        now_ns: i64,
        allow_message_declass_override: bool,
    ) -> Result<bool, ApiError> {
        let mut changed = false;
        let ev_cls = self.classify_event(classifier, action, event, envelope);
        if !ev_cls.content_label.is_empty() {
            changed |=
                staged.join_principal_tasks(agent_id, task_ids, &ev_cls.content_label, now_ns)?;
        }

        let sender_label = staged.state.principal_active_union_label(agent_id);

        let content_sha = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| input_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let is_explicit_declass_msg = allow_message_declass_override
            && content_sha.is_some_and(|sha| {
                staged
                    .state
                    .get_object(&ObjectKey::Message(sha.to_string()))
                    .is_some_and(|rec| rec.explicitly_declassified)
            });

        let mut payload_label = if let Some(sha) = content_sha
            && is_explicit_declass_msg
        {
            let existing = staged
                .state
                .get_object(&ObjectKey::Message(sha.to_string()))
                .expect("explicitly declassified message exists");
            TaintLabel {
                conf: existing.label.conf.clone(),
                integ: sender_label
                    .integ
                    .union(&existing.label.integ)
                    .cloned()
                    .collect(),
            }
        } else {
            let mut merged = sender_label;
            if let Some(sha) = content_sha
                && let Some(existing) = staged
                    .state
                    .get_object(&ObjectKey::Message(sha.to_string()))
            {
                merged.join_in_place(&existing.label);
            }
            merged
        };
        payload_label.normalize();

        if let Some(sha) = content_sha {
            let msg_key = ObjectKey::Message(sha.to_string());
            if !payload_label.is_empty() && !is_explicit_declass_msg {
                changed |= staged.insert_or_join_object(
                    self.controls.max_objects,
                    msg_key.clone(),
                    &payload_label,
                    Some(agent_id),
                    false,
                    false,
                    now_ns,
                )?;
                if staged
                    .state
                    .get_object(&msg_key)
                    .is_some_and(|rec| rec.content_sha256.as_deref() != Some(sha))
                    && let Some(rec) = staged.get_object_mut(&msg_key)
                {
                    rec.content_sha256 = Some(sha.to_string());
                    changed = true;
                }
            }
            if (!payload_label.is_empty() || is_explicit_declass_msg)
                && let Some(msg_id) = input_str(event, "message_id")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && staged.state.get_object_index(msg_id) != Some(&msg_key)
            {
                staged.insert_object_index(msg_id.to_string(), msg_key);
                changed = true;
            }
        }

        let Some(to_agent) = input_str(event, "to_agent")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(changed);
        };
        let mut target_tasks: Vec<String> = task_ids.to_vec();
        if let Some(tid) = input_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !target_tasks.iter().any(|existing| existing == tid)
        {
            target_tasks.push(tid.to_string());
        }

        for target_task in &target_tasks {
            staged.state.ensure_task_not_closed(target_task)?;
            if target_task != DEFAULT_TASK_ID {
                changed |= staged.ensure_task_opened(target_task, now_ns)?;
                changed |= staged.ensure_principal(to_agent, target_task, now_ns)?;
            }
        }

        let mut typed_channel_applied = false;
        if !self.bench_options.disable_precision_escapes()
            && let Some((ch_name, bits, max_bits)) =
                resolve_typed_channel_bits(classifier, event, envelope, &payload_label)
        {
            if bits == 0.0 {
                typed_channel_applied = true;
                let integ_only = TaintLabel {
                    conf: BTreeSet::new(),
                    integ: payload_label.integ.clone(),
                };
                if !integ_only.is_empty() {
                    changed |= staged.join_principal_tasks(
                        to_agent,
                        &target_tasks,
                        &integ_only,
                        now_ns,
                    )?;
                }
            } else {
                let ch_key = TypedChannelKey {
                    agent_id: agent_id.to_string(),
                    epoch: staged.state.current_epoch(agent_id),
                    channel: ch_name,
                };
                let used = staged
                    .state
                    .core
                    .typed_channel_bits
                    .get(&ch_key)
                    .copied()
                    .unwrap_or(0.0);
                if used + bits <= max_bits {
                    staged
                        .core_mut()
                        .typed_channel_bits
                        .insert(ch_key, used + bits);
                    changed = true;
                    typed_channel_applied = true;
                    let integ_only = TaintLabel {
                        conf: BTreeSet::new(),
                        integ: payload_label.integ.clone(),
                    };
                    if !integ_only.is_empty() {
                        changed |= staged.join_principal_tasks(
                            to_agent,
                            &target_tasks,
                            &integ_only,
                            now_ns,
                        )?;
                    }
                }
            }
        }

        if !typed_channel_applied && !payload_label.is_empty() {
            changed |=
                staged.join_principal_tasks(to_agent, &target_tasks, &payload_label, now_ns)?;
        }

        Ok(changed)
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate_http_request(
        &self,
        classifier: &WorldClassifier,
        staged: &mut StagedTaintMut<'_>,
        agent_id: &str,
        task_ids: &[String],
        action: &str,
        event: &Event,
        now_ns: i64,
        extra_source: Option<&TaintLabel>,
    ) -> Result<bool, ApiError> {
        let mut changed = false;
        let sender_label = staged.state.principal_active_union_label(agent_id);
        let ev_cls = self.classify_event(classifier, action, event, None);

        if let Some(host) = input_str(event, "host") {
            if let Some(ref peer) = ev_cls.peer {
                let peer_label = staged.state.principal_active_union_label(&peer.agent_id);
                for tid in task_ids {
                    if tid != DEFAULT_TASK_ID {
                        changed |= staged.ensure_principal(&peer.agent_id, tid, now_ns)?;
                    }
                }
                if !sender_label.is_empty() {
                    changed |= staged.join_principal_tasks(
                        &peer.agent_id,
                        task_ids,
                        &sender_label,
                        now_ns,
                    )?;
                }
                if !peer_label.is_empty() {
                    changed |=
                        staged.join_principal_tasks(agent_id, task_ids, &peer_label, now_ns)?;
                }
            }

            let norm_host = normalize_host(host);
            let norm_path = normalize_http_path(input_str(event, "path").unwrap_or("/"));
            if let Some((_, store_op)) = ev_cls.external_store {
                let ext_key = ObjectKey::External {
                    host: norm_host,
                    path: norm_path,
                };
                if store_op == StoreOp::Write && !sender_label.is_empty() {
                    changed |= staged.insert_or_join_object(
                        self.controls.max_objects,
                        ext_key.clone(),
                        &sender_label,
                        Some(agent_id),
                        false,
                        false,
                        now_ns,
                    )?;
                }
                if store_op == StoreOp::Read
                    && let Some(obj_label) = staged
                        .state
                        .get_object(&ext_key)
                        .map(|rec| rec.label.clone())
                    && !obj_label.is_empty()
                {
                    changed |=
                        staged.join_principal_tasks(agent_id, task_ids, &obj_label, now_ns)?;
                }
            }
        }

        let mut src_delta = ev_cls.content_label;
        if let Some(extra) = extra_source {
            src_delta.join_in_place(extra);
        }
        if !src_delta.is_empty() {
            changed |= staged.join_principal_tasks(agent_id, task_ids, &src_delta, now_ns)?;
        }

        Ok(changed)
    }

    /// Returns the configured peer `agent_id` for an `http:request` event, if any.
    pub(crate) fn find_peer_agent(&self, event: &Event) -> Option<String> {
        let host = input_str(event, "host")?;
        let port = input_u16(event, "port");
        self.classifier()
            .find_peer(host, port)
            .map(|p| p.agent_id.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_would_be_noop(
        &self,
        classifier: &WorldClassifier,
        state: &TaintState,
        agent_id: &str,
        norm_tasks: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        expected_delete_target: Option<(&str, u64)>,
        extra_source: Option<&TaintLabel>,
    ) -> bool {
        let ev_cls = self.classify_event(classifier, action, event, envelope);
        match action {
            ACTION_FS_READ => {
                let (delta, alert) = self.inspect_fs_read_record_drift(
                    classifier,
                    state,
                    agent_id,
                    norm_tasks,
                    action,
                    event,
                    envelope,
                    extra_source,
                );
                let needs_join = !delta.is_empty()
                    && !principal_tasks_already_hold(state, agent_id, norm_tasks, &delta);
                let needs_alert = alert.is_some_and(|a| !state.alerts_contains(&a));
                !needs_join && !needs_alert
            }
            ACTION_FS_WRITE => {
                if input_str(event, "operation") == Some("symlink") {
                    return true;
                }
                let Some(path) = input_str(event, "path").and_then(normalize_path) else {
                    return true;
                };
                let meta = envelope.and_then(|e| e.file_meta);
                let path_key = ObjectKey::Path(path.clone());
                if meta.is_some() {
                    let existing_path_tainted = state
                        .get_object(&path_key)
                        .is_some_and(|r| !r.label.is_empty());
                    if existing_path_tainted
                        || !state.principal_active_union_label(agent_id).is_empty()
                        || fs_path_has_static_tags(classifier, &path)
                    {
                        return false;
                    }
                }
                let target_key = meta
                    .map(ObjectKey::from)
                    .or_else(|| state.get_path_index(&path).cloned())
                    .unwrap_or_else(|| path_key.clone());
                !state.contains_object(&target_key)
                    && !state.contains_declassified_hash(&target_key)
                    && !state.contains_declassified_hash(&path_key)
            }
            ACTION_FS_DELETE => {
                if event.kind() != KIND_RESPONSE || output_str(event, "result") != Some("completed")
                {
                    return true;
                }
                let norm_path = input_str(event, "path").and_then(normalize_path);
                let meta_key = envelope.and_then(|e| e.file_meta).map(ObjectKey::from);
                if meta_key.is_none() && expected_delete_target.is_none() {
                    return true;
                }
                let has_meta = meta_key.as_ref().is_some_and(|k| {
                    state.contains_object(k) || state.contains_declassified_hash(k)
                });
                let has_path = norm_path.as_deref().is_some_and(|p| {
                    state.contains_path_index(p)
                        || state.contains_object(&ObjectKey::Path(p.to_string()))
                        || state.contains_declassified_hash(&ObjectKey::Path(p.to_string()))
                });
                !has_meta && !has_path
            }
            ACTION_FS_MOVE => {
                let move_id = envelope
                    .and_then(|e| e.move_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if move_id.is_some_and(|mid| state.core.pending_moves.contains_key(mid)) {
                    return false;
                }
                let ev_path = input_str(event, "path").and_then(normalize_path);
                let move_src = envelope
                    .and_then(|e| e.move_src.as_deref())
                    .and_then(normalize_path);
                let move_dst = envelope
                    .and_then(|e| e.move_dst.as_deref())
                    .and_then(normalize_path);
                let file_meta = envelope.and_then(|e| e.file_meta);
                let has_meta =
                    file_meta.is_some_and(|m| state.contains_object(&ObjectKey::from(m)));
                let has_src = move_src.as_deref().is_some_and(|sp| {
                    state.contains_path_index(sp)
                        || state.contains_object(&ObjectKey::Path(sp.to_string()))
                        || !source_label_for_fs_path(classifier, sp).is_empty()
                });
                let has_ev = ev_path.as_deref().is_some_and(|ep| {
                    state.contains_path_index(ep)
                        || state.contains_object(&ObjectKey::Path(ep.to_string()))
                });
                let dst_static_tagged = file_meta.is_some()
                    && move_dst
                        .as_deref()
                        .or(ev_path.as_deref())
                        .is_some_and(|dp| fs_path_has_static_tags(classifier, dp));
                !has_meta && !has_src && !has_ev && !dst_static_tagged
            }
            ACTION_HTTP_REQUEST => {
                let mut src_delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    src_delta.join_in_place(extra);
                }
                if !principal_tasks_already_hold(state, agent_id, norm_tasks, &src_delta) {
                    return false;
                }
                if let Some(host) = input_str(event, "host") {
                    if let Some(ref peer) = ev_cls.peer {
                        let peer_label = state.principal_active_union_label(&peer.agent_id);
                        if !principal_tasks_already_hold(state, agent_id, norm_tasks, &peer_label) {
                            return false;
                        }
                    }
                    let norm_host = normalize_host(host);
                    let norm_path = normalize_http_path(input_str(event, "path").unwrap_or("/"));
                    if let Some((_, StoreOp::Read)) = ev_cls.external_store
                        && let Some(rec) = state.get_object(&ObjectKey::External {
                            host: norm_host,
                            path: norm_path,
                        })
                        && !rec.label.is_empty()
                        && !principal_tasks_already_hold(state, agent_id, norm_tasks, &rec.label)
                    {
                        return false;
                    }
                }
                true
            }
            act if is_mcp_action(act, event) => {
                let mut delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    delta.join_in_place(extra);
                }
                principal_tasks_already_hold(state, agent_id, norm_tasks, &delta)
            }
            _ => true,
        }
    }

    /// Stages post-execution taint updates for `POST /v1/record` without writing to disk or
    /// publishing in-memory state.
    ///
    /// Returns `Ok(None)` without cloning or serializing when no state transition occurs.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_apply_on_record<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        expected_delete_target: Option<(&str, u64)>,
        now_ns: i64,
    ) -> Result<Option<StagedTaintCommit>, ApiError> {
        self.stage_apply_on_record_with_override(
            agent_id,
            action,
            kind,
            event,
            envelope,
            task_ids,
            expected_delete_target,
            now_ns,
            true,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_apply_on_record_with_override<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        expected_delete_target: Option<(&str, u64)>,
        now_ns: i64,
        allow_message_declass_override: bool,
        extra_source: Option<&TaintLabel>,
    ) -> Result<Option<StagedTaintCommit>, ApiError> {
        validate_fs_event_paths(action, event, envelope)?;
        let classifier = self.classifier();
        let norm_tasks = task_ids.into_normalized_task_ids();
        let locked = self.read_locked();
        let state = &locked.state;
        for tid in &norm_tasks {
            state.ensure_task_not_closed(tid)?;
        }

        if kind == KIND_ERROR || kind != KIND_RESPONSE {
            return Ok(None);
        }
        let post_record_mode = self.bench_options.skip_pre_allow_taint();
        if !post_record_mode {
            if !matches!(
                action,
                ACTION_FS_READ
                    | ACTION_FS_WRITE
                    | ACTION_FS_DELETE
                    | ACTION_HTTP_REQUEST
                    | ACTION_MCP_CALL
                    | ACTION_FS_MOVE
            ) && !is_mcp_action(action, event)
            {
                return Ok(None);
            }
            if self.record_would_be_noop(
                &classifier,
                state,
                agent_id,
                &norm_tasks,
                action,
                event,
                envelope,
                expected_delete_target,
                extra_source,
            ) {
                return Ok(None);
            }
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(state, &self.state_clone_count);
        drop(locked);

        let mut changed = false;
        if post_record_mode {
            changed |= self.apply_prepropagate_mutations(
                &classifier,
                &mut staged,
                agent_id,
                &norm_tasks,
                action,
                event,
                envelope,
                now_ns,
                allow_message_declass_override,
                extra_source,
            )?;
        }
        let ev_cls = self.classify_event(&classifier, action, event, envelope);
        match action {
            ACTION_FS_READ if !post_record_mode => {
                let (delta, alert) = self.inspect_fs_read_record_drift(
                    &classifier,
                    &staged.state,
                    agent_id,
                    &norm_tasks,
                    action,
                    event,
                    envelope,
                    extra_source,
                );
                if !delta.is_empty() {
                    changed |=
                        staged.join_principal_tasks(agent_id, &norm_tasks, &delta, now_ns)?;
                }
                if let Some(alert) = alert {
                    changed |= staged.push_alert(alert);
                }
            }
            ACTION_FS_WRITE => {
                if input_str(event, "operation") != Some("symlink")
                    && let Some(path) = input_str(event, "path").and_then(normalize_path)
                {
                    let meta = envelope.and_then(|e| e.file_meta);
                    let file_sha = envelope
                        .and_then(|e| e.file_content_sha256.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(m) = meta {
                        let existing_path_label = staged
                            .state
                            .get_object(&ObjectKey::Path(path.clone()))
                            .map(|rec| rec.label.clone())
                            .unwrap_or_else(TaintLabel::empty);
                        let p_label = staged.state.principal_active_union_label(agent_id);
                        let combined = existing_path_label.join(&p_label);
                        if !combined.is_empty() || fs_path_has_static_tags(&classifier, &path) {
                            changed |= write_fs_object(
                                &mut staged,
                                self.controls.max_objects,
                                &path,
                                Some(m),
                                &combined,
                                agent_id,
                                now_ns,
                            )?;
                        }
                    }

                    // Record or invalidate real written file content SHA-256.
                    let path_key = ObjectKey::Path(path.clone());
                    let target_key = meta
                        .map(ObjectKey::from)
                        .or_else(|| staged.state.get_path_index(&path).cloned())
                        .unwrap_or_else(|| path_key.clone());
                    if staged.state.contains_object(&target_key) {
                        match file_sha {
                            Some(sha) => {
                                if staged
                                    .state
                                    .get_object(&target_key)
                                    .is_some_and(|rec| rec.content_sha256.as_deref() != Some(sha))
                                    && let Some(rec) = staged.get_object_mut(&target_key)
                                {
                                    rec.content_sha256 = Some(sha.to_string());
                                    changed = true;
                                }
                                if staged
                                    .state
                                    .get_declassified_hash(&target_key)
                                    .is_some_and(|(h, _)| h != sha)
                                {
                                    staged.remove_declassified_hash(&target_key);
                                    changed = true;
                                }
                            }
                            None => {
                                if staged
                                    .state
                                    .get_object(&target_key)
                                    .is_some_and(|rec| rec.content_sha256.is_some())
                                    && let Some(rec) = staged.get_object_mut(&target_key)
                                {
                                    rec.content_sha256 = None;
                                    changed = true;
                                }
                                if staged.remove_declassified_hash(&target_key).is_some() {
                                    changed = true;
                                }
                            }
                        }
                    }
                    if target_key != path_key
                        && staged.remove_declassified_hash(&path_key).is_some()
                    {
                        changed = true;
                    }
                }
            }
            ACTION_FS_DELETE
                if kind == KIND_RESPONSE && output_str(event, "result") == Some("completed") =>
            {
                let norm_path = input_str(event, "path").and_then(normalize_path);
                let meta_key = envelope.and_then(|e| e.file_meta).map(ObjectKey::from);
                let can_reclaim_inode = envelope.and_then(|e| e.nlink_after_delete) == Some(0);

                if let Some(ref path) = norm_path {
                    if let Some(ref expected_key) = meta_key {
                        // only unlink `path_index[path]` when it still points to the
                        // deleted inode, preventing overwrite-rename race from erasing the
                        // newly renamed file's taint index.
                        if staged.state.get_path_index(path) == Some(expected_key) {
                            staged.remove_path_index(path);
                            changed = true;
                            let pk = ObjectKey::Path(path.clone());
                            if staged.remove_object(&pk).is_some() {
                                changed = true;
                            }
                            if staged.remove_declassified_hash(&pk).is_some() {
                                changed = true;
                            }
                        }
                    } else if let Some((exp_key_raw, exp_ver)) = expected_delete_target
                        && let Some(exp_key) = decode_object_key(exp_key_raw)
                        && staged.state.get_object(&exp_key).map(|r| r.version) == Some(exp_ver)
                    {
                        // without `file_meta`, only unlink/reclaim if both the current
                        // object key and version match the snapshot captured at `decide(Allow)`.
                        if staged.state.get_path_index(path) == Some(&exp_key) {
                            staged.remove_path_index(path);
                            changed = true;
                            let is_inode = matches!(exp_key, ObjectKey::Inode { .. });
                            let still_linked = staged.state.path_index_references_key(&exp_key);
                            if !still_linked && (!is_inode || can_reclaim_inode) {
                                if staged.remove_object(&exp_key).is_some() {
                                    changed = true;
                                }
                                if staged.remove_declassified_hash(&exp_key).is_some() {
                                    changed = true;
                                }
                            }
                        } else if !staged.state.contains_path_index(path)
                            && exp_key == ObjectKey::Path(path.clone())
                        {
                            if staged.remove_object(&exp_key).is_some() {
                                changed = true;
                            }
                            if staged.remove_declassified_hash(&exp_key).is_some() {
                                changed = true;
                            }
                        }
                    }
                }

                // only reclaim an `ObjectKey::Inode` object when `nlink_after_delete == Some(0)`
                // AND no remaining `path_index` entry references that inode.
                if let Some(ref key) = meta_key
                    && can_reclaim_inode
                    && !staged.state.path_index_references_key(key)
                {
                    if staged.remove_object(key).is_some() {
                        changed = true;
                    }
                    if staged.remove_declassified_hash(key).is_some() {
                        changed = true;
                    }
                }
            }
            ACTION_FS_MOVE => {
                let ev_path = input_str(event, "path").and_then(normalize_path);
                let file_meta = envelope.and_then(|e| e.file_meta);
                let move_id = envelope
                    .and_then(|e| e.move_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let move_src = envelope
                    .and_then(|e| e.move_src.as_deref())
                    .and_then(normalize_path);
                let move_dst = envelope
                    .and_then(|e| e.move_dst.as_deref())
                    .and_then(normalize_path);
                let pending =
                    move_id.and_then(|mid| staged.state.core.pending_moves.get(mid).cloned());
                let effective_src = move_src
                    .clone()
                    .or_else(|| pending.as_ref().and_then(|p| p.src_path.clone()));
                let effective_dst = move_dst
                    .clone()
                    .or_else(|| pending.as_ref().and_then(|p| p.dst_path.clone()))
                    .or_else(|| ev_path.clone());
                let pending_src_version = pending.as_ref().and_then(|p| p.src_version);
                let src_key = pending
                    .as_ref()
                    .and_then(|p| p.src_key.clone())
                    .or_else(|| {
                        effective_src
                            .as_deref()
                            .and_then(|sp| staged.state.get_path_index(sp).cloned())
                    });

                if let Some(ref dst) = effective_dst
                    && (ev_path.as_deref() == Some(dst.as_str()) || move_dst.is_some())
                {
                    let mut merged_label = pending
                        .as_ref()
                        .map_or_else(TaintLabel::empty, |p| p.label.clone());
                    let mut merged_prov = pending
                        .as_ref()
                        .map_or_else(BTreeSet::new, |p| p.provenance.clone());
                    let src_obj_matches = match (&src_key, pending_src_version) {
                        (Some(sk @ ObjectKey::Path(_)), Some(exp_ver)) => {
                            staged.state.get_object(sk).map(|r| r.version) == Some(exp_ver)
                        }
                        _ => true,
                    };
                    if src_obj_matches
                        && let Some(ref sk) = src_key
                        && let Some(rec) = staged.state.get_object(sk)
                    {
                        merged_label.join_in_place(&rec.label);
                        merged_prov.extend(rec.provenance.iter().cloned());
                    }
                    if let Some(ref sp) = effective_src {
                        merged_label.join_in_place(&source_label_for_fs_path(&classifier, sp));
                    }
                    if let Some(meta) = file_meta
                        && let Some(rec) = staged.state.get_object(&ObjectKey::from(meta))
                    {
                        merged_label.join_in_place(&rec.label);
                        merged_prov.extend(rec.provenance.iter().cloned());
                    }
                    let dst_existing = lookup_fs_object_label(&staged.state, Some(dst), None);
                    merged_label.join_in_place(&dst_existing);

                    if !merged_label.is_empty()
                        || (file_meta.is_some() && fs_path_has_static_tags(&classifier, dst))
                    {
                        let target_key = if let Some(meta) = file_meta {
                            ObjectKey::from(meta)
                        } else if let Some(sk @ ObjectKey::Inode { .. }) = src_key.clone() {
                            sk
                        } else {
                            staged
                                .state
                                .get_path_index(dst)
                                .cloned()
                                .unwrap_or_else(|| ObjectKey::Path(dst.clone()))
                        };
                        changed |= staged.insert_or_join_object(
                            self.controls.max_objects,
                            target_key.clone(),
                            &merged_label,
                            Some(agent_id),
                            false,
                            true,
                            now_ns,
                        )?;
                        let move_file_sha = envelope
                            .and_then(|e| e.file_content_sha256.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if let Some(rec) = staged.get_object_mut(&target_key) {
                            for p in merged_prov {
                                if rec.provenance.insert(p) {
                                    changed = true;
                                }
                            }
                            if let Some(sha) = move_file_sha
                                && rec.content_sha256.as_deref() != Some(sha)
                            {
                                rec.content_sha256 = Some(sha.to_string());
                                changed = true;
                            }
                        }
                        if staged.state.get_path_index(dst) != Some(&target_key) {
                            staged.insert_path_index(dst.clone(), target_key.clone());
                            changed = true;
                        }

                        // Clean up old `move_src` path_index entry and (for path-keyed moves
                        // without inode metadata) reclaim the stale source `ObjectKey::Path` ONLY
                        // when both key and snapshotted `src_version` strictly match.
                        if let Some(ref sp) = effective_src
                            && sp != dst
                        {
                            let meta_obj = file_meta.map(ObjectKey::from);
                            let src_path_key = ObjectKey::Path(sp.clone());
                            let src_path_version_matches = src_key.as_ref() == Some(&src_path_key)
                                && pending_src_version.is_some_and(|exp_ver| {
                                    staged.state.get_object(&src_path_key).map(|r| r.version)
                                        == Some(exp_ver)
                                });
                            let moved_inode_key = meta_obj.as_ref().or_else(|| {
                                src_key
                                    .as_ref()
                                    .filter(|k| matches!(k, ObjectKey::Inode { .. }))
                            });
                            let points_to_moved_inode = moved_inode_key
                                .is_some_and(|mk| staged.state.get_path_index(sp) == Some(mk));
                            let points_to_moved_path = src_path_version_matches
                                && staged.state.get_path_index(sp) == Some(&src_path_key);
                            if (points_to_moved_inode || points_to_moved_path)
                                && staged.remove_path_index(sp).is_some()
                            {
                                changed = true;
                            }
                            let can_reclaim_src_path_obj = src_path_key != target_key
                                && src_path_version_matches
                                && (points_to_moved_path || !staged.state.contains_path_index(sp))
                                && !staged.state.path_index_references_key(&src_path_key);
                            if can_reclaim_src_path_obj {
                                if staged.remove_object(&src_path_key).is_some() {
                                    changed = true;
                                }
                                if staged.remove_declassified_hash(&src_path_key).is_some() {
                                    changed = true;
                                }
                            }
                        }
                    }

                    if let Some(mid) = move_id
                        && ev_path.as_deref() == Some(dst.as_str())
                        && staged.state.core.pending_moves.contains_key(mid)
                        && staged.core_mut().pending_moves.remove(mid).is_some()
                    {
                        changed = true;
                    }
                }
            }
            ACTION_HTTP_REQUEST if !post_record_mode => {
                if let Some(host) = input_str(event, "host") {
                    if let Some(ref peer) = ev_cls.peer {
                        let peer_label = staged.state.principal_active_union_label(&peer.agent_id);
                        if !peer_label.is_empty() {
                            changed |= staged.join_principal_tasks(
                                agent_id,
                                &norm_tasks,
                                &peer_label,
                                now_ns,
                            )?;
                        }
                    }
                    let norm_host = normalize_host(host);
                    let norm_path = normalize_http_path(input_str(event, "path").unwrap_or("/"));
                    if let Some((_, StoreOp::Read)) = ev_cls.external_store
                        && let Some(obj_label) = staged
                            .state
                            .get_object(&ObjectKey::External {
                                host: norm_host,
                                path: norm_path,
                            })
                            .map(|rec| rec.label.clone())
                        && !obj_label.is_empty()
                    {
                        changed |= staged.join_principal_tasks(
                            agent_id,
                            &norm_tasks,
                            &obj_label,
                            now_ns,
                        )?;
                    }
                }
                let mut src_delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    src_delta.join_in_place(extra);
                }
                if !src_delta.is_empty() {
                    changed |=
                        staged.join_principal_tasks(agent_id, &norm_tasks, &src_delta, now_ns)?;
                }
            }
            act if is_mcp_action(act, event) && !post_record_mode => {
                let mut delta = ev_cls.content_label;
                if let Some(extra) = extra_source {
                    delta.join_in_place(extra);
                }
                if !delta.is_empty() {
                    changed |=
                        staged.join_principal_tasks(agent_id, &norm_tasks, &delta, now_ns)?;
                }
            }
            _ => {}
        }

        if !changed {
            return Ok(None);
        }
        if let Some(ws) = dbox_proto::extract_entity_id(event, "resource")
            && !ws.is_empty()
        {
            for tid in &norm_tasks {
                if tid != DEFAULT_TASK_ID
                    && !staged
                        .state
                        .core
                        .task_workspaces
                        .get(tid)
                        .is_some_and(|set| set.contains(&ws))
                {
                    staged
                        .core_mut()
                        .task_workspaces
                        .entry(tid.clone())
                        .or_default()
                        .insert(ws.clone());
                }
            }
        }
        staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Applies post-execution taint updates directly (used in unit tests).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_on_record<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        self.apply_on_record_with_delete(
            agent_id, action, kind, event, envelope, task_ids, None, now_ns,
        )
    }

    /// Applies post-execution taint updates with an explicit `fs:delete` snapshot target (unit tests).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_on_record_with_delete<T: TaskIdsArg>(
        &self,
        agent_id: &str,
        action: &str,
        kind: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        task_ids: T,
        expected_delete_target: Option<(&str, u64)>,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        if let Some(mut commit) = self.stage_apply_on_record(
            agent_id,
            action,
            kind,
            event,
            envelope,
            task_ids,
            expected_delete_target,
            now_ns,
        )? {
            let entries = commit.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.commit_staged_taint(commit);
        }
        Ok(())
    }

    /// Increments the global active context epoch for `agent_id`, pruning prior epoch entries
    /// and starting the new epoch from `(∅, ∅)`.
    pub(crate) fn advance_epoch(
        &self,
        agent_id: &str,
        task_id: Option<&str>,
        now_ns: i64,
    ) -> Result<AdvanceEpochResponse, ApiError> {
        if self.bench_options.disable_precision_escapes() {
            let reason = if self.bench_options.disable_boundary_controls {
                "advance_epoch is disabled under disable_boundary_controls ablation"
            } else {
                "advance_epoch is disabled under disable_precision_escapes_only ablation"
            };
            return Err(ApiError::new(error_code::FORBIDDEN, reason));
        }
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let task_id = normalize_task_id(task_id.unwrap_or(DEFAULT_TASK_ID));

        self.mutate_and_persist(|staged| {
            staged.ensure_task_opened(&task_id, now_ns)?;
            let next_epoch = staged.state.current_epoch(agent_id).saturating_add(1);
            {
                let core = staged.core_mut();
                core.agent_epochs.insert(agent_id.to_string(), next_epoch);
                core.typed_channel_bits
                    .retain(|k, _| k.agent_id != agent_id || k.epoch >= next_epoch);
            }
            // Clean up old epoch entries for this agent so prior taint cannot linger or grow
            // memory unboundedly.
            {
                let bucket = staged.bucket_mut(bucket_idx_str(agent_id));
                bucket
                    .principals
                    .retain(|k, _| k.agent_id != agent_id || k.epoch >= next_epoch);
                bucket
                    .principal_union_versions
                    .retain(|(a, ep), _| a != agent_id || *ep >= next_epoch);
                bucket.principals.insert(
                    PrincipalKey {
                        agent_id: agent_id.to_string(),
                        task_id: task_id.clone(),
                        epoch: next_epoch,
                    },
                    VersionedLabel {
                        label: TaintLabel::empty(),
                        version: 0,
                        updated_ns: now_ns,
                    },
                );
            }
            staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);
            Ok((
                true,
                AdvanceEpochResponse {
                    agent_id: agent_id.to_string(),
                    task_id,
                    epoch: next_epoch,
                },
            ))
        })
    }

    /// Issues an HMAC-SHA256 signed single-use Release Approval bound to
    /// `(action, workspace_id, object_id, object_version, from_label, content_sha256,
    /// to_label, requester, nonce, expires_at_ns)` under domain tag `grimsel-release-approval-v2`.
    pub(crate) fn issue_approval(
        &self,
        req: IssueApprovalRequest,
        now_ns: i64,
    ) -> Result<IssueApprovalResponse, ApiError> {
        if self.approval_key.is_empty() {
            return Err(ApiError::new(
                error_code::APPROVAL_KEY_NOT_CONFIGURED,
                "release approval signing key is not configured; start dbox-server with --approval-key / GRIMSEL_APPROVAL_KEY (or --delegation-key / GRIMSEL_DELEGATION_KEY)",
            ));
        }
        let raw_object_id = req.object_id.trim();
        let content_sha256 = req.content_sha256.trim().to_string();
        if raw_object_id.is_empty() || content_sha256.is_empty() || req.ttl_secs == 0 {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "object_id, content_sha256, and positive ttl_secs are required",
            ));
        }
        let object_id = canonicalize_approval_object_id(raw_object_id)?;
        let action = match req.action.as_deref().map(str::trim) {
            None | Some("") | Some(ACTION_TAINT_DECLASSIFY) => ACTION_TAINT_DECLASSIFY.to_string(),
            Some(ACTION_TAINT_ENDORSE) => ACTION_TAINT_ENDORSE.to_string(),
            Some(other) => {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!(
                        "unsupported approval action `{other}`; expected `taint:declassify` or `taint:endorse`"
                    ),
                ));
            }
        };
        let workspace_id = req
            .workspace_id
            .map(|w| w.trim().to_string())
            .filter(|w| !w.is_empty());
        let requester = match req.requester {
            Some(r) => {
                let trimmed = r.trim();
                if trimmed.is_empty() {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        "approval requester must not be empty when specified",
                    ));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let from_label = req.from_label.map(|mut fl| {
            fl.normalize();
            fl
        });
        let mut to_label = req.to_label;
        to_label.normalize();
        let nonce = random_nonce_hex();
        let ttl_ns = i64::try_from(req.ttl_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(NANOS_PER_SEC);
        let expires_at_ns = now_ns.saturating_add(ttl_ns);

        let sig = sign_approval_v2(
            &self.approval_key,
            &action,
            workspace_id.as_deref(),
            &object_id,
            req.object_version,
            from_label.as_ref(),
            &content_sha256,
            &to_label,
            requester.as_deref(),
            &nonce,
            expires_at_ns,
        );
        let payload = ApprovalTokenPayload {
            v: 2,
            action: Some(action.clone()),
            workspace_id: workspace_id.clone(),
            object_id,
            object_version: req.object_version,
            from_label,
            content_sha256,
            to_label,
            requester,
            nonce: nonce.clone(),
            expires_at_ns,
            signature: hex::encode(sig),
        };
        let raw = serde_json::to_vec(&payload)
            .map_err(|err| ApiError::new(error_code::INTERNAL_ERROR, err.to_string()))?;
        let encoded = URL_SAFE_NO_PAD.encode(raw);

        Ok(IssueApprovalResponse {
            release_approval: encoded.clone(),
            approval_token: encoded,
            nonce,
            expires_at_ns,
            action: Some(action),
            workspace_id,
            object_version: req.object_version,
        })
    }

    /// Step 1 (Prepare) for `POST /v1/taint/declassify`: resolves real object identity,
    /// verifies optimistic `object_version` (`409 Conflict`) and recorded `content_sha256`,
    /// computes T4 `provenance_clean`, verifies optional `release_approval`, and constructs
    /// the trusted [`DboxTransitionCtx`] for Step 2 internal PDP evaluation.
    pub(crate) fn prepare_declassify(
        &self,
        approver_agent: &str,
        submitter_agent: Option<&str>,
        workspace_id: &str,
        req: DeclassifyRequest,
        now_ns: i64,
    ) -> Result<PreparedTransition, ApiError> {
        if self.bench_options.disable_declassify() {
            let reason = if self.bench_options.disable_boundary_controls {
                "declassify is disabled under disable_boundary_controls ablation"
            } else {
                "declassify is disabled under disable_declassify_only ablation"
            };
            return Err(ApiError::new(error_code::DECLASSIFY_FORBIDDEN, reason));
        }

        let DeclassifyRequest {
            object_id,
            object_version,
            workspace_id: req_ws,
            content_sha256,
            mut from_label,
            mut to_label,
            requester,
            reason,
            release_approval,
            delegation_permit: _,
        } = req;
        let approver = approver_agent.trim();
        let submitter = submitter_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let requester = requester.trim();
        let object_id = object_id.trim();
        let content_sha256 = content_sha256.trim();
        let effective_ws = req_ws
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(workspace_id)
            .to_string();

        if approver.is_empty()
            || requester.is_empty()
            || object_id.is_empty()
            || content_sha256.is_empty()
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "approver, requester, object_id, and content_sha256 must be non-empty",
            ));
        }

        from_label.normalize();
        to_label.normalize();

        let locked = self.read_locked();
        let state = &locked.state;
        let classifier = self.classifier();
        let mut resolved = resolve_object_key(state, object_id, content_sha256);
        let mut canonical_object_ref = resolved
            .as_ref()
            .map(format_object_key)
            .unwrap_or_else(|| object_id.to_string());
        let path_hints = collect_object_paths(state, resolved.as_ref(), Some(object_id));

        if let Some(k @ ObjectKey::Inode { .. }) = resolved.as_ref()
            && (!state.contains_object(k) || path_hints.is_empty())
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "untracked inode reference `{canonical_object_ref}` requires a tracked path binding or an explicit `path:<normalized_path>` reference"
                ),
            ));
        }

        let existing_rec = resolved.as_ref().and_then(|k| state.get_object(k));
        let current_version = existing_rec.map_or(0, |r| r.version);
        if let Some(expected_ver) = object_version
            && current_version != expected_ver
        {
            return Err(ApiError::new(
                error_code::OBJECT_VERSION_CONFLICT,
                format!(
                    "object_version mismatch for `{canonical_object_ref}`: expected {expected_ver}, actual {current_version}"
                ),
            ));
        }

        if let Some(key @ (ObjectKey::Inode { .. } | ObjectKey::Path(_))) = resolved.as_ref()
            && let Some(real_sha) = state
                .get_object(key)
                .and_then(|r| r.content_sha256.as_deref())
            && real_sha != content_sha256
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "file content_sha256 does not match recorded file digest",
            ));
        }

        let mut combined_provenance =
            collect_object_provenance(state, resolved.as_ref(), object_id);

        let existing_label = match resolved.as_ref() {
            Some(k) => {
                effective_object_label_for_sha(state, &classifier, k, content_sha256, &path_hints)
            }
            None => static_label_for_paths(&classifier, &path_hints),
        };

        /// Authoritative source-of-truth contract for `taint:declassify` `from_label` resolution:
        /// - Tracked objects (existing `ObjectRecord` or static/tracked label) MUST derive `from`
        ///   strictly from tracked taint state; declared `from_label` cannot assert unseen tags.
        /// - Untracked pre-send messages (`ObjectKey::Message(content_sha256)`) require a non-empty
        ///   confidentiality `from_label` (empty `integ`) backed by either requester-held active
        ///   taint state or a verified `ReleaseApproval`, and are bound to
        ///   `ObjectKey::Message(content_sha256)` with `requester` persisted in `provenance` and
        ///   `pre_send_source_label` persisted on the message record for restart/replay auditing.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum DeclassifySourceOfTruth {
            TrackedState,
            PreSendRequesterHeld,
            PreSendApproved,
        }

        let (effective_from, source_of_truth) = if existing_rec.is_some()
            || !existing_label.is_empty()
        {
            if !from_label.is_empty() && !from_label.leq(&existing_label) {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    format!(
                        "requested from_label contains tags not present in tracked taint state for `{canonical_object_ref}`"
                    ),
                ));
            }
            if existing_label.is_empty() && release_approval.is_none() {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    format!("declassification source label is empty for `{canonical_object_ref}`"),
                ));
            }
            (existing_label, DeclassifySourceOfTruth::TrackedState)
        } else if matches!(resolved, None | Some(ObjectKey::Message(_))) {
            if from_label.conf.is_empty() {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    format!(
                        "untracked pre-send message `{canonical_object_ref}` requires a non-empty confidentiality from_label"
                    ),
                ));
            }
            if !from_label.integ.is_empty() {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    format!(
                        "untracked pre-send message `{canonical_object_ref}` cannot declare integrity defect tags in from_label"
                    ),
                ));
            }
            let requester_holds_from =
                from_label.leq(&state.principal_active_union_label(requester));
            let source_kind = if requester_holds_from {
                DeclassifySourceOfTruth::PreSendRequesterHeld
            } else if release_approval.is_some() {
                DeclassifySourceOfTruth::PreSendApproved
            } else {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    format!(
                        "requested from_label contains tags not present in tracked taint state for `{canonical_object_ref}`"
                    ),
                ));
            };
            // Bind the pending pre-send message to `ObjectKey::Message(content_sha256)` and
            // record `requester` provenance so replay and subsequent transitions observe it.
            let msg_key = ObjectKey::Message(content_sha256.to_string());
            canonical_object_ref = format_object_key(&msg_key);
            resolved = Some(msg_key);
            combined_provenance.insert(requester.to_string());
            (from_label, source_kind)
        } else if !from_label.is_empty() {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "requested from_label contains tags not present in tracked taint state for `{canonical_object_ref}`"
                ),
            ));
        } else if release_approval.is_some() {
            (existing_label, DeclassifySourceOfTruth::TrackedState)
        } else {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!("declassification source label is empty for `{canonical_object_ref}`"),
            ));
        };

        let pre_send_source_label = match source_of_truth {
            DeclassifySourceOfTruth::TrackedState => None,
            DeclassifySourceOfTruth::PreSendRequesterHeld
            | DeclassifySourceOfTruth::PreSendApproved => Some(effective_from.clone()),
        };

        let provenance_clean = requester != approver
            && !state.has_any_active_integrity_defect(approver)
            && !submitter
                .as_deref()
                .is_some_and(|s| state.has_any_active_integrity_defect(s))
            && !state.has_any_active_integrity_defect(requester)
            && !combined_provenance
                .iter()
                .any(|p| state.has_any_active_integrity_defect(p))
            && !combined_provenance.contains(approver);

        let (approval_verified, consumed_nonce) = if let Some(ref approval_str) = release_approval {
            let verified = self.verify_approval(
                approval_str,
                ACTION_TAINT_DECLASSIFY,
                &effective_ws,
                object_id,
                &canonical_object_ref,
                &path_hints,
                current_version,
                &effective_from,
                content_sha256,
                &to_label,
                requester,
                now_ns,
                &state.core.consumed_nonces,
            )?;
            (true, Some((verified.nonce, verified.expires_at_ns)))
        } else {
            (false, None)
        };

        let removed_conf: BTreeSet<String> = effective_from
            .conf
            .difference(&to_label.conf)
            .cloned()
            .collect();
        let removed_integ: BTreeSet<String> = effective_from
            .integ
            .difference(&to_label.integ)
            .cloned()
            .collect();

        let caller_for_pc = submitter.as_deref().unwrap_or(approver);
        let (principal_label, _) = state.principal_active_union(caller_for_pc);

        let transition_ctx = DboxTransitionCtx {
            object_version: i64::try_from(current_version).unwrap_or(i64::MAX),
            from_conf: effective_from.conf.clone(),
            to_conf: to_label.conf.clone(),
            removed_conf,
            from_integ: effective_from.integ.clone(),
            to_integ: to_label.integ.clone(),
            removed_integ,
            provenance_clean,
            approval_verified,
            submitter: submitter.clone().unwrap_or_else(|| approver.to_string()),
            requester: requester.to_string(),
            approver: approver.to_string(),
        };

        Ok(PreparedTransition {
            action: ACTION_TAINT_DECLASSIFY.to_string(),
            workspace_id: effective_ws,
            raw_object_id: object_id.to_string(),
            canonical_object_ref,
            resolved_key: resolved,
            task_endorse_target: None,
            path_hints,
            expected_version: object_version.or_else(|| existing_rec.map(|r| r.version)),
            content_sha256: content_sha256.to_string(),
            from_label: effective_from,
            to_label,
            pre_send_source_label,
            approver: approver.to_string(),
            submitter,
            requester: requester.to_string(),
            reason,
            provenance: combined_provenance,
            consumed_nonce,
            principal_conf: principal_label.conf,
            principal_integ: principal_label.integ,
            transition_ctx,
        })
    }

    /// Step 1 (Prepare) for `POST /v1/taint/endorse`: resolves real object identity,
    /// verifies optimistic `object_version` (`409 Conflict`) and recorded `content_sha256`,
    /// computes T4 `provenance_clean`, verifies optional `release_approval`, and constructs
    /// the trusted [`DboxTransitionCtx`] for Step 2 internal PDP evaluation.
    pub(crate) fn prepare_endorse(
        &self,
        approver_agent: &str,
        submitter_agent: Option<&str>,
        workspace_id: &str,
        req: EndorseRequest,
        now_ns: i64,
    ) -> Result<PreparedTransition, ApiError> {
        let EndorseRequest {
            object_id,
            object_version,
            workspace_id: req_ws,
            content_sha256,
            remove_defects,
            requester,
            reason,
            release_approval,
            delegation_permit: _,
        } = req;
        let approver = approver_agent.trim();
        let submitter = submitter_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let requester = requester.trim();
        let object_id = object_id.trim();
        let content_sha256 = content_sha256.trim();
        let effective_ws = req_ws
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(workspace_id)
            .to_string();

        if approver.is_empty()
            || requester.is_empty()
            || object_id.is_empty()
            || content_sha256.is_empty()
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "approver, requester, object_id, and content_sha256 must be non-empty",
            ));
        }
        let remove_patterns: Vec<String> = remove_defects
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if remove_patterns.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "remove_defects must contain at least one tag pattern",
            ));
        }

        let locked = self.read_locked();
        let state = &locked.state;

        if object_id
            .strip_prefix("task:")
            .is_some_and(|rest| rest.trim() == DEFAULT_TASK_ID)
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "task-level endorse cannot target the default task",
            ));
        }

        if let Some(target_task_id) = parse_task_endorse_target(object_id) {
            state.ensure_task_not_closed(&target_task_id)?;
            let canonical_object_ref = format!("task:{target_task_id}");
            let agents = state.agents_in_task(&target_task_id);
            let mut current_label = TaintLabel::empty();
            let mut max_principal_ver = 0u64;
            let mut principal_versions: BTreeMap<PrincipalKey, u64> = BTreeMap::new();
            let mut combined_provenance = BTreeSet::new();
            for agent in &agents {
                let epoch = state.current_epoch(agent);
                let pk = PrincipalKey {
                    agent_id: agent.clone(),
                    task_id: target_task_id.clone(),
                    epoch,
                };
                if let Some(vl) = state.get_principal(&pk) {
                    current_label.join_in_place(&vl.label);
                    max_principal_ver = max_principal_ver.max(vl.version);
                    principal_versions.insert(pk, vl.version);
                    if vl
                        .label
                        .integ
                        .iter()
                        .any(|tag| remove_patterns.iter().any(|pat| tag_matches(pat, tag)))
                    {
                        combined_provenance.insert(agent.clone());
                    }
                }
            }
            current_label.normalize();
            let current_revision = state
                .core
                .task_revisions
                .get(&target_task_id)
                .copied()
                .unwrap_or(0)
                .max(max_principal_ver);

            if let Some(expected_ver) = object_version
                && current_revision != expected_ver
            {
                return Err(ApiError::new(
                    error_code::OBJECT_VERSION_CONFLICT,
                    format!(
                        "object_version mismatch for `{canonical_object_ref}`: expected {expected_ver}, actual {current_revision}"
                    ),
                ));
            }

            let provenance_clean = requester != approver
                && !state.has_any_active_integrity_defect(approver)
                && !submitter
                    .as_deref()
                    .is_some_and(|s| state.has_any_active_integrity_defect(s))
                && !combined_provenance.contains(approver);

            let mut new_label = current_label.clone();
            new_label
                .integ
                .retain(|tag| !remove_patterns.iter().any(|pat| tag_matches(pat, tag)));
            new_label.normalize();

            let (approval_verified, consumed_nonce) =
                if let Some(ref approval_str) = release_approval {
                    let verified = self.verify_approval(
                        approval_str,
                        ACTION_TAINT_ENDORSE,
                        &effective_ws,
                        object_id,
                        &canonical_object_ref,
                        &[],
                        current_revision,
                        &current_label,
                        content_sha256,
                        &new_label,
                        requester,
                        now_ns,
                        &state.core.consumed_nonces,
                    )?;
                    (true, Some((verified.nonce, verified.expires_at_ns)))
                } else {
                    (false, None)
                };

            let removed_conf: BTreeSet<String> = current_label
                .conf
                .difference(&new_label.conf)
                .cloned()
                .collect();
            let removed_integ: BTreeSet<String> = current_label
                .integ
                .difference(&new_label.integ)
                .cloned()
                .collect();

            let caller_for_pc = submitter.as_deref().unwrap_or(approver);
            let (principal_label, _) = state.principal_active_union(caller_for_pc);

            let transition_ctx = DboxTransitionCtx {
                object_version: i64::try_from(current_revision).unwrap_or(i64::MAX),
                from_conf: current_label.conf.clone(),
                to_conf: new_label.conf.clone(),
                removed_conf,
                from_integ: current_label.integ.clone(),
                to_integ: new_label.integ.clone(),
                removed_integ,
                provenance_clean,
                approval_verified,
                submitter: submitter.clone().unwrap_or_else(|| approver.to_string()),
                requester: requester.to_string(),
                approver: approver.to_string(),
            };

            return Ok(PreparedTransition {
                action: ACTION_TAINT_ENDORSE.to_string(),
                workspace_id: effective_ws,
                raw_object_id: object_id.to_string(),
                canonical_object_ref,
                resolved_key: None,
                task_endorse_target: Some(TaskEndorseTarget {
                    task_id: target_task_id,
                    principal_versions,
                    expected_task_revision: current_revision,
                }),
                path_hints: Vec::new(),
                expected_version: object_version.or(Some(current_revision)),
                content_sha256: content_sha256.to_string(),
                from_label: current_label,
                to_label: new_label,
                pre_send_source_label: None,
                approver: approver.to_string(),
                submitter,
                requester: requester.to_string(),
                reason,
                provenance: combined_provenance,
                consumed_nonce,
                principal_conf: principal_label.conf,
                principal_integ: principal_label.integ,
                transition_ctx,
            });
        }

        let classifier = self.classifier();
        let resolved = resolve_object_key(state, object_id, content_sha256);
        let canonical_object_ref = resolved
            .as_ref()
            .map(format_object_key)
            .unwrap_or_else(|| object_id.to_string());
        let path_hints = collect_object_paths(state, resolved.as_ref(), Some(object_id));

        if let Some(k @ ObjectKey::Inode { .. }) = resolved.as_ref()
            && (!state.contains_object(k) || path_hints.is_empty())
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "untracked inode reference `{canonical_object_ref}` requires a tracked path binding or an explicit `path:<normalized_path>` reference"
                ),
            ));
        }

        let existing_rec = resolved.as_ref().and_then(|k| state.get_object(k));
        let current_version = existing_rec.map_or(0, |r| r.version);
        if let Some(expected_ver) = object_version
            && current_version != expected_ver
        {
            return Err(ApiError::new(
                error_code::OBJECT_VERSION_CONFLICT,
                format!(
                    "object_version mismatch for `{canonical_object_ref}`: expected {expected_ver}, actual {current_version}"
                ),
            ));
        }

        if let Some(key @ (ObjectKey::Inode { .. } | ObjectKey::Path(_))) = resolved.as_ref()
            && let Some(real_sha) = state
                .get_object(key)
                .and_then(|r| r.content_sha256.as_deref())
            && real_sha != content_sha256
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "file content_sha256 does not match recorded file digest",
            ));
        }

        let combined_provenance = collect_object_provenance(state, resolved.as_ref(), object_id);
        let provenance_clean = requester != approver
            && !state.has_any_active_integrity_defect(approver)
            && !submitter
                .as_deref()
                .is_some_and(|s| state.has_any_active_integrity_defect(s))
            && !combined_provenance.contains(approver);

        let current_label = match resolved.as_ref() {
            Some(k) => {
                effective_object_label_for_sha(state, &classifier, k, content_sha256, &path_hints)
            }
            None => static_label_for_paths(&classifier, &path_hints),
        };

        let mut new_label = current_label.clone();
        new_label
            .integ
            .retain(|tag| !remove_patterns.iter().any(|pat| tag_matches(pat, tag)));
        new_label.normalize();

        let (approval_verified, consumed_nonce) = if let Some(ref approval_str) = release_approval {
            let verified = self.verify_approval(
                approval_str,
                ACTION_TAINT_ENDORSE,
                &effective_ws,
                object_id,
                &canonical_object_ref,
                &path_hints,
                current_version,
                &current_label,
                content_sha256,
                &new_label,
                requester,
                now_ns,
                &state.core.consumed_nonces,
            )?;
            (true, Some((verified.nonce, verified.expires_at_ns)))
        } else {
            (false, None)
        };

        let removed_conf: BTreeSet<String> = current_label
            .conf
            .difference(&new_label.conf)
            .cloned()
            .collect();
        let removed_integ: BTreeSet<String> = current_label
            .integ
            .difference(&new_label.integ)
            .cloned()
            .collect();

        let caller_for_pc = submitter.as_deref().unwrap_or(approver);
        let (principal_label, _) = state.principal_active_union(caller_for_pc);

        let transition_ctx = DboxTransitionCtx {
            object_version: i64::try_from(current_version).unwrap_or(i64::MAX),
            from_conf: current_label.conf.clone(),
            to_conf: new_label.conf.clone(),
            removed_conf,
            from_integ: current_label.integ.clone(),
            to_integ: new_label.integ.clone(),
            removed_integ,
            provenance_clean,
            approval_verified,
            submitter: submitter.clone().unwrap_or_else(|| approver.to_string()),
            requester: requester.to_string(),
            approver: approver.to_string(),
        };

        Ok(PreparedTransition {
            action: ACTION_TAINT_ENDORSE.to_string(),
            workspace_id: effective_ws,
            raw_object_id: object_id.to_string(),
            canonical_object_ref,
            resolved_key: resolved,
            task_endorse_target: None,
            path_hints,
            expected_version: object_version.or_else(|| existing_rec.map(|r| r.version)),
            content_sha256: content_sha256.to_string(),
            from_label: current_label,
            to_label: new_label,
            pre_send_source_label: None,
            approver: approver.to_string(),
            submitter,
            requester: requester.to_string(),
            reason,
            provenance: combined_provenance,
            consumed_nonce,
            principal_conf: principal_label.conf,
            principal_integ: principal_label.integ,
            transition_ctx,
        })
    }

    /// Steps 3 & 4 (Kernel Invariant Verify & Atomic Stage) after Step 2 internal PDP
    /// returned `Decision::Allow`:
    /// - Hard kernel invariants:
    ///   - `taint:declassify`: `C_after ⊆ C_before && D_after == D_before`
    ///   - `taint:endorse`: `C_after == C_before && D_after ⊆ D_before`
    /// - Caller / submitter must not be task-TTL quarantined.
    /// - Object version must still match `prepared.expected_version` (`409 Conflict` if raced).
    /// - Approval nonce must still be unconsumed (`403` if raced).
    pub(crate) fn stage_commit_transition(
        &self,
        prepared: PreparedTransition,
        model_hash: String,
        now_ns: i64,
    ) -> Result<(TransitionCommitResult, StagedTaintCommit), ApiError> {
        let is_declassify = prepared.action == ACTION_TAINT_DECLASSIFY;
        if is_declassify {
            if !prepared.to_label.conf.is_subset(&prepared.from_label.conf) {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "kernel invariant violated: declassify to_conf must be a subset of from_conf",
                ));
            }
            if prepared.to_label.integ != prepared.from_label.integ {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "kernel invariant violated: declassify must not alter integrity defects",
                ));
            }
        } else {
            if prepared.to_label.conf != prepared.from_label.conf {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "kernel invariant violated: endorse must not alter confidentiality tags",
                ));
            }
            if !prepared
                .to_label
                .integ
                .is_subset(&prepared.from_label.integ)
            {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "kernel invariant violated: endorse to_integ must be a subset of from_integ",
                ));
            }
        }

        self.stage_mutate(|staged| {
            // Check task-TTL quarantine on approver and submitter.
            let check_quarantined = |agent: &str| -> bool {
                staged
                    .state
                    .active_tasks_for_agent(agent)
                    .iter()
                    .any(|tid| self.task_exceeded_ttl(&staged.state, tid, now_ns))
            };
            if check_quarantined(&prepared.approver)
                || prepared.submitter.as_deref().is_some_and(check_quarantined)
            {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "transition denied: caller is under task TTL quarantine",
                ));
            }

            if let Some((ref nonce, _)) = prepared.consumed_nonce
                && staged.state.core.consumed_nonces.contains_key(nonce)
            {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "release approval nonce has already been consumed",
                ));
            }

            if let Some(target) = prepared.task_endorse_target {
                let target_task_id = target.task_id;
                staged.state.ensure_task_not_closed(&target_task_id)?;
                let agents = staged.state.agents_in_task(&target_task_id);
                let mut live_principal_versions: BTreeMap<PrincipalKey, u64> = BTreeMap::new();
                let mut live_max_ver = 0u64;
                for agent in &agents {
                    let epoch = staged.state.current_epoch(agent);
                    let pk = PrincipalKey {
                        agent_id: agent.clone(),
                        task_id: target_task_id.clone(),
                        epoch,
                    };
                    if let Some(vl) = staged.state.get_principal(&pk) {
                        live_max_ver = live_max_ver.max(vl.version);
                        live_principal_versions.insert(pk, vl.version);
                    }
                }
                let live_revision = staged
                    .state
                    .core
                    .task_revisions
                    .get(&target_task_id)
                    .copied()
                    .unwrap_or(0)
                    .max(live_max_ver);
                if live_principal_versions != target.principal_versions
                    || live_revision != target.expected_task_revision
                {
                    return Err(ApiError::new(
                        error_code::OBJECT_VERSION_CONFLICT,
                        format!(
                            "concurrent principal taint mutation detected for `{}`: expected revision {}, actual {}",
                            prepared.canonical_object_ref,
                            target.expected_task_revision,
                            live_revision
                        ),
                    ));
                }

                // Remove ONLY the exact concrete integrity tags reviewed and authorized by Step-2
                // policy evaluation (never re-applying broad wildcard patterns at commit time).
                let exact_removed = &prepared.transition_ctx.removed_integ;
                let mut max_after_ver = live_revision;
                let mut resulting_label = TaintLabel::empty();
                for pk in live_principal_versions.keys() {
                    if let Some(existing) = staged.state.get_principal(pk) {
                        let before_integ = existing.label.integ.clone();
                        let mut updated = existing.label.clone();
                        updated.integ.retain(|tag| !exact_removed.contains(tag));
                        updated.normalize();
                        debug_assert_eq!(updated.conf, existing.label.conf);
                        debug_assert!(updated.integ.is_subset(&before_integ));
                        resulting_label.join_in_place(&updated);
                        if updated.integ != before_integ {
                            let idx = bucket_idx_str(&pk.agent_id);
                            let entry = staged
                                .bucket_mut(idx)
                                .principals
                                .get_mut(pk)
                                .expect("principal checked above");
                            entry.label = updated;
                            entry.version = entry.version.saturating_add(1);
                            entry.updated_ns = now_ns;
                            max_after_ver = max_after_ver.max(entry.version);
                            staged.bump_principal_union_version(&pk.agent_id, pk.epoch);
                        }
                    }
                }
                resulting_label.normalize();
                let new_revision = max_after_ver.max(live_revision.saturating_add(1));
                staged
                    .core_mut()
                    .task_revisions
                    .insert(target_task_id, new_revision);

                if let Some((nonce, expires_at_ns)) = prepared.consumed_nonce {
                    staged
                        .core_mut()
                        .consumed_nonces
                        .insert(nonce, expires_at_ns);
                }
                staged.push_audit(AuditRecord {
                    action: prepared.action,
                    workspace_id: prepared.workspace_id,
                    object_id: prepared.canonical_object_ref.clone(),
                    content_sha256: prepared.content_sha256,
                    from: prepared.from_label,
                    to: resulting_label.clone(),
                    approver: prepared.approver,
                    requester: prepared.requester,
                    reason: prepared.reason,
                    model_hash,
                    ts_ns: now_ns,
                });
                staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);

                return Ok(TransitionCommitResult {
                    object_id: prepared.raw_object_id,
                    object_ref: prepared.canonical_object_ref,
                    version: new_revision,
                    label: resulting_label,
                    path_hints: Vec::new(),
                });
            }

            // Re-verify optimistic object_version under lock to catch concurrent writes.
            let live_resolved = resolve_object_key(
                &staged.state,
                &prepared.raw_object_id,
                &prepared.content_sha256,
            )
            .or_else(|| prepared.resolved_key.clone());
            if let Some(expected_ver) = prepared.expected_version {
                let live_ver = live_resolved
                    .as_ref()
                    .and_then(|k| staged.state.get_object(k))
                    .map_or(0, |r| r.version);
                if live_ver != expected_ver {
                    return Err(ApiError::new(
                        error_code::OBJECT_VERSION_CONFLICT,
                        format!(
                            "concurrent write detected for `{}`: expected version {expected_ver}, actual {live_ver}",
                            prepared.canonical_object_ref
                        ),
                    ));
                }
            }

            let canonical_ref = live_resolved
                .as_ref()
                .map(format_object_key)
                .unwrap_or_else(|| prepared.canonical_object_ref.clone());

            let new_version = commit_object_transition(
                staged,
                self.controls.max_objects,
                live_resolved,
                ObjectTransition {
                    action: &prepared.action,
                    workspace_id: &prepared.workspace_id,
                    object_id: &prepared.raw_object_id,
                    content_sha256: &prepared.content_sha256,
                    from: prepared.from_label.clone(),
                    to: prepared.to_label.clone(),
                    pre_send_source_label: prepared.pre_send_source_label.clone(),
                    approver: &prepared.approver,
                    requester: &prepared.requester,
                    reason: prepared.reason.clone(),
                    model_hash,
                    provenance: prepared.provenance.clone(),
                    consumed_nonce: prepared.consumed_nonce.clone(),
                    now_ns,
                },
            )?;
            staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);

            Ok(TransitionCommitResult {
                object_id: prepared.raw_object_id,
                object_ref: canonical_ref,
                version: new_version,
                label: prepared.to_label,
                path_hints: prepared.path_hints,
            })
        })
    }

    /// Returns `(canonical_object_ref, object_version, effective_label)` for a filesystem object
    /// from the live committed state (used when a `POST /v1/record` had no taint mutation).
    pub(crate) fn fs_completion_object_info(
        &self,
        normalized_path: &str,
        file_meta: Option<FileObjectMeta>,
        file_content_sha256: Option<&str>,
    ) -> (String, u64, TaintLabel) {
        let locked = self.read_locked();
        let classifier = self.classifier();
        fs_object_completion_info_from_state(
            &locked.state,
            &classifier,
            normalized_path,
            file_meta,
            file_content_sha256,
        )
    }

    /// Returns active `task_ttl` [`AgentRestriction`] entries for `agent_id` at `now_ns`.
    pub(crate) fn task_ttl_restrictions(
        &self,
        agent_id: &str,
        now_ns: i64,
    ) -> Vec<AgentRestriction> {
        let locked = self.read_locked();
        let state = &locked.state;
        let mut out = Vec::new();
        for tid in state.active_tasks_for_agent(agent_id) {
            if self.task_exceeded_ttl(state, &tid, now_ns) {
                out.push(AgentRestriction {
                    source: AgentRestrictionSource::TaskTtl,
                    reason: format!(
                        "task `{tid}` exceeded max_task_ttl ({}s)",
                        self.controls.max_task_ttl_secs
                    ),
                    scope: Some(tid),
                    expires_at_ns: None,
                });
            }
        }
        out
    }

    /// Returns `true` if `agent_id` has any active task currently under task-TTL quarantine.
    pub(crate) fn is_agent_task_ttl_quarantined(&self, agent_id: &str, now_ns: i64) -> bool {
        let locked = self.read_locked();
        let state = &locked.state;
        state
            .active_tasks_for_agent(agent_id)
            .iter()
            .any(|tid| self.task_exceeded_ttl(state, tid, now_ns))
    }

    /// Returns `true` if `agent_id` still has any active task under task-TTL quarantine inside
    /// a staged (post-mutation) taint commit.
    pub(crate) fn is_agent_task_ttl_quarantined_in_staged(
        &self,
        staged: &StagedTaintCommit,
        agent_id: &str,
        now_ns: i64,
    ) -> bool {
        staged
            .state
            .active_tasks_for_agent(agent_id)
            .iter()
            .any(|tid| self.task_exceeded_ttl(&staged.state, tid, now_ns))
    }

    /// Returns persisted release transition audits matching active (non-superseded) completions
    /// by `(workspace_id, object_ref/path, content_sha256)`, optionally scoped to
    /// `enforced_workspace` (used by `GET /v1/operations/{request_id}`).
    pub(crate) fn release_audits_for_completions(
        &self,
        completions: &[FileCompletionRecord],
        enforced_workspace: Option<&str>,
    ) -> Vec<ReleaseAuditItem> {
        let locked = self.read_locked();
        locked
            .state
            .audit_trail
            .iter()
            .filter(|rec| {
                enforced_workspace
                    .is_none_or(|ws| !rec.workspace_id.is_empty() && rec.workspace_id == ws)
            })
            .filter(|rec| {
                !rec.content_sha256.is_empty()
                    && completions.iter().any(|comp| {
                        if comp.review_status == FileReviewStatus::Superseded
                            || comp.content_sha256.is_empty()
                            || rec.content_sha256 != comp.content_sha256
                        {
                            return false;
                        }
                        if !rec.workspace_id.is_empty() && rec.workspace_id != comp.workspace_id {
                            return false;
                        }
                        let path_ref =
                            (!comp.path.is_empty()).then(|| format!("path:{}", comp.path));
                        rec.object_id == comp.object_ref
                            || (!comp.path.is_empty() && rec.object_id == comp.path)
                            || path_ref.as_deref() == Some(rec.object_id.as_str())
                    })
            })
            .map(|rec| ReleaseAuditItem {
                action: rec.action.clone(),
                object_id: rec.object_id.clone(),
                content_sha256: rec.content_sha256.clone(),
                from: rec.from.clone(),
                to: rec.to.clone(),
                approver: rec.approver.clone(),
                requester: rec.requester.clone(),
                reason: rec.reason.clone(),
                model_hash: rec.model_hash.clone(),
                ts_ns: rec.ts_ns,
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_approval(
        &self,
        token_str: &str,
        expected_action: &str,
        expected_workspace: &str,
        object_id: &str,
        canonical_object_ref: &str,
        path_hints: &[String],
        current_version: u64,
        effective_from: &TaintLabel,
        content_sha256: &str,
        expected_to_label: &TaintLabel,
        requester: &str,
        now_ns: i64,
        consumed_nonces: &BTreeMap<String, i64>,
    ) -> Result<ApprovalTokenPayload, ApiError> {
        if self.approval_key.is_empty() {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "approval verification key is not configured",
            ));
        }
        let raw = URL_SAFE_NO_PAD.decode(token_str).map_err(|_| {
            ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "invalid release approval encoding",
            )
        })?;
        let mut payload: ApprovalTokenPayload = serde_json::from_slice(&raw).map_err(|_| {
            ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "invalid release approval payload",
            )
        })?;
        payload.to_label.normalize();
        if let Some(ref mut fl) = payload.from_label {
            fl.normalize();
        }

        let sig_bytes = hex::decode(&payload.signature).map_err(|_| {
            ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "invalid release approval signature",
            )
        })?;
        if sig_bytes.len() != HMAC_LEN {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "invalid release approval signature length",
            ));
        }

        if payload.v < 2 && expected_action != ACTION_TAINT_DECLASSIFY {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "legacy v1 release approvals are not valid for taint:endorse",
            ));
        }
        let msg = if payload.v >= 2 {
            let act = payload.action.as_deref().unwrap_or(ACTION_TAINT_DECLASSIFY);
            build_approval_message_v2(
                act,
                payload.workspace_id.as_deref(),
                &payload.object_id,
                payload.object_version,
                payload.from_label.as_ref(),
                &payload.content_sha256,
                &payload.to_label,
                payload.requester.as_deref(),
                &payload.nonce,
                payload.expires_at_ns,
            )
        } else {
            build_approval_message_v1(
                &payload.object_id,
                &payload.content_sha256,
                &payload.to_label,
                payload.requester.as_deref(),
                &payload.nonce,
                payload.expires_at_ns,
            )
        };
        verify(&Key::new(HMAC_SHA256, &self.approval_key), &msg, &sig_bytes).map_err(|_| {
            ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval HMAC verification failed",
            )
        })?;

        if payload.expires_at_ns <= now_ns {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval has expired",
            ));
        }
        if consumed_nonces.contains_key(&payload.nonce) {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval nonce has already been consumed",
            ));
        }
        if let Some(ref bound_action) = payload.action
            && bound_action != expected_action
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "release approval action `{bound_action}` does not match `{expected_action}`"
                ),
            ));
        }
        if let Some(ref bound_ws) = payload.workspace_id
            && bound_ws != expected_workspace
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                format!(
                    "release approval workspace `{bound_ws}` does not match `{expected_workspace}`"
                ),
            ));
        }
        if let Some(bound_ver) = payload.object_version
            && bound_ver != current_version
        {
            return Err(ApiError::new(
                error_code::OBJECT_VERSION_CONFLICT,
                format!(
                    "release approval object_version {bound_ver} does not match current version {current_version}"
                ),
            ));
        }
        if let Some(ref bound_from) = payload.from_label
            && bound_from != effective_from
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval from_label does not match current object label",
            ));
        }
        let path_hint_matches = payload
            .object_id
            .strip_prefix("path:")
            .and_then(normalize_path)
            .or_else(|| {
                (payload.object_id.starts_with('/')
                    || payload.object_id == "~"
                    || payload.object_id.starts_with("~/"))
                .then(|| normalize_path(&payload.object_id))
                .flatten()
            })
            .is_some_and(|bound_path| path_hints.iter().any(|hint| hint == &bound_path));
        let object_matches = payload.object_id == object_id
            || payload.object_id == canonical_object_ref
            || path_hint_matches;
        if !object_matches
            || payload.content_sha256 != content_sha256
            || &payload.to_label != expected_to_label
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval binding does not match request",
            ));
        }
        if let Some(ref expected_req) = payload.requester
            && expected_req != requester
        {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "release approval requester does not match request",
            ));
        }
        Ok(payload)
    }

    /// Returns `true` if `agent_id` carries any integrity defect across ALL active tasks in its
    /// current global `ctx_epoch`.
    pub(crate) fn has_any_active_integrity_defect(&self, agent_id: &str) -> bool {
        self.read_locked()
            .state
            .has_any_active_integrity_defect(agent_id)
    }

    /// Returns the active union [`TaintLabel`] held by `agent_id` across active tasks in its
    /// current epoch.
    pub(crate) fn principal_active_union_label(&self, agent_id: &str) -> TaintLabel {
        self.read_locked()
            .state
            .principal_active_union_label(agent_id)
    }

    /// Returns `true` if `agent_id` carries any active integrity defect (alias kept for tests).
    #[cfg(test)]
    pub(crate) fn has_integrity_defect(&self, agent_id: &str, _task_id: &str) -> bool {
        self.has_any_active_integrity_defect(agent_id)
    }

    /// Returns `true` if `task_id` has been observed in taint tracking state.
    pub(crate) fn has_task(&self, task_id: &str) -> bool {
        let tid = normalize_task_id(task_id);
        let locked = self.read_locked();
        let core = &locked.state.core;
        core.task_opened_ns.contains_key(&tid)
            || core.task_parents.contains_key(&tid)
            || core.closed_tasks.contains_key(&tid)
            || core.quarantined_tasks.contains(&tid)
            || locked
                .state
                .buckets
                .iter()
                .any(|b| b.principals.keys().any(|k| k.task_id == tid))
    }

    /// Returns the registered parent task for `task_id`, if any.
    pub(crate) fn registered_task_parent(&self, task_id: &str) -> Option<String> {
        let tid = normalize_task_id(task_id);
        self.read_locked()
            .state
            .core
            .task_parents
            .get(&tid)
            .cloned()
    }

    /// Returns all workspaces recorded for `task_id` in IFC taint state.
    pub(crate) fn task_workspaces(&self, task_id: &str) -> BTreeSet<String> {
        let tid = normalize_task_id(task_id);
        self.read_locked()
            .state
            .core
            .task_workspaces
            .get(&tid)
            .cloned()
            .unwrap_or_default()
    }

    /// Stages recording an optional `task_id -> parent_task_id` relationship and optional
    /// authoritative workspace binding (used by admin-authenticated `issue_delegation_root`).
    ///
    /// Performs full ancestor-chain cycle detection and refuses to overwrite an existing
    /// different parent mapping.
    pub(crate) fn stage_register_task_metadata(
        &self,
        task_id: &str,
        parent_task_id: Option<&str>,
        workspace_id: Option<&str>,
        now_ns: i64,
    ) -> Result<Option<StagedTaintCommit>, ApiError> {
        let task_id = normalize_task_id(task_id);
        if task_id == DEFAULT_TASK_ID {
            return Ok(None);
        }
        let parent_norm = parent_task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_task_id);
        if parent_norm.as_deref() == Some(task_id.as_str()) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("task '{task_id}' cannot be its own parent"),
            ));
        }
        let ws_norm = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let locked = self.read_locked();
        locked.state.ensure_task_not_closed(&task_id)?;

        let mut need_parent = false;
        if let Some(ref parent_tid) = parent_norm {
            if let Some(existing) = locked.state.core.task_parents.get(&task_id) {
                if existing != parent_tid {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        format!(
                            "task '{task_id}' already has registered parent '{existing}'; cannot overwrite with '{parent_tid}'"
                        ),
                    ));
                }
            } else {
                // Full ancestor-chain cycle detection before registering `task_id -> parent_tid`.
                let mut visited = BTreeSet::new();
                let mut cur = Some(parent_tid.as_str());
                while let Some(anc) = cur {
                    if anc == task_id.as_str() || !visited.insert(anc.to_string()) {
                        return Err(ApiError::new(
                            error_code::DELEGATION_INVALID,
                            format!(
                                "registering parent '{parent_tid}' for task '{task_id}' would create a cycle"
                            ),
                        ));
                    }
                    cur = locked.state.core.task_parents.get(anc).map(String::as_str);
                }
                need_parent = true;
            }
        }

        let need_ws = ws_norm.as_ref().is_some_and(|ws| {
            !locked
                .state
                .core
                .task_workspaces
                .get(&task_id)
                .is_some_and(|set| set.contains(ws))
        });
        if !need_parent && !need_ws {
            return Ok(None);
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(&locked.state, &self.state_clone_count);
        drop(locked);

        staged.ensure_task_opened(&task_id, now_ns)?;
        if need_parent && let Some(parent_tid) = parent_norm {
            staged
                .core_mut()
                .task_parents
                .insert(task_id.clone(), parent_tid);
        }
        if need_ws && let Some(ws) = ws_norm {
            staged
                .core_mut()
                .task_workspaces
                .entry(task_id)
                .or_default()
                .insert(ws);
        }
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Returns `true` if `task_id` has been permanently closed in IFC taint state.
    pub(crate) fn is_task_closed(&self, task_id: &str) -> bool {
        let tid = normalize_task_id(task_id);
        tid != DEFAULT_TASK_ID
            && self
                .read_locked()
                .state
                .core
                .closed_tasks
                .contains_key(&tid)
    }

    /// Populates read-only normalized IFC state fields in `out` for differential verification.
    pub(crate) fn populate_security_snapshot(&self, out: &mut SecuritySnapshot) {
        let locked = self.read_locked();
        let state = &locked.state;
        for (mount, rec) in &state.core.mount_objects {
            out.objects.insert(
                format!("mount:{mount}"),
                ObjectSnapshot {
                    conf: rec.label.conf.clone(),
                    integ: rec.label.integ.clone(),
                    version: rec.version,
                },
            );
        }
        for bucket in &state.buckets {
            for (key, rec) in &bucket.objects {
                out.objects.insert(
                    format_object_key(key),
                    ObjectSnapshot {
                        conf: rec.label.conf.clone(),
                        integ: rec.label.integ.clone(),
                        version: rec.version,
                    },
                );
            }
            for (path, key) in &bucket.path_index {
                out.path_index.insert(path.clone(), format_object_key(key));
            }
            for (key, (sha, label)) in &bucket.declassified_hashes {
                out.declassified_hashes.insert(
                    format_object_key(key),
                    (
                        sha.clone(),
                        label.conf.iter().cloned().collect(),
                        label.integ.iter().cloned().collect(),
                    ),
                );
            }
        }
        for (key, &bits) in &state.core.typed_channel_bits {
            let micro_bits = (bits.max(0.0) * 1_000_000.0).round() as u64;
            out.typed_channel_bits.insert(
                format!("{}:{}:{}", key.agent_id, key.epoch, key.channel),
                micro_bits,
            );
        }
        out.taint_closed_tasks = state.core.closed_tasks.keys().cloned().collect();
    }

    /// Computes a snapshot summary of active principals, tracked objects, `taint_spread`, and
    /// threshold/quarantine alerts.
    pub(crate) fn state_summary(&self) -> TaintStateResponse {
        let locked = self.read_locked();
        let state = &locked.state;
        let mut active_pairs = BTreeSet::new();
        for bucket in &state.buckets {
            for key in bucket.principals.keys() {
                if state.is_task_active_for_union(&key.task_id) {
                    active_pairs.insert((key.agent_id.clone(), key.task_id.clone()));
                }
            }
        }

        let mut principals = Vec::with_capacity(active_pairs.len());
        let mut tainted_principal_count = 0usize;
        for (agent_id, task_id) in active_pairs {
            let epoch = state.current_epoch(&agent_id);
            if let Some(entry) = state.get_principal(&PrincipalKey {
                agent_id: agent_id.clone(),
                task_id: task_id.clone(),
                epoch,
            }) {
                if !entry.label.is_empty() {
                    tainted_principal_count += 1;
                }
                principals.push(PrincipalTaintSummary {
                    agent_id,
                    quarantined: state.core.quarantined_tasks.contains(&task_id),
                    task_id,
                    epoch,
                    version: entry.version,
                    label: entry.label.clone(),
                });
            }
        }

        let principal_count = principals.len();
        let taint_spread = if principal_count == 0 {
            0.0
        } else {
            tainted_principal_count as f64 / principal_count as f64
        };

        let mut structured_alerts: Vec<TaintAlert> = state.alerts.iter().cloned().collect();
        if tainted_principal_count > 0 && taint_spread >= self.controls.spread_alert_threshold {
            let spread_alert = TaintAlert::legacy(format!(
                "taint_spread {:.2} reached alert threshold {:.2} ({tainted_principal_count}/{principal_count})",
                taint_spread, self.controls.spread_alert_threshold
            ));
            if !structured_alerts.contains(&spread_alert) {
                structured_alerts.push(spread_alert);
            }
        }
        if structured_alerts.len() > MAX_ALERTS_LEN {
            let excess = structured_alerts.len() - MAX_ALERTS_LEN;
            structured_alerts.drain(..excess);
        }
        let alerts: Vec<String> = structured_alerts
            .iter()
            .map(|a| a.message.clone())
            .collect();

        TaintStateResponse {
            principal_count,
            tainted_principal_count,
            object_count: state.object_count(),
            taint_spread,
            alerts,
            structured_alerts,
            principals,
        }
    }

    /// Stages marking `task_id` as closed without writing to disk or publishing in-memory state.
    ///
    /// Monotonically bumps `(agent_id, epoch)` union versions for any affected agent whose active
    /// union label changes upon closing `task_id`. `"default"` is never sealed.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn stage_close_task(
        &self,
        task_id: &str,
        now_ns: i64,
    ) -> Result<Option<StagedTaintCommit>, ApiError> {
        self.stage_close_task_with_parent(task_id, None, now_ns)
    }

    /// Stages closing `task_id`, atomically merging active current-epoch principal taint labels
    /// into an active (unclosed) `parent_task_id` before sealing `task_id` in `closed_tasks`.
    pub(crate) fn stage_close_task_with_parent(
        &self,
        task_id: &str,
        override_parent_task_id: Option<&str>,
        now_ns: i64,
    ) -> Result<Option<StagedTaintCommit>, ApiError> {
        let task_id = normalize_task_id(task_id);
        if task_id == DEFAULT_TASK_ID {
            // Long-lived direct `"default"` sessions are reset via `advance_epoch`, never sealed
            // in `closed_tasks` (preventing blind spots on subsequent direct requests).
            return Ok(None);
        }
        let locked = self.read_locked();
        if locked.state.core.closed_tasks.contains_key(&task_id) {
            return Ok(None);
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedTaintMut::from_state(&locked.state, &self.state_clone_count);
        drop(locked);

        let affected_before: Vec<(String, u64, TaintLabel)> = staged
            .state
            .agents_in_task(&task_id)
            .into_iter()
            .map(|agent| {
                let epoch = staged.state.current_epoch(&agent);
                let label = staged.state.principal_active_union_label(&agent);
                (agent, epoch, label)
            })
            .collect();

        let override_parent = override_parent_task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_task_id);
        if override_parent.as_deref() == Some(task_id.as_str()) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("parent_task_id cannot equal closing task '{task_id}'"),
            ));
        }
        if let Some(ref ov) = override_parent {
            if let Some(existing) = staged.state.core.task_parents.get(&task_id)
                && existing != ov
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "close parent_task_id '{ov}' conflicts with registered parent '{existing}' for task '{task_id}'"
                    ),
                ));
            }
            let mut visited = BTreeSet::new();
            let mut cur = Some(ov.as_str());
            while let Some(anc) = cur {
                if anc == task_id.as_str() || !visited.insert(anc.to_string()) {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        format!(
                            "parent_task_id '{ov}' forms a cycle with closing task '{task_id}'"
                        ),
                    ));
                }
                cur = staged.state.core.task_parents.get(anc).map(String::as_str);
            }
        }

        // If `task_id` has an explicit parent chain (registered or provided on admin close),
        // walk upward to find the nearest unclosed ancestor; if every explicit ancestor is
        // already closed, fall back to `DEFAULT_TASK_ID` so closing a child subtask never
        // washes away taint. Top-level root tasks without a parent preserve standard close.
        let initial_parent =
            override_parent.or_else(|| staged.state.core.task_parents.get(&task_id).cloned());
        let merge_target = initial_parent.map(|start_parent| {
            let mut visited = BTreeSet::new();
            let mut cur = Some(start_parent);
            while let Some(anc) = cur {
                if anc == task_id || !visited.insert(anc.clone()) {
                    break;
                }
                if !staged.state.core.closed_tasks.contains_key(&anc) {
                    return anc;
                }
                cur = staged.state.core.task_parents.get(&anc).cloned();
            }
            DEFAULT_TASK_ID.to_string()
        });

        let mut bumped_agents = BTreeSet::new();
        if let Some(parent_tid) = merge_target {
            let parent_tasks = vec![parent_tid];
            for (agent, epoch, _) in &affected_before {
                let sub_key = PrincipalKey {
                    agent_id: agent.clone(),
                    task_id: task_id.clone(),
                    epoch: *epoch,
                };
                if let Some(sub_label) = staged
                    .state
                    .get_principal(&sub_key)
                    .map(|vl| vl.label.clone())
                    .filter(|l| !l.is_empty())
                {
                    let version_before = staged.state.principal_active_union(agent).1;
                    let _ =
                        staged.join_principal_tasks(agent, &parent_tasks, &sub_label, now_ns)?;
                    if staged.state.principal_active_union(agent).1 == version_before {
                        staged.bump_principal_union_version(agent, *epoch);
                    }
                    bumped_agents.insert(agent.clone());
                }
            }
        }

        staged.core_mut().task_parents.remove(&task_id);
        staged.core_mut().task_workspaces.remove(&task_id);
        staged.core_mut().task_revisions.remove(&task_id);
        staged.core_mut().closed_tasks.insert(task_id, now_ns);
        for (agent, epoch, before_label) in affected_before {
            if bumped_agents.contains(&agent) {
                continue;
            }
            let after_label = staged.state.principal_active_union_label(&agent);
            if after_label != before_label {
                staged.bump_principal_union_version(&agent, epoch);
            }
        }
        staged.prune_bounded(now_ns, self.controls.max_task_ttl_secs);

        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Marks `task_id` as closed and persists the updated state.
    #[cfg(test)]
    pub(crate) fn close_task(&self, task_id: &str, now_ns: i64) -> Result<(), ApiError> {
        self.close_task_with_parent(task_id, None, now_ns)
    }

    /// Marks `task_id` as closed (merging into `parent_task_id` when active) and persists state.
    pub(crate) fn close_task_with_parent(
        &self,
        task_id: &str,
        parent_task_id: Option<&str>,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        if let Some(mut staged) =
            self.stage_close_task_with_parent(task_id, parent_task_id, now_ns)?
        {
            let entries = staged.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.commit_staged_taint(staged);
        }
        Ok(())
    }
}

fn serialize_state(state: &TaintPersistedState) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedEnvelopeRef {
        v: TAINT_STATE_VERSION,
        state,
    })
    .map_err(|err| format!("failed to serialize taint state: {err}"))
}

fn serialize_core(state: &TaintCoreState) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedCoreEnvelopeRef {
        v: TAINT_STATE_VERSION,
        state,
    })
    .map_err(|err| format!("failed to serialize taint core state: {err}"))
}

fn serialize_audit(audit_trail: &VecDeque<AuditRecord>) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedAuditEnvelopeRef {
        v: TAINT_STATE_VERSION,
        audit_trail,
    })
    .map_err(|err| format!("failed to serialize taint audit trail: {err}"))
}

fn serialize_alerts(alerts: &VecDeque<TaintAlert>) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedAlertsEnvelopeRef {
        v: TAINT_STATE_VERSION,
        alerts,
    })
    .map_err(|err| format!("failed to serialize taint alerts: {err}"))
}

fn serialize_bucket(bucket: &TaintObjectBucket) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedBucketEnvelopeRef {
        v: TAINT_STATE_VERSION,
        bucket,
    })
    .map_err(|err| format!("failed to serialize taint object bucket: {err}"))
}

fn validate_core_maps(
    principals: &BTreeMap<PrincipalKey, VersionedLabel>,
    agent_epochs: &BTreeMap<String, u64>,
    principal_union_versions: &mut BTreeMap<(String, u64), u64>,
    typed_channel_bits: &BTreeMap<TypedChannelKey, f64>,
) -> Result<(), String> {
    for key in principals.keys() {
        if key.agent_id.trim().is_empty() || key.task_id.trim().is_empty() {
            return Err("corrupt persisted taint state: empty principal key".to_string());
        }
        let _ = key.epoch;
    }
    for agent_id in agent_epochs.keys() {
        if agent_id.trim().is_empty() {
            return Err("corrupt persisted taint state: empty epoch key".to_string());
        }
    }
    for (agent_id, _) in principal_union_versions.keys() {
        if agent_id.trim().is_empty() {
            return Err(
                "corrupt persisted taint state: empty principal_union_versions key".to_string(),
            );
        }
    }
    for (key, bits) in typed_channel_bits {
        if key.agent_id.trim().is_empty()
            || key.channel.trim().is_empty()
            || !bits.is_finite()
            || *bits < 0.0
        {
            return Err("corrupt persisted taint state: invalid typed_channel_bits".to_string());
        }
    }
    // Backfill monotonic union versions for legacy snapshots written before .
    if principal_union_versions.is_empty() && !principals.is_empty() {
        for (key, entry) in principals {
            if entry.version > 0 {
                let slot = principal_union_versions
                    .entry((key.agent_id.clone(), key.epoch))
                    .or_insert(0);
                *slot = (*slot).max(entry.version);
            }
        }
    }
    Ok(())
}

fn deserialize_core_wire(bytes: &[u8]) -> Result<TaintCoreWire, String> {
    if bytes.is_empty() {
        return Err("corrupt persisted taint state: empty payload".to_string());
    }
    let mut env: PersistedCoreEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("corrupt persisted taint state: {err}"))?;
    if env.v != TAINT_STATE_VERSION {
        return Err(format!(
            "unsupported persisted taint state version {} (expected {TAINT_STATE_VERSION})",
            env.v
        ));
    }
    if usize::from(env.state.bucket_count) != TAINT_BUCKET_COUNT {
        return Err(format!(
            "corrupt persisted taint state: unsupported bucket_count {} (expected {TAINT_BUCKET_COUNT})",
            env.state.bucket_count
        ));
    }
    validate_core_maps(
        &env.state.principals,
        &env.state.agent_epochs,
        &mut env.state.principal_union_versions,
        &env.state.typed_channel_bits,
    )?;
    Ok(env.state)
}

#[cfg(test)]
fn deserialize_core(bytes: &[u8]) -> Result<TaintCoreState, String> {
    let w = deserialize_core_wire(bytes)?;
    Ok(TaintCoreState {
        bucket_count: w.bucket_count,
        nonempty_buckets: w.nonempty_buckets,
        agent_epochs: w.agent_epochs,
        mount_objects: w.mount_objects,
        pending_moves: w.pending_moves,
        typed_channel_bits: w.typed_channel_bits,
        task_opened_ns: w.task_opened_ns,
        task_parents: w.task_parents,
        task_workspaces: w.task_workspaces,
        task_revisions: w.task_revisions,
        closed_tasks: w.closed_tasks,
        quarantined_tasks: w.quarantined_tasks,
        consumed_nonces: w.consumed_nonces,
    })
}

fn deserialize_audit(bytes: &[u8]) -> Result<VecDeque<AuditRecord>, String> {
    if bytes.is_empty() {
        return Err("corrupt persisted taint state: empty audit payload".to_string());
    }
    let env: PersistedAuditEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("corrupt persisted taint audit state: {err}"))?;
    if env.v != TAINT_STATE_VERSION {
        return Err(format!(
            "unsupported persisted taint audit version {} (expected {TAINT_STATE_VERSION})",
            env.v
        ));
    }
    Ok(env.audit_trail)
}

fn deserialize_alerts(bytes: &[u8]) -> Result<VecDeque<TaintAlert>, String> {
    if bytes.is_empty() {
        return Err("corrupt persisted taint state: empty alerts payload".to_string());
    }
    let env: PersistedAlertsEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("corrupt persisted taint alerts state: {err}"))?;
    if env.v != TAINT_STATE_VERSION {
        return Err(format!(
            "unsupported persisted taint alerts version {} (expected {TAINT_STATE_VERSION})",
            env.v
        ));
    }
    Ok(env.alerts.into_iter().map(TaintAlert::from).collect())
}

fn deserialize_seq(bytes: &[u8]) -> Result<u64, String> {
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        format!(
            "corrupt persisted taint seq: expected 8 bytes, got {}",
            bytes.len()
        )
    })?;
    Ok(u64::from_be_bytes(arr))
}

fn deserialize_bucket(bytes: &[u8], expected_idx: usize) -> Result<TaintObjectBucket, String> {
    if bytes.is_empty() {
        return Err(format!(
            "corrupt persisted taint state: empty bucket {expected_idx:02} payload"
        ));
    }
    let env: PersistedBucketEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("corrupt persisted taint state: bucket {expected_idx:02}: {err}"))?;
    if env.v != TAINT_STATE_VERSION {
        return Err(format!(
            "unsupported persisted taint state version {} in bucket {expected_idx:02} (expected {TAINT_STATE_VERSION})",
            env.v
        ));
    }
    for key in env.bucket.objects.keys() {
        if matches!(key, ObjectKey::Mount(_)) || bucket_idx_object_key(key) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced object key in bucket {expected_idx:02}"
            ));
        }
    }
    for key in env.bucket.declassified_hashes.keys() {
        if bucket_idx_object_key(key) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced declassified_hashes key in bucket {expected_idx:02}"
            ));
        }
    }
    for key in env.bucket.declassified_coverage.keys() {
        if bucket_idx_object_key(key) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced declassified_coverage key in bucket {expected_idx:02}"
            ));
        }
    }
    for path in env.bucket.path_index.keys() {
        if bucket_idx_str(path) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced path_index key in bucket {expected_idx:02}"
            ));
        }
    }
    for id in env.bucket.object_index.keys() {
        if bucket_idx_str(id) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced object_index key in bucket {expected_idx:02}"
            ));
        }
    }
    for key in env.bucket.principals.keys() {
        if key.agent_id.trim().is_empty() || key.task_id.trim().is_empty() {
            return Err(format!(
                "corrupt persisted taint state: empty principal key in bucket {expected_idx:02}"
            ));
        }
        if bucket_idx_str(&key.agent_id) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced principal key in bucket {expected_idx:02}"
            ));
        }
    }
    for (agent_id, _) in env.bucket.principal_union_versions.keys() {
        if agent_id.trim().is_empty() {
            return Err(format!(
                "corrupt persisted taint state: empty principal_union_versions key in bucket {expected_idx:02}"
            ));
        }
        if bucket_idx_str(agent_id) != expected_idx {
            return Err(format!(
                "corrupt persisted taint state: misplaced principal_union_versions key in bucket {expected_idx:02}"
            ));
        }
    }
    Ok(env.bucket)
}

fn deserialize_state(bytes: &[u8]) -> Result<TaintPersistedState, String> {
    if bytes.is_empty() {
        return Err("corrupt persisted taint state: empty payload".to_string());
    }
    let mut env: PersistedEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| format!("corrupt persisted taint state: {err}"))?;
    if env.v != TAINT_STATE_VERSION {
        return Err(format!(
            "unsupported persisted taint state version {} (expected {TAINT_STATE_VERSION})",
            env.v
        ));
    }
    validate_core_maps(
        &env.state.principals,
        &env.state.agent_epochs,
        &mut env.state.principal_union_versions,
        &env.state.typed_channel_bits,
    )?;
    // Ensure monotonic global object version counter is at least the highest persisted object or
    // pending-move snapshot version.
    let max_obj_ver = env
        .state
        .objects
        .values()
        .map(|r| r.version)
        .max()
        .unwrap_or(0);
    let max_pending_ver = env
        .state
        .pending_moves
        .values()
        .filter_map(|pm| pm.src_version)
        .max()
        .unwrap_or(0);
    let version_floor = max_obj_ver.max(max_pending_ver);
    if env.state.next_object_version < version_floor {
        env.state.next_object_version = version_floor;
    }
    Ok(env.state)
}

fn format_object_key(key: &ObjectKey) -> String {
    match key {
        ObjectKey::Inode {
            dev,
            inode,
            r#gen: generation,
        } => format!("inode:{dev}:{inode}:{generation}"),
        ObjectKey::Path(p) => format!("path:{p}"),
        ObjectKey::Message(sha) => format!("msg:{sha}"),
        ObjectKey::External { host, path } => format!("ext:{host}:{path}"),
        ObjectKey::Mount(m) => format!("mount:{m}"),
    }
}

fn encode_object_key(key: &ObjectKey) -> Option<String> {
    serde_json::to_string(key).ok()
}

fn decode_object_key(raw: &str) -> Option<ObjectKey> {
    serde_json::from_str(raw).ok()
}

fn tasks_and_principal_ready(state: &TaintState, agent_id: &str, task_ids: &[String]) -> bool {
    let epoch = state.current_epoch(agent_id);
    task_ids.iter().all(|tid| {
        tid == DEFAULT_TASK_ID
            || (state.core.task_opened_ns.contains_key(tid)
                && state
                    .get_principal(&PrincipalKey {
                        agent_id: agent_id.to_string(),
                        task_id: tid.clone(),
                        epoch,
                    })
                    .is_some())
    })
}

fn principal_tasks_already_hold(
    state: &TaintState,
    agent_id: &str,
    task_ids: &[String],
    delta: &TaintLabel,
) -> bool {
    if delta.is_empty() {
        return true;
    }
    let epoch = state.current_epoch(agent_id);
    task_ids.iter().all(|tid| {
        (tid == DEFAULT_TASK_ID || state.core.task_opened_ns.contains_key(tid))
            && state
                .get_principal(&PrincipalKey {
                    agent_id: agent_id.to_string(),
                    task_id: tid.clone(),
                    epoch,
                })
                .is_some_and(|entry| delta.leq(&entry.label))
    })
}

fn collect_shell_spawn_mounts(event: &Event, envelope: Option<&RequestEnvelope>) -> Vec<String> {
    let explicit_mounts: Vec<String> = envelope
        .and_then(|e| e.writable_mounts.as_ref())
        .map(|mounts| {
            mounts
                .iter()
                .map(|m| normalize_path(m).unwrap_or_else(|| "/".to_string()))
                .filter(|m| !m.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !explicit_mounts.is_empty() {
        return explicit_mounts;
    }
    // Without declared writable_mounts, conservatively tag both `cwd` and the root mount `"/"`.
    let mut mounts = Vec::with_capacity(2);
    if let Some(cwd) = input_str(event, "cwd")
        .and_then(normalize_path)
        .filter(|p| !p.is_empty() && p != "/")
    {
        mounts.push(cwd);
    }
    mounts.push("/".to_string());
    mounts
}

fn normalize_task_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_TASK_ID.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_task_id_list<'a>(ids: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in ids {
        let norm = normalize_task_id(raw);
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    if out.is_empty() {
        out.push(DEFAULT_TASK_ID.to_string());
    }
    out
}

fn is_fs_action(action: &str) -> bool {
    action.starts_with("fs:")
}

fn normalize_http_path(raw: &str) -> String {
    normalize_url_path(raw)
        .unwrap_or_else(|_| normalize_path(raw).unwrap_or_else(|| "/".to_string()))
}

/// Strictly validates and normalizes a filesystem path, rejecting NUL bytes, whitespace-only
/// strings, above-root `..` traversal, and relative paths.
pub(crate) fn validate_fs_path(raw: &str) -> Result<String, ApiError> {
    if raw.contains('\0') {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid filesystem path '{raw}': path must not contain NUL bytes"),
        ));
    }
    let trimmed = raw.trim();
    if !(trimmed.starts_with('/') || trimmed == "~" || trimmed.starts_with("~/")) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("filesystem path '{raw}' must be absolute (start with '/' or '~')"),
        ));
    }
    let norm = normalize_lexical_path(trimmed).map_err(|err| {
        ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid filesystem path '{raw}': {err}"),
        )
    })?;
    if norm.starts_with('/') || norm == "~" || norm.starts_with("~/") {
        Ok(norm)
    } else {
        Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("filesystem path '{raw}' must be absolute (start with '/' or '~')"),
        ))
    }
}

const FS_EVENT_PATH_FIELDS: [&str; 5] =
    ["path", "dst_path", "target_path", "src_path", "destination"];

enum CanonicalFsInput {
    String(String),
    Entity { ty: String, id: String },
}

impl CanonicalFsInput {
    fn as_path(&self) -> &str {
        match self {
            Self::String(s) => s.as_str(),
            Self::Entity { id, .. } => id.as_str(),
        }
    }

    fn into_value(self) -> Value {
        match self {
            Self::String(s) => Value::String(s),
            Self::Entity { ty, id } => Value::Entity { ty, id },
        }
    }
}

fn validate_fs_input_value(
    field: &str,
    bag: &str,
    val: &Value,
) -> Result<Option<(CanonicalFsInput, bool)>, ApiError> {
    match val {
        Value::String(raw) => {
            let norm = validate_fs_path(raw)?;
            let changed = norm != *raw;
            Ok(Some((CanonicalFsInput::String(norm), changed)))
        }
        Value::Entity { ty, id } => {
            let norm = validate_fs_path(id)?;
            let changed = norm != *id;
            Ok(Some((
                CanonicalFsInput::Entity {
                    ty: ty.clone(),
                    id: norm,
                },
                changed,
            )))
        }
        Value::Null => Ok(None),
        _ => Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid filesystem path in {bag} input.{field}: expected string"),
        )),
    }
}

fn validate_fs_envelope_paths(envelope: Option<&RequestEnvelope>) -> Result<(), ApiError> {
    if let Some(env) = envelope {
        if let Some(raw) = env.move_src.as_deref() {
            validate_fs_path(raw)?;
        }
        if let Some(raw) = env.move_dst.as_deref() {
            validate_fs_path(raw)?;
        }
    }
    Ok(())
}

/// Validates and lexically canonicalizes all filesystem path fields on `fs:*` actions fail-closed,
/// writing normalized paths back into both `logged` and `request_context` `input.*` bags whenever
/// present so Cedar evaluation, temporal history, delegation scope checks, IFC taint matching, and
/// audit records all observe the identical canonical path.
pub(crate) fn canonicalize_fs_event_paths(
    action: &str,
    event: Event,
    envelope: Option<&RequestEnvelope>,
) -> Result<Event, ApiError> {
    if !is_fs_action(action) {
        return Ok(event);
    }
    let mut logged_updates: Vec<(&'static str, Value)> = Vec::new();
    let mut ctx_updates: Vec<(&'static str, Value)> = Vec::new();

    for field in FS_EVENT_PATH_FIELDS {
        let logged_norm = match event.field("input", field) {
            Some(val) => validate_fs_input_value(field, "logged", val)?,
            None => None,
        };
        let ctx_key = ["input".to_string(), field.to_string()];
        let ctx_norm = match event.request_context_path(&ctx_key) {
            Some(val) => validate_fs_input_value(field, "context", val)?,
            None => None,
        };
        if let (Some((l, _)), Some((c, _))) = (&logged_norm, &ctx_norm)
            && l.as_path() != c.as_path()
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!(
                    "conflicting filesystem path for input.{field}: logged '{}' differs from context '{}'",
                    l.as_path(),
                    c.as_path()
                ),
            ));
        }
        if let Some((norm, changed)) = logged_norm
            && changed
        {
            logged_updates.push((field, norm.into_value()));
        }
        if let Some((norm, changed)) = ctx_norm
            && changed
        {
            ctx_updates.push((field, norm.into_value()));
        }
    }
    validate_fs_envelope_paths(envelope)?;

    if logged_updates.is_empty() && ctx_updates.is_empty() {
        return Ok(event);
    }

    let mut builder = event.into_builder();
    for (field, val) in logged_updates {
        builder = builder.field("input", field, val);
    }
    for (field, val) in ctx_updates {
        builder = builder.request_context("input", field, val);
    }
    Ok(builder.build())
}

/// Validates all filesystem path fields on `fs:*` actions fail-closed.
pub(crate) fn validate_fs_event_paths(
    action: &str,
    event: &Event,
    envelope: Option<&RequestEnvelope>,
) -> Result<(), ApiError> {
    if !is_fs_action(action) {
        return Ok(());
    }
    for field in FS_EVENT_PATH_FIELDS {
        let logged_norm = match event.field("input", field) {
            Some(val) => validate_fs_input_value(field, "logged", val)?,
            None => None,
        };
        let ctx_key = ["input".to_string(), field.to_string()];
        let ctx_norm = match event.request_context_path(&ctx_key) {
            Some(val) => validate_fs_input_value(field, "context", val)?,
            None => None,
        };
        if let (Some((l, _)), Some((c, _))) = (&logged_norm, &ctx_norm)
            && l.as_path() != c.as_path()
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!(
                    "conflicting filesystem path for input.{field}: logged '{}' differs from context '{}'",
                    l.as_path(),
                    c.as_path()
                ),
            ));
        }
    }
    validate_fs_envelope_paths(envelope)
}

/// Canonical filesystem path normalization shared with `pdp.rs` for admission permit matching.
pub(crate) fn normalize_fs_path(raw: &str) -> Option<String> {
    normalize_path(raw)
}

fn is_metadata_only_read(event: &Event) -> bool {
    matches!(
        input_str(event, "operation"),
        Some("read_metadata" | "enumerate" | "change_dir" | "read_link")
    )
}

fn filter_meta_only(label: &TaintLabel) -> TaintLabel {
    TaintLabel {
        conf: label
            .conf
            .iter()
            .filter(|tag| tag.starts_with(META_TAG_PREFIX))
            .cloned()
            .collect(),
        integ: BTreeSet::new(),
    }
}

fn input_field<'a>(event: &'a Event, key: &str) -> Option<&'a Value> {
    event
        .field("input", key)
        .filter(|v| !v.is_null())
        .or_else(|| {
            event
                .request_context_path(&["input".to_string(), key.to_string()])
                .filter(|v| !v.is_null())
        })
}

fn input_str<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match input_field(event, key) {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Entity { id, .. }) => Some(id.as_str()),
        _ => None,
    }
}

fn output_str<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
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

/// Resolves a typed-channel escape and returns `(channel_name, bits_to_debit, max_bits)`.
///
/// When `rule.enum_values` is declared, requires `envelope.typed_enum_value` to match an allowed
/// enum member. When `payload_label.conf` is empty, returns `bits_to_debit = 0.0` so no
/// confidentiality budget is consumed for untainted payloads.
fn resolve_typed_channel_bits(
    classifier: &WorldClassifier,
    event: &Event,
    envelope: Option<&RequestEnvelope>,
    payload_label: &TaintLabel,
) -> Option<(String, f64, f64)> {
    let ch_name = envelope
        .and_then(|e| e.typed_channel.as_deref())
        .or_else(|| input_str(event, "channel"))
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let rule = classifier.find_typed_channel(ch_name)?;
    let bits = if !rule.enum_values.is_empty() {
        let enum_val = envelope
            .and_then(|e| e.typed_enum_value.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        if !rule.enum_values.iter().any(|allowed| allowed == enum_val) {
            return None;
        }
        if let Some(enum_size) = envelope.and_then(|e| e.typed_enum_size)
            && (enum_size < 2 || enum_size > rule.max_enum_size)
        {
            return None;
        }
        if payload_label.conf.is_empty() {
            0.0
        } else {
            f64::from(rule.max_enum_size).log2()
        }
    } else {
        let enum_size = envelope.and_then(|e| e.typed_enum_size)?;
        if enum_size < 2 || enum_size > rule.max_enum_size {
            return None;
        }
        if payload_label.conf.is_empty() {
            0.0
        } else {
            f64::from(enum_size).log2()
        }
    };
    Some((ch_name.to_string(), bits, rule.max_bits))
}

/// Returns `true` when `action` is `Box::Action::"mcp:call"` or `event` is a per-tool
/// namespaced MCP action (`<ServerNs>::Action::"<tool>"`).
fn is_mcp_action(action: &str, event: &Event) -> bool {
    action == ACTION_MCP_CALL || extract_namespaced_mcp_action(event).is_some()
}

/// Parses a task-level endorsement target selector `"task:<task_id>"`, rejecting
/// `DEFAULT_TASK_ID` (`"default"`) so global default-task taints cannot be cleared in bulk.
pub(crate) fn parse_task_endorse_target(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix("task:")?.trim();
    if rest.is_empty()
        || rest == DEFAULT_TASK_ID
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(rest.to_string())
}

/// Validates and canonicalizes an approval `object_id` before signing.
fn canonicalize_approval_object_id(raw: &str) -> Result<String, ApiError> {
    if let Some(task_id) = parse_task_endorse_target(raw) {
        return Ok(format!("task:{task_id}"));
    }
    if raw.starts_with('/') || raw == "~" || raw.starts_with("~/") {
        let norm = normalize_path(raw).ok_or_else(|| {
            ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid filesystem path object_id `{raw}`"),
            )
        })?;
        return Ok(format!("path:{norm}"));
    }
    if raw.contains(':') {
        let key = parse_typed_object_ref(raw).ok_or_else(|| {
            ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!(
                    "invalid approval object_id `{raw}`: supported prefixes are `inode:`, `path:`, `msg:`, `ext:`, `mount:`, and `task:` (or an absolute/`~/` filesystem path)"
                ),
            )
        })?;
        return Ok(format_object_key(&key));
    }
    Ok(raw.to_string())
}

fn input_u16(event: &Event, key: &str) -> Option<u16> {
    match input_field(event, key) {
        Some(Value::Int(n)) => u16::try_from(*n).ok(),
        _ => None,
    }
}

fn input_string_list(event: &Event, key: &str) -> Vec<String> {
    match input_field(event, key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn normalize_path(raw: &str) -> Option<String> {
    // Reuse `dbox_proto::normalize_lexical_path` fail-closed: reject NUL, empty,
    // above-root traversal, and relative paths instead of falling back to the raw string.
    let norm = normalize_lexical_path(raw).ok()?;
    if norm.starts_with('/') || norm == "~" || norm.starts_with("~/") {
        Some(norm)
    } else {
        None
    }
}

fn path_under_mount(path: &str, mount_prefix: &str) -> bool {
    if mount_prefix.is_empty() || path.is_empty() {
        return false;
    }
    if mount_prefix == "/" {
        return path.starts_with('/') || path == "~" || path.starts_with("~/");
    }
    path == mount_prefix
        || (path.starts_with(mount_prefix)
            && path.as_bytes().get(mount_prefix.len()) == Some(&b'/'))
}

fn parent_dir(path: &str) -> Option<&str> {
    let idx = path.rfind('/')?;
    if idx == 0 {
        Some("/")
    } else {
        Some(&path[..idx])
    }
}

fn parent_dir_supremum_label(state: &TaintState, path: &str) -> TaintLabel {
    let Some(dir) = parent_dir(path) else {
        return TaintLabel::empty();
    };
    let prefix = if dir == "/" {
        "/".to_string()
    } else {
        format!("{dir}/")
    };
    let mut sup = TaintLabel::empty();
    for bucket in &state.buckets {
        for (indexed_path, key) in bucket
            .path_index
            .range(prefix.clone()..)
            .take_while(|(p, _)| p.starts_with(&prefix))
        {
            if parent_dir(indexed_path) == Some(dir)
                && let Some(rec) = state.get_object(key)
            {
                sup.join_in_place(&rec.label);
            }
        }
        for (key, rec) in bucket
            .objects
            .range(ObjectKey::Path(prefix.clone())..)
            .take_while(|(k, _)| matches!(k, ObjectKey::Path(p) if p.starts_with(&prefix)))
        {
            if let ObjectKey::Path(obj_path) = key
                && parent_dir(obj_path) == Some(dir)
            {
                sup.join_in_place(&rec.label);
            }
        }
    }
    sup
}

fn source_label_for_fs_path(classifier: &WorldClassifier, path: &str) -> TaintLabel {
    let mut out = classifier.classify_fs_path(path).content_label();
    for src in &classifier.legacy_sources {
        let Ok(scope) = src.parsed_scope() else {
            continue;
        };
        if scope.action != ACTION_FS_READ && scope.action != "*" {
            continue;
        }
        let Some(path_pat) = scope.selectors.get("path") else {
            continue;
        };
        if dbox_proto::glob_match(path_pat, path) {
            out.join_in_place(&src.content_label());
        }
    }
    out
}

fn lookup_fs_object_label(
    state: &TaintState,
    path: Option<&str>,
    file_meta: Option<FileObjectMeta>,
) -> TaintLabel {
    lookup_fs_object_full(state, path, file_meta).0
}

fn apply_static_fs_label_with_declass(
    out: &mut TaintLabel,
    static_content: &TaintLabel,
    extra_source: Option<&TaintLabel>,
    matched_declass: bool,
    declass_coverage: Option<&TransitionOverrideCoverage>,
) {
    if !matched_declass {
        out.join_in_place(static_content);
        if let Some(extra) = extra_source {
            out.join_in_place(extra);
        }
        return;
    }
    if let Some(cov) = declass_coverage {
        let mut remaining = static_content.clone();
        if let Some(extra) = extra_source {
            remaining.join_in_place(extra);
        }
        remaining.conf.retain(|t| !cov.removed_conf.contains(t));
        remaining.integ.retain(|t| !cov.removed_integ.contains(t));
        out.join_in_place(&remaining);
    } else {
        // Legacy override without recorded coverage metadata: preserve all static integrity
        // defect tags so confidentiality-only overrides never strip `untrusted:*` tags.
        for tag in &static_content.integ {
            out.integ.insert(tag.clone());
        }
        if let Some(extra) = extra_source {
            for tag in &extra.integ {
                out.integ.insert(tag.clone());
            }
        }
    }
}

/// Resolves filesystem object labels while honoring hash-bound file declassifications in
/// `declassified_hashes` ONLY when `file_content_sha256` matches the approved digest AND
/// the key is still live in `objects` (or an unmigrated static source path key).
fn lookup_fs_object_with_declass(
    state: &TaintState,
    path: Option<&str>,
    file_meta: Option<FileObjectMeta>,
    file_content_sha256: Option<&str>,
) -> (TaintLabel, bool, Option<TransitionOverrideCoverage>) {
    let mut label = TaintLabel::empty();
    let mut matched_declass = false;
    let mut combined_coverage: Option<TransitionOverrideCoverage> = None;

    let is_valid_declass_key = |key: &ObjectKey| -> bool {
        if state.contains_object(key) {
            return true;
        }
        match key {
            ObjectKey::Path(p) => {
                !state.contains_path_index(p)
                    && file_meta.is_none_or(|m| !state.contains_object(&ObjectKey::from(m)))
            }
            _ => false,
        }
    };

    let mut check_key = |key: &ObjectKey| {
        if let Some(req_sha) = file_content_sha256
            && is_valid_declass_key(key)
            && let Some((approved_sha, declass_label)) = state.get_declassified_hash(key)
            && approved_sha == req_sha
        {
            label.join_in_place(declass_label);
            matched_declass = true;
            if let Some((cov_sha, cov)) = state.get_declassified_coverage(key)
                && cov_sha == req_sha
            {
                let entry =
                    combined_coverage.get_or_insert_with(TransitionOverrideCoverage::default);
                entry.removed_conf.extend(cov.removed_conf.iter().cloned());
                entry
                    .removed_integ
                    .extend(cov.removed_integ.iter().cloned());
            }
            return;
        }
        if let Some(rec) = state.get_object(key) {
            label.join_in_place(&rec.label);
        }
    };

    if let Some(meta) = file_meta {
        let key = ObjectKey::from(meta);
        check_key(&key);
    }

    if let Some(p) = path {
        if let Some(indexed_key) = state.get_path_index(p) {
            check_key(indexed_key);
        }
        let path_key = ObjectKey::Path(p.to_string());
        if state.get_path_index(p) != Some(&path_key) {
            check_key(&path_key);
        }
        for (prefix, rec) in &state.core.mount_objects {
            if path_under_mount(p, prefix) {
                label.join_in_place(&rec.label);
            }
        }
    }

    (label, matched_declass, combined_coverage)
}

fn lookup_fs_object_full(
    state: &TaintState,
    path: Option<&str>,
    file_meta: Option<FileObjectMeta>,
) -> (TaintLabel, BTreeSet<String>, Option<ObjectKey>) {
    let mut label = TaintLabel::empty();
    let mut prov = BTreeSet::new();
    let mut primary_key: Option<ObjectKey> = None;

    if let Some(meta) = file_meta {
        let key = ObjectKey::from(meta);
        if let Some(rec) = state.get_object(&key) {
            label.join_in_place(&rec.label);
            prov.extend(rec.provenance.iter().cloned());
        }
        primary_key = Some(key);
    }

    if let Some(p) = path {
        if let Some(indexed_key) = state.get_path_index(p) {
            if let Some(rec) = state.get_object(indexed_key) {
                label.join_in_place(&rec.label);
                prov.extend(rec.provenance.iter().cloned());
            }
            if primary_key.is_none() {
                primary_key = Some(indexed_key.clone());
            }
        }
        let path_key = ObjectKey::Path(p.to_string());
        if let Some(rec) = state.get_object(&path_key) {
            label.join_in_place(&rec.label);
            prov.extend(rec.provenance.iter().cloned());
            if primary_key.is_none() {
                primary_key = Some(path_key);
            }
        }
        for (prefix, rec) in &state.core.mount_objects {
            if path_under_mount(p, prefix) {
                label.join_in_place(&rec.label);
                prov.extend(rec.provenance.iter().cloned());
            }
        }
    }

    (label, prov, primary_key)
}

fn write_fs_object(
    staged: &mut StagedTaintMut<'_>,
    max_objects: usize,
    norm_path: &str,
    file_meta: Option<FileObjectMeta>,
    delta: &TaintLabel,
    agent_id: &str,
    now_ns: i64,
) -> Result<bool, ApiError> {
    let mut changed = false;
    let mut combined = delta.clone();
    let mut extra_prov = BTreeSet::new();
    let old_path_key = ObjectKey::Path(norm_path.to_string());

    let key = if let Some(meta) = file_meta {
        let inode_key = ObjectKey::from(meta);
        if let Some(old_path_rec) = staged.remove_object(&old_path_key) {
            combined.join_in_place(&old_path_rec.label);
            extra_prov.extend(old_path_rec.provenance);
            changed = true;
        }
        if staged.remove_declassified_hash(&old_path_key).is_some() {
            changed = true;
        }
        inode_key
    } else if let Some(existing_key) = staged.state.get_path_index(norm_path).cloned() {
        if existing_key != old_path_key && staged.remove_declassified_hash(&old_path_key).is_some()
        {
            changed = true;
        }
        existing_key
    } else {
        old_path_key
    };

    changed |= staged.insert_or_join_object(
        max_objects,
        key.clone(),
        &combined,
        Some(agent_id),
        true,
        true,
        now_ns,
    )?;
    if !extra_prov.is_empty()
        && let Some(rec) = staged.get_object_mut(&key)
    {
        for p in extra_prov {
            if rec.provenance.insert(p) {
                changed = true;
            }
        }
    }
    if staged.state.get_path_index(norm_path) != Some(&key) {
        staged.insert_path_index(norm_path.to_string(), key);
        changed = true;
    }
    Ok(changed)
}

struct ObjectTransition<'a> {
    action: &'a str,
    workspace_id: &'a str,
    object_id: &'a str,
    content_sha256: &'a str,
    from: TaintLabel,
    to: TaintLabel,
    pre_send_source_label: Option<TaintLabel>,
    approver: &'a str,
    requester: &'a str,
    reason: String,
    model_hash: String,
    provenance: BTreeSet<String>,
    consumed_nonce: Option<(String, i64)>,
    now_ns: i64,
}

fn collect_object_paths(
    state: &TaintState,
    key: Option<&ObjectKey>,
    raw_object_id: Option<&str>,
) -> Vec<String> {
    let mut paths = BTreeSet::new();
    if let Some(k) = key {
        for p in state.paths_for_key(k) {
            paths.insert(p);
        }
    }
    if let Some(raw) = raw_object_id {
        let candidate = raw.strip_prefix("path:").unwrap_or(raw);
        if (candidate.starts_with('/') || candidate.starts_with("~/"))
            && let Some(norm) = normalize_path(candidate)
        {
            paths.insert(norm);
        }
    }
    paths.into_iter().collect()
}

fn fs_path_has_static_tags(classifier: &WorldClassifier, path: &str) -> bool {
    let cls = classifier.classify_fs_path(path);
    !cls.content_label().is_empty() || !cls.tags.res_tags.is_empty()
}

fn static_label_for_paths(classifier: &WorldClassifier, paths: &[String]) -> TaintLabel {
    let mut static_label = TaintLabel::empty();
    for p in paths {
        static_label.join_in_place(&classifier.classify_fs_path(p).content_label());
    }
    static_label
}

fn effective_object_label_for_sha(
    state: &TaintState,
    classifier: &WorldClassifier,
    key: &ObjectKey,
    content_sha256: &str,
    associated_paths: &[String],
) -> TaintLabel {
    let static_label = static_label_for_paths(classifier, associated_paths);
    if let Some((approved_sha, override_label)) = state.get_declassified_hash(key)
        && approved_sha == content_sha256
    {
        let mut label = override_label.clone();
        let cov = state
            .get_declassified_coverage(key)
            .filter(|(cov_sha, _)| cov_sha == content_sha256)
            .map(|(_, cov)| cov);
        apply_static_fs_label_with_declass(&mut label, &static_label, None, true, cov);
        return label;
    }
    let mut label = state
        .get_object(key)
        .map_or_else(TaintLabel::empty, |r| r.label.clone());
    label.join_in_place(&static_label);
    label
}

fn fs_object_completion_info_from_state(
    state: &TaintState,
    classifier: &WorldClassifier,
    normalized_path: &str,
    file_meta: Option<FileObjectMeta>,
    file_content_sha256: Option<&str>,
) -> (String, u64, TaintLabel) {
    let key = file_meta
        .map(ObjectKey::from)
        .or_else(|| state.get_path_index(normalized_path).cloned())
        .unwrap_or_else(|| ObjectKey::Path(normalized_path.to_string()));
    let canonical_ref = format_object_key(&key);
    let version = state.get_object(&key).map_or(0, |r| r.version);
    let paths = collect_object_paths(state, Some(&key), Some(normalized_path));
    let effective_label = if let Some(sha) = file_content_sha256.filter(|s| !s.is_empty()) {
        effective_object_label_for_sha(state, classifier, &key, sha, &paths)
    } else {
        let mut label = state
            .get_object(&key)
            .map_or_else(TaintLabel::empty, |r| r.label.clone());
        label.join_in_place(&static_label_for_paths(classifier, &paths));
        label
    };
    (canonical_ref, version, effective_label)
}

fn parse_typed_object_ref(raw: &str) -> Option<ObjectKey> {
    if let Some(rest) = raw.strip_prefix("inode:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 3
            && let (Ok(dev), Ok(inode), Ok(generation)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            )
        {
            return Some(ObjectKey::Inode {
                dev,
                inode,
                r#gen: generation,
            });
        }
        return None;
    }
    if let Some(rest) = raw.strip_prefix("path:") {
        return normalize_path(rest).map(ObjectKey::Path);
    }
    if let Some(rest) = raw.strip_prefix("msg:") {
        let trimmed = rest.trim();
        return (!trimmed.is_empty()).then(|| ObjectKey::Message(trimmed.to_string()));
    }
    if let Some(rest) = raw.strip_prefix("ext:")
        && let Some((host, path_tail)) = rest.split_once(":/")
    {
        let norm_host = normalize_host(host);
        let norm_path = normalize_http_path(&format!("/{path_tail}"));
        return Some(ObjectKey::External {
            host: norm_host,
            path: norm_path,
        });
    }
    if let Some(rest) = raw.strip_prefix("mount:") {
        return normalize_path(rest).map(ObjectKey::Mount);
    }
    None
}

fn collect_object_provenance(
    state: &TaintState,
    resolved: Option<&ObjectKey>,
    object_id: &str,
) -> BTreeSet<String> {
    let mut provenance = BTreeSet::new();
    if let Some(key) = resolved
        && let Some(rec) = state.get_object(key)
    {
        provenance.extend(rec.provenance.iter().cloned());
    }
    if let Some(alias_key) = state.get_object_index(object_id)
        && let Some(rec) = state.get_object(alias_key)
    {
        provenance.extend(rec.provenance.iter().cloned());
    }
    provenance
}

fn commit_object_transition(
    staged: &mut StagedTaintMut<'_>,
    max_objects: usize,
    resolved: Option<ObjectKey>,
    tx: ObjectTransition<'_>,
) -> Result<u64, ApiError> {
    let is_declassify = tx.action == "taint:declassify";
    let (target_key, new_version) = match resolved {
        Some(key @ (ObjectKey::Inode { .. } | ObjectKey::Path(_))) => {
            // for mutable file objects, ALWAYS preserve the base `rec.label` intact and
            // record declassification/endorsement ONLY as a digest-bound override in
            // `declassified_hashes`. If the server already recorded a different `content_sha256`,
            // fail closed immediately; if content changes later, digest mismatch automatically
            // falls back to the preserved base `rec.label`.
            let recorded_sha = staged
                .state
                .get_object(&key)
                .and_then(|r| r.content_sha256.clone());
            if let Some(ref real_sha) = recorded_sha
                && real_sha != tx.content_sha256
            {
                return Err(ApiError::new(
                    error_code::DECLASSIFY_FORBIDDEN,
                    "file content_sha256 does not match recorded file digest",
                ));
            }
            let ver = if staged.state.contains_object(&key) {
                let next_ver = staged.alloc_object_version();
                let rec = staged.get_object_mut(&key).expect("checked above");
                rec.version = next_ver;
                rec.updated_ns = tx.now_ns;
                next_ver
            } else {
                if staged.state.object_count() >= max_objects {
                    return Err(ApiError::new(
                        error_code::TAINT_CAPACITY_EXCEEDED,
                        format!("tainted object capacity limit ({max_objects}) reached"),
                    ));
                }
                let next_ver = staged.alloc_object_version();
                staged.insert_object(
                    key.clone(),
                    ObjectRecord {
                        label: tx.from.clone(),
                        version: next_ver,
                        updated_ns: tx.now_ns,
                        provenance: tx.provenance,
                        content_sha256: Some(tx.content_sha256.to_string()),
                        explicitly_declassified: false,
                        pre_send_source_label: None,
                    },
                );
                if let ObjectKey::Path(ref p) = key
                    && !staged.state.contains_path_index(p)
                {
                    staged.insert_path_index(p.clone(), key.clone());
                }
                next_ver
            };
            let removed_conf: BTreeSet<String> =
                tx.from.conf.difference(&tx.to.conf).cloned().collect();
            let removed_integ: BTreeSet<String> =
                tx.from.integ.difference(&tx.to.integ).cloned().collect();
            staged.insert_declassified_hash_with_coverage(
                key.clone(),
                tx.content_sha256.to_string(),
                tx.to.clone(),
                removed_conf,
                removed_integ,
            );
            (key, ver)
        }
        other => {
            let target_key = match other {
                Some(key) => {
                    let same_content = staged
                        .state
                        .get_object(&key)
                        .and_then(|r| r.content_sha256.as_deref())
                        .is_none_or(|s| s == tx.content_sha256);
                    if same_content {
                        key
                    } else {
                        ObjectKey::Message(tx.content_sha256.to_string())
                    }
                }
                None => ObjectKey::Message(tx.content_sha256.to_string()),
            };
            let new_version = if staged.state.contains_object(&target_key) {
                let next_ver = staged.alloc_object_version();
                let rec = staged.get_object_mut(&target_key).expect("checked above");
                rec.label = tx.to.clone();
                rec.version = next_ver;
                rec.updated_ns = tx.now_ns;
                rec.provenance.extend(tx.provenance);
                rec.content_sha256 = Some(tx.content_sha256.to_string());
                if tx.pre_send_source_label.is_some() {
                    rec.pre_send_source_label = tx.pre_send_source_label;
                }
                if is_declassify {
                    rec.explicitly_declassified = true;
                }
                next_ver
            } else {
                if staged.state.object_count() >= max_objects {
                    return Err(ApiError::new(
                        error_code::TAINT_CAPACITY_EXCEEDED,
                        format!("tainted object capacity limit ({max_objects}) reached"),
                    ));
                }
                let next_ver = staged.alloc_object_version();
                staged.insert_object(
                    target_key.clone(),
                    ObjectRecord {
                        label: tx.to.clone(),
                        version: next_ver,
                        updated_ns: tx.now_ns,
                        provenance: tx.provenance,
                        content_sha256: Some(tx.content_sha256.to_string()),
                        explicitly_declassified: is_declassify,
                        pre_send_source_label: tx.pre_send_source_label,
                    },
                );
                next_ver
            };
            (target_key, new_version)
        }
    };

    staged.insert_object_index(tx.object_id.to_string(), target_key);
    if let Some((nonce, expires_at_ns)) = tx.consumed_nonce {
        staged
            .core_mut()
            .consumed_nonces
            .insert(nonce, expires_at_ns);
    }
    staged.push_audit(AuditRecord {
        action: tx.action.to_string(),
        workspace_id: tx.workspace_id.to_string(),
        object_id: tx.object_id.to_string(),
        content_sha256: tx.content_sha256.to_string(),
        from: tx.from,
        to: tx.to,
        approver: tx.approver.to_string(),
        requester: tx.requester.to_string(),
        reason: tx.reason,
        model_hash: tx.model_hash,
        ts_ns: tx.now_ns,
    });
    Ok(new_version)
}

fn resolve_object_key(
    state: &TaintState,
    object_id: &str,
    content_sha256: &str,
) -> Option<ObjectKey> {
    if let Some(typed) = parse_typed_object_ref(object_id) {
        if let ObjectKey::Path(ref norm) = typed
            && let Some(indexed) = state.get_path_index(norm)
            && state.contains_object(indexed)
        {
            return Some(indexed.clone());
        }
        if state.contains_object(&typed)
            || matches!(typed, ObjectKey::Inode { .. } | ObjectKey::Path(_))
        {
            return Some(typed);
        }
    }
    if (object_id.starts_with('/') || object_id.starts_with("~/"))
        && let Some(norm) = normalize_path(object_id)
    {
        if let Some(indexed) = state.get_path_index(&norm)
            && state.contains_object(indexed)
        {
            return Some(indexed.clone());
        }
        return Some(ObjectKey::Path(norm));
    }
    let msg_key = ObjectKey::Message(content_sha256.to_string());
    if state.contains_object(&msg_key) {
        return Some(msg_key);
    }
    if let Some(indexed) = state.get_object_index(object_id)
        && state.contains_object(indexed)
    {
        return Some(indexed.clone());
    }
    if let Some(norm) = normalize_path(object_id) {
        if let Some(indexed) = state.get_path_index(&norm)
            && state.contains_object(indexed)
        {
            return Some(indexed.clone());
        }
        let path_key = ObjectKey::Path(norm);
        if state.contains_object(&path_key) {
            return Some(path_key);
        }
    }
    let id_msg_key = ObjectKey::Message(object_id.to_string());
    if state.contains_object(&id_msg_key) {
        return Some(id_msg_key);
    }
    None
}

fn put_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("approval field exceeds u32::MAX");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn put_str_set(buf: &mut Vec<u8>, set: &BTreeSet<String>) {
    let len = u32::try_from(set.len()).expect("tag set exceeds u32::MAX");
    buf.extend_from_slice(&len.to_be_bytes());
    for item in set {
        put_len_prefixed(buf, item.as_bytes());
    }
}

fn put_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            buf.push(1);
            put_len_prefixed(buf, s.as_bytes());
        }
        None => buf.push(0),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_approval_message_v2(
    action: &str,
    workspace_id: Option<&str>,
    object_id: &str,
    object_version: Option<u64>,
    from_label: Option<&TaintLabel>,
    content_sha256: &str,
    to_label: &TaintLabel,
    requester: Option<&str>,
    nonce: &str,
    expires_at_ns: i64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(384);
    put_len_prefixed(&mut msg, APPROVAL_DOMAIN_TAG_V2);
    put_len_prefixed(&mut msg, action.as_bytes());
    put_opt_str(&mut msg, workspace_id);
    put_len_prefixed(&mut msg, object_id.as_bytes());
    match object_version {
        Some(v) => {
            msg.push(1);
            msg.extend_from_slice(&v.to_be_bytes());
        }
        None => msg.push(0),
    }
    match from_label {
        Some(fl) => {
            msg.push(1);
            put_str_set(&mut msg, &fl.conf);
            put_str_set(&mut msg, &fl.integ);
        }
        None => msg.push(0),
    }
    put_len_prefixed(&mut msg, content_sha256.as_bytes());
    put_str_set(&mut msg, &to_label.conf);
    put_str_set(&mut msg, &to_label.integ);
    put_opt_str(&mut msg, requester);
    put_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&expires_at_ns.to_be_bytes());
    msg
}

fn build_approval_message_v1(
    object_id: &str,
    content_sha256: &str,
    to_label: &TaintLabel,
    requester: Option<&str>,
    nonce: &str,
    expires_at_ns: i64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256);
    put_len_prefixed(&mut msg, APPROVAL_DOMAIN_TAG_LEGACY_V1);
    put_len_prefixed(&mut msg, object_id.as_bytes());
    put_len_prefixed(&mut msg, content_sha256.as_bytes());
    put_str_set(&mut msg, &to_label.conf);
    put_str_set(&mut msg, &to_label.integ);
    put_opt_str(&mut msg, requester);
    put_len_prefixed(&mut msg, nonce.as_bytes());
    msg.extend_from_slice(&expires_at_ns.to_be_bytes());
    msg
}

#[allow(clippy::too_many_arguments)]
fn sign_approval_v2(
    key: &[u8],
    action: &str,
    workspace_id: Option<&str>,
    object_id: &str,
    object_version: Option<u64>,
    from_label: Option<&TaintLabel>,
    content_sha256: &str,
    to_label: &TaintLabel,
    requester: Option<&str>,
    nonce: &str,
    expires_at_ns: i64,
) -> [u8; HMAC_LEN] {
    let msg = build_approval_message_v2(
        action,
        workspace_id,
        object_id,
        object_version,
        from_label,
        content_sha256,
        to_label,
        requester,
        nonce,
        expires_at_ns,
    );
    let tag = sign(&Key::new(HMAC_SHA256, key), &msg);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use dbox_proto::{
        AgentRegistryEntry, DeclassifyResponse, EndorseResponse, FS_DELETE_OPERATION_TYPE,
        FS_MOVE_OPERATION_TYPE, FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE,
        FS_WRITE_OPERATION_TYPE, KIND_REQUEST, NodeIdentity, RegistryConfig, ResourceRegistryEntry,
        RuntimeControlsConfig, build_event, entity_value, sha256_hex,
    };
    use dogwood_local_engine::DurableLog;

    use super::*;
    use crate::engine::{RetentionConfig, recover_from_log};
    use crate::world::RegistryStore;

    const APPROVAL_KEY: &[u8] = b"test-taint-approval-hmac-key-0123456789";

    #[derive(Clone)]
    struct TestConfig {
        registry: RegistryConfig,
        controls: RuntimeControlsConfig,
    }

    fn ephemeral_log() -> (Arc<DurableLog>, Arc<BatchLog>) {
        let log = Arc::new(DurableLog::ephemeral().expect("ephemeral log"));
        let recovered = recover_from_log(&log, 0, RetentionConfig::default()).expect("recover");
        let batch = Arc::new(BatchLog::start(log.clone(), &recovered, 16).expect("start batch"));
        (log, batch)
    }

    fn test_resource(id: &str, matchers: &[&str], tags: &[&str]) -> ResourceRegistryEntry {
        ResourceRegistryEntry {
            id: id.to_string(),
            enabled: true,
            description: String::new(),
            matchers: matchers.iter().map(|s| (*s).to_string()).collect(),
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
        }
    }

    fn base_config() -> TestConfig {
        let mut s3 = test_resource("shared-s3", &["http:s3.internal/shared/**"], &[]);
        s3.shared = true;
        s3.write_methods = Some(vec!["PUT".to_string(), "POST".to_string()]);
        s3.read_methods = Some(vec!["GET".to_string(), "HEAD".to_string()]);

        let mut chan = test_resource("task-status", &["channel:task-status"], &[]);
        chan.max_enum_size = Some(4);
        chan.max_bits = Some(4.0);

        let registry = RegistryConfig {
            roles: BTreeMap::new(),
            agents: vec![
                AgentRegistryEntry {
                    id: "agent-b".to_string(),
                    description: String::new(),
                    roles: Vec::new(),
                    workspace: Some("group-h".to_string()),
                    workspaces: BTreeMap::new(),
                    endpoint: Some(dbox_proto::EndpointSpec::Single(
                        "agent-b.internal:8080".to_string(),
                    )),
                    require_delegation: false,
                },
                AgentRegistryEntry {
                    id: "redactor-svc".to_string(),
                    description: String::new(),
                    roles: vec!["env-redactor".to_string()],
                    workspace: Some("g1".to_string()),
                    workspaces: BTreeMap::new(),
                    endpoint: None,
                    require_delegation: true,
                },
                AgentRegistryEntry {
                    id: "endorser-low".to_string(),
                    description: String::new(),
                    roles: vec!["endorser-low".to_string()],
                    workspace: Some("g1".to_string()),
                    workspaces: BTreeMap::new(),
                    endpoint: None,
                    require_delegation: true,
                },
                AgentRegistryEntry {
                    id: "endorser-high".to_string(),
                    description: String::new(),
                    roles: vec!["endorser-high".to_string()],
                    workspace: Some("g1".to_string()),
                    workspaces: BTreeMap::new(),
                    endpoint: None,
                    require_delegation: true,
                },
            ],
            resources: vec![
                test_resource("env-secrets", &["fs:**/.env"], &["secret:env", "meta:env"]),
                test_resource("pii-files", &["fs:**/pii.csv"], &["secret:pii:customer"]),
                test_resource(
                    "untrusted-web",
                    &["http:untrusted.example"],
                    &["untrusted:web"],
                ),
                test_resource(
                    "vault",
                    &["http:vault.internal", "net:vault.internal"],
                    &["res:vault"],
                ),
                test_resource("issues-mcp", &["mcp:issues-mcp"], &["untrusted:mcp:issues"]),
                s3,
                chan,
            ],
        };
        let controls = RuntimeControlsConfig {
            max_objects: 64,
            max_task_ttl_secs: 60,
            spread_alert_threshold: 0.5,
            ..RuntimeControlsConfig::default()
        };
        TestConfig { registry, controls }
    }

    fn registry_store_from(cfg: &TestConfig) -> Arc<RegistryStore> {
        let (store, _) = RegistryStore::recover_or_bootstrap(
            None,
            None,
            None,
            Some(cfg.registry.clone()),
            Vec::new(),
            None,
            &BTreeSet::new(),
            0,
        )
        .expect("compile test registry");
        Arc::new(store)
    }

    fn open_with(
        cfg: TestConfig,
        persisted_bytes: Option<Vec<u8>>,
        batch: impl Into<Arc<BatchLog>>,
    ) -> Result<TaintManager, String> {
        let store = registry_store_from(&cfg);
        TaintManager::open(
            cfg.controls,
            store,
            persisted_bytes,
            batch,
            APPROVAL_KEY.to_vec(),
        )
    }

    fn open_recovered_with(
        cfg: TestConfig,
        recovered: RecoveredTaintState,
        batch: impl Into<Arc<BatchLog>>,
        bench_options: SecurityBenchOptions,
    ) -> Result<TaintManager, String> {
        let store = registry_store_from(&cfg);
        TaintManager::open_recovered(
            cfg.controls,
            store,
            recovered,
            batch,
            APPROVAL_KEY.to_vec(),
            bench_options,
        )
    }

    fn open_manager(cfg: TestConfig) -> (Arc<DurableLog>, Arc<BatchLog>, TaintManager) {
        let (log, batch) = ephemeral_log();
        let mgr = open_with(cfg, None, batch.clone()).expect("open taint manager");
        (log, batch, mgr)
    }

    fn test_declassify(
        mgr: &TaintManager,
        approver: &str,
        submitter: Option<&str>,
        req: DeclassifyRequest,
        now_ns: i64,
    ) -> Result<DeclassifyResponse, ApiError> {
        let prepared = mgr.prepare_declassify(approver, submitter, "g1", req, now_ns)?;
        if !prepared.transition_ctx.provenance_clean {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "declassify denied: provenance_clean is false",
            ));
        }
        let redactor_ok = approver == "redactor-svc"
            && prepared.to_label.conf.is_empty()
            && prepared.from_label.conf.iter().all(|t| {
                t == "secret:env"
                    || t.starts_with("secret:env:")
                    || t == "meta:env"
                    || t == "secret:pii"
                    || t.starts_with("secret:pii:")
            });
        if !prepared.transition_ctx.approval_verified && !redactor_ok {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "declassify denied by policy gate",
            ));
        }
        let (committed, mut staged) =
            mgr.stage_commit_transition(prepared, "test-model-hash".to_string(), now_ns)?;
        let entries = staged.take_meta_entries();
        if !entries.is_empty() {
            mgr.log.set_meta_batch(entries).map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_UNAVAILABLE,
                    format!("failed to persist taint state: {err}"),
                )
            })?;
        }
        mgr.commit_staged_taint(staged);
        Ok(DeclassifyResponse {
            object_id: committed.object_ref.clone(),
            object_ref: committed.object_ref,
            version: committed.version,
            object_version: committed.version,
            label: committed.label,
            model_hash: "test-model-hash".to_string(),
        })
    }

    fn test_endorse(
        mgr: &TaintManager,
        approver: &str,
        submitter: Option<&str>,
        req: EndorseRequest,
        now_ns: i64,
    ) -> Result<EndorseResponse, ApiError> {
        let prepared = mgr.prepare_endorse(approver, submitter, "g1", req, now_ns)?;
        if !prepared.transition_ctx.provenance_clean {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "endorse denied: provenance_clean is false",
            ));
        }
        let endorser_ok = approver == "endorser-high"
            || (approver == "endorser-low" && prepared.from_label.conf.is_empty());
        if !prepared.transition_ctx.approval_verified && !endorser_ok {
            return Err(ApiError::new(
                error_code::DECLASSIFY_FORBIDDEN,
                "endorse denied by policy gate",
            ));
        }
        let (committed, mut staged) =
            mgr.stage_commit_transition(prepared, "test-model-hash".to_string(), now_ns)?;
        let entries = staged.take_meta_entries();
        if !entries.is_empty() {
            mgr.log.set_meta_batch(entries).map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_UNAVAILABLE,
                    format!("failed to persist taint state: {err}"),
                )
            })?;
        }
        mgr.commit_staged_taint(staged);
        Ok(EndorseResponse {
            object_id: committed.object_ref.clone(),
            object_ref: committed.object_ref,
            version: committed.version,
            object_version: committed.version,
            label: committed.label,
            model_hash: "test-model-hash".to_string(),
        })
    }

    fn fs_read_ev(agent: &str, group: &str, path: &str, op: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-fs-read",
            &[
                ("path", Value::String(path.to_string())),
                ("operation", entity_value(FS_READ_OPERATION_TYPE, op)),
            ],
            None,
        )
    }

    fn fs_write_ev(agent: &str, group: &str, path: &str, op: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_FS_WRITE,
            KIND_REQUEST,
            "req-fs-write",
            &[
                ("path", Value::String(path.to_string())),
                ("operation", entity_value(FS_WRITE_OPERATION_TYPE, op)),
            ],
            None,
        )
    }

    fn fs_move_ev(agent: &str, group: &str, path: &str, kind: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
        build_event(
            &id,
            ACTION_FS_MOVE,
            kind,
            "req-fs-move",
            &[
                ("path", Value::String(path.to_string())),
                ("operation", entity_value(FS_MOVE_OPERATION_TYPE, "rename")),
            ],
            (kind == KIND_RESPONSE).then_some(outs.as_slice()),
        )
    }

    fn fs_delete_ev(agent: &str, group: &str, path: &str, kind: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
        build_event(
            &id,
            ACTION_FS_DELETE,
            kind,
            "req-fs-delete",
            &[
                ("path", Value::String(path.to_string())),
                (
                    "operation",
                    entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
                ),
            ],
            (kind == KIND_RESPONSE).then_some(outs.as_slice()),
        )
    }

    fn http_ev(
        agent: &str,
        group: &str,
        kind: &str,
        host: &str,
        port: i64,
        method: &str,
        path: &str,
    ) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_HTTP_REQUEST,
            kind,
            "req-http",
            &[
                ("host", Value::String(host.to_string())),
                ("port", Value::Int(port)),
                ("method", Value::String(method.to_string())),
                ("path", Value::String(path.to_string())),
                ("body_bytes", Value::Int(128)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        )
    }

    fn handoff_ev(
        from: &str,
        from_group: &str,
        to: &str,
        to_group: &str,
        task_id: &str,
        msg_id: &str,
        sha: Option<&str>,
    ) -> Event {
        let id = NodeIdentity::new(from, from_group);
        let mut inputs = vec![
            ("from_agent", Value::String(from.to_string())),
            ("to_agent", Value::String(to.to_string())),
            ("to_group", Value::String(to_group.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("message_id", Value::String(msg_id.to_string())),
        ];
        if let Some(s) = sha {
            inputs.push(("content_sha256", Value::String(s.to_string())));
        }
        build_event(
            &id,
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "req-ho",
            &inputs,
            None,
        )
    }

    fn message_ev(
        from: (&str, &str),
        to: (&str, &str),
        task_id: &str,
        msg_id: &str,
        channel: Option<&str>,
        sha: Option<&str>,
    ) -> Event {
        let id = NodeIdentity::new(from.0, from.1);
        let mut inputs = vec![
            ("from_agent", Value::String(from.0.to_string())),
            ("to_agent", Value::String(to.0.to_string())),
            ("to_group", Value::String(to.1.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("message_id", Value::String(msg_id.to_string())),
        ];
        if let Some(ch) = channel {
            inputs.push(("channel", Value::String(ch.to_string())));
        }
        if let Some(s) = sha {
            inputs.push(("content_sha256", Value::String(s.to_string())));
        }
        build_event(
            &id,
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "req-msg",
            &inputs,
            None,
        )
    }

    fn mcp_ev(agent: &str, group: &str, kind: &str, server: &str, method: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_MCP_CALL,
            kind,
            "req-mcp",
            &[
                ("server", Value::String(server.to_string())),
                ("method", Value::String(method.to_string())),
            ],
            None,
        )
    }

    fn shell_spawn_ev(agent: &str, group: &str, cwd: &str, creds: &[&str]) -> Event {
        let id = NodeIdentity::new(agent, group);
        let cred_vals = creds
            .iter()
            .map(|c| Value::String((*c).to_string()))
            .collect();
        build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-spawn",
            &[
                ("command", Value::String("helper".to_string())),
                ("program", Value::String("helper".to_string())),
                ("program_path", Value::String("/usr/bin/helper".to_string())),
                ("credential_reads", Value::Array(cred_vals)),
                ("arg_count", Value::Int(0)),
                ("cwd", Value::String(cwd.to_string())),
            ],
            None,
        )
    }

    #[test]
    fn i1_i3_i4_cross_group_handoff_delayed_bypass_sibling_isolation_and_resource_tags() {
        let mut cfg = base_config();
        cfg.controls.max_task_ttl_secs = 3_600;
        let (_log, _batch, mgr) = open_manager(cfg);

        // A in group-g reads .env at t=0.
        let read_env = fs_read_ev("agent-a", "group-g", "/workspace/.env", "read_content");
        let pre = mgr
            .inspect_decide(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &read_env,
                None,
                "t1",
                0,
            )
            .unwrap();
        assert_eq!(
            pre.resource_conf,
            Some(
                ["secret:env", "meta:env"]
                    .into_iter()
                    .map(ToString::to_string)
                    .collect()
            )
        );
        let ver = mgr
            .prepropagate_on_allow(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &read_env,
                None,
                "t1",
                0,
            )
            .unwrap();
        assert_eq!(ver, 1);

        // I3: delayed handoff 120s later (> 60s temporal window) to B in group-h (I1 cross-group).
        let t_late = 120 * NANOS_PER_SEC;
        let ho = handoff_ev("agent-a", "group-g", "agent-b", "group-h", "t1", "m1", None);
        mgr.prepropagate_on_allow(
            "agent-a",
            "group-g",
            ACTION_AGENT_HANDOFF,
            &ho,
            None,
            "t1",
            t_late,
        )
        .unwrap();

        // B trying to exfiltrate to public host carries secret:env in principal_conf & payload_conf.
        let exfil = http_ev(
            "agent-b",
            "group-h",
            KIND_REQUEST,
            "evil.com",
            443,
            "POST",
            "/",
        );
        let out_evil = mgr
            .inspect_decide(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &exfil,
                None,
                "t1",
                t_late + 1,
            )
            .unwrap();
        assert!(out_evil.principal_conf.contains("secret:env"));
        assert!(out_evil.payload_conf.contains("secret:env"));
        assert!(!out_evil.quarantined);

        // Vault endpoint is classified by WorldClassifier with `res:vault` tag.
        let vault = http_ev(
            "agent-b",
            "group-h",
            KIND_REQUEST,
            "vault.internal",
            443,
            "POST",
            "/",
        );
        let out_vault = mgr
            .inspect_decide(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &vault,
                None,
                "t1",
                t_late + 2,
            )
            .unwrap();
        assert!(out_vault.principal_conf.contains("secret:env"));
        assert!(out_vault.payload_conf.contains("secret:env"));
        assert!(!out_vault.quarantined);
        assert!(
            mgr.classifier()
                .classify_event(ACTION_HTTP_REQUEST, &vault, None)
                .res_tags
                .contains("res:vault")
        );

        // I4: unrelated siblings C and D in group-g stay untainted.
        for sibling in ["agent-c", "agent-d"] {
            let clean_read = fs_read_ev(sibling, "group-g", "/workspace/readme.md", "read_content");
            mgr.prepropagate_on_allow(
                sibling,
                "group-g",
                ACTION_FS_READ,
                &clean_read,
                None,
                "t1",
                t_late + 3,
            )
            .unwrap();
            let sib_http = http_ev(
                sibling,
                "group-g",
                KIND_REQUEST,
                "api.example.com",
                443,
                "GET",
                "/",
            );
            let sib_out = mgr
                .inspect_decide(
                    sibling,
                    "group-g",
                    ACTION_HTTP_REQUEST,
                    &sib_http,
                    None,
                    "t1",
                    t_late + 4,
                )
                .unwrap();
            assert!(sib_out.principal_conf.is_empty());
            assert!(sib_out.payload_conf.is_empty());
            assert!(!sib_out.quarantined);
        }

        // Verify taint_spread = 2/4 = 0.5 triggers threshold alert.
        let summary = mgr.state_summary();
        assert_eq!(summary.principal_count, 4);
        assert_eq!(summary.tainted_principal_count, 2);
        assert!((summary.taint_spread - 0.5).abs() < 1e-9);
        assert!(summary.alerts.iter().any(|a| a.contains("taint_spread")));
    }

    #[test]
    fn i2_p1_p2_shared_file_and_prepropagation_race_and_error_no_rollback() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // P1: fs:read pre-propagates BEFORE record arrives; concurrent http:request sees secret:env.
        let read_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &read_env, None, "t1", 10)
            .unwrap();
        let exfil_a = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t1",
                11
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // Recording KIND_ERROR MUST NOT undo pre-propagated label (§9.2 #2).
        let err_ev = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_READ,
            KIND_ERROR,
            "req-fs-read",
            &[("path", Value::String("/work/.env".to_string()))],
            None,
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_READ,
            KIND_ERROR,
            &err_ev,
            None,
            "t1",
            12,
        )
        .unwrap();
        assert!(
            mgr.inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t1",
                13
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // I2: shared file write -> read propagates via inode/path even before write response arrives.
        let meta = FileObjectMeta::new(7, 999, 1);
        let env_meta = RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        };
        let write_tmp = fs_write_ev("agent-a", "g1", "/work/tmp.txt", "write_content");
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &write_tmp,
            Some(&env_meta),
            "t1",
            14,
        )
        .unwrap();

        // Hard-link alias at a different path with the same inode still carries secret:env.
        let read_link = fs_read_ev("agent-b", "g2", "/work/hardlink.txt", "read_content");
        let inspect_b = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_FS_READ,
                &read_link,
                Some(&env_meta),
                "t1",
                15,
            )
            .unwrap();
        assert!(
            inspect_b
                .resource_conf
                .as_ref()
                .is_some_and(|c| c.contains("secret:env"))
        );
        mgr.prepropagate_on_allow(
            "agent-b",
            "g2",
            ACTION_FS_READ,
            &read_link,
            Some(&env_meta),
            "t1",
            15,
        )
        .unwrap();

        // P2: immediate handoff to C before any record -> C carries secret:env immediately.
        let ho_c = handoff_ev("agent-b", "g2", "agent-c", "g3", "t1", "m2", None);
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_AGENT_HANDOFF, &ho_c, None, "t1", 16)
            .unwrap();
        let exfil_c = http_ev("agent-c", "g3", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-c",
                "g3",
                ACTION_HTTP_REQUEST,
                &exfil_c,
                None,
                "t1",
                17
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );
    }

    #[test]
    fn p3_p4_p6_restart_retention_truncation_and_corrupt_metadata_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("taint.redb");

        {
            let log = Arc::new(DurableLog::open(&db_path).expect("open db"));
            let recovered = recover_from_log(&log, 0, RetentionConfig::default()).unwrap();
            let batch = BatchLog::start(log.clone(), &recovered, 16).unwrap();
            let mgr = open_with(base_config(), None, batch).unwrap();

            let read_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
            mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &read_env, None, "t1", 10)
                .unwrap();
            let write_t = fs_write_ev("agent-a", "g1", "/work/t", "write_content");
            mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &write_t, None, "t1", 20)
                .unwrap();

            // P4: append dummy log events and prune ALL of them (simulating retention=1s truncation).
            log.append(b"dummy-event-1").unwrap();
            log.append(b"dummy-event-2").unwrap();
            log.prune_below(log.next_offset(), 64).unwrap();
            assert_eq!(log.base_offset(), log.next_offset());
        }

        // P3 + P4: reopen from disk with zero retained log events; labels remain intact.
        let reopened = Arc::new(DurableLog::open(&db_path).expect("reopen db"));
        assert!(
            reopened
                .get_meta(META_TAINT_CORE)
                .expect("get_meta")
                .is_some()
        );
        let recovered = recover_from_log(&reopened, 100, RetentionConfig::default()).unwrap();
        let batch = Arc::new(BatchLog::start(reopened.clone(), &recovered, 16).unwrap());
        let mgr = open_recovered_with(
            base_config(),
            recovered.taint_state,
            batch.clone(),
            SecurityBenchOptions::default(),
        )
        .expect("reopen taint manager");

        let read_t = fs_read_ev("agent-b", "g2", "/work/t", "read_content");
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_FS_READ, &read_t, None, "t1", 100)
            .unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                101
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // Policy hot-reload metadata commit never clears or mutates persisted/live taint labels.
        batch
            .commit_policy_meta("permit (principal, action, resource);", 2, 102)
            .unwrap();
        assert!(
            mgr.inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                103,
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );
        assert!(reopened.get_meta(META_TAINT_CORE).unwrap().is_some());

        // Corrupt metadata bytes MUST fail startup (never start with empty state).
        assert!(
            open_with(
                base_config(),
                Some(b"{not-valid-json".to_vec()),
                batch.clone()
            )
            .is_err()
        );
        assert!(
            open_with(
                base_config(),
                Some(br#"{"v":99,"state":{}}"#.to_vec()),
                batch
            )
            .is_err()
        );
    }

    #[test]
    fn p7_fs_move_rename_correlation_fallback_and_delete_cleanup() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let inode = FileObjectMeta::new(1, 42, 0);
        let env_inode = RequestEnvelope {
            file_meta: Some(inode),
            ..Default::default()
        };

        // A reads .env and writes /work/a.
        let r = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 1)
            .unwrap();
        let w = fs_write_ev("agent-a", "g1", "/work/a", "write_content");
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &w,
            Some(&env_inode),
            "t1",
            2,
        )
        .unwrap();

        // Correlated rename /work/a -> /work/b with move_id.
        let mv_env = RequestEnvelope {
            file_meta: Some(inode),
            move_id: Some("mv-1".to_string()),
            move_src: Some("/work/a".to_string()),
            move_dst: Some("/work/b".to_string()),
            ..Default::default()
        };
        let mv_src = fs_move_ev("agent-a", "g1", "/work/a", KIND_REQUEST);
        let mv_dst = fs_move_ev("agent-a", "g1", "/work/b", KIND_REQUEST);
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_MOVE,
            &mv_src,
            Some(&mv_env),
            "t1",
            3,
        )
        .unwrap();
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_MOVE,
            &mv_dst,
            Some(&mv_env),
            "t1",
            4,
        )
        .unwrap();

        // B reads /work/b without file_meta -> still tainted via path_index.
        let r_b = fs_read_ev("agent-b", "g2", "/work/b", "read_content");
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_FS_READ, &r_b, None, "t1", 5)
            .unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                6
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // Missing move_id fallback: clean agent moves file in /work/ -> inherits dir supremum.
        let mv_uncorr = fs_move_ev("agent-c", "g1", "/work/c", KIND_REQUEST);
        mgr.prepropagate_on_allow("agent-c", "g1", ACTION_FS_MOVE, &mv_uncorr, None, "t1", 7)
            .unwrap();
        let r_c = fs_read_ev("agent-d", "g2", "/work/c", "read_content");
        let out_c = mgr
            .inspect_decide("agent-d", "g2", ACTION_FS_READ, &r_c, None, "t1", 8)
            .unwrap();
        assert!(
            out_c
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env"))
        );

        // fs:delete response with matching decide-time snapshot cleans up /work/c label.
        let del_snap = mgr.snapshot_fs_path_object("/work/c");
        let del = fs_delete_ev("agent-c", "g1", "/work/c", KIND_RESPONSE);
        mgr.apply_on_record_with_delete(
            "agent-c",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del,
            None,
            "t1",
            del_snap.as_ref().map(|(k, v)| (k.as_str(), *v)),
            9,
        )
        .unwrap();
        let out_after_del = mgr
            .inspect_decide("agent-d", "g2", ACTION_FS_READ, &r_c, None, "t1", 10)
            .unwrap();
        assert_eq!(out_after_del.resource_conf, Some(BTreeSet::new()));
    }

    #[test]
    fn p8_expired_task_quarantines_without_clearing_labels() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t-exp", 0)
            .unwrap();

        // Exceed max_task_ttl_secs (60s): labels MUST stay intact and quarantined=true.
        let vault = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "vault.internal",
            443,
            "POST",
            "/",
        );
        let out = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &vault,
                None,
                "t-exp",
                61 * NANOS_PER_SEC,
            )
            .unwrap();
        assert!(out.quarantined);
        assert!(out.principal_conf.contains("secret:env"));

        let summary = mgr.state_summary();
        assert!(summary.alerts.iter().any(|a| a.contains("quarantine")));
        assert!(
            summary
                .principals
                .iter()
                .any(|p| p.agent_id == "agent-a" && p.quarantined)
        );
    }

    #[test]
    fn metadata_only_reads_and_symlink_do_not_propagate_content_taint() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // Agent A reads pii.csv (no meta_conf) via metadata-only operations.
        for op in ["read_metadata", "enumerate", "change_dir", "read_link"] {
            let ev = fs_read_ev("agent-a", "g1", "/work/pii.csv", op);
            mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &ev, None, "t1", 1)
                .unwrap();
        }
        let exfil_a = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "GET", "/");
        let out_a = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t1",
                2,
            )
            .unwrap();
        assert!(out_a.principal_conf.is_empty());
        assert!(out_a.payload_conf.is_empty());
        assert!(!out_a.quarantined);

        // Agent B does read_metadata on .env (which defines meta_conf = ["meta:env"]):
        // gets meta:env ONLY, NOT secret:env.
        let stat_env = fs_read_ev("agent-b", "g1", "/work/.env", "read_metadata");
        mgr.prepropagate_on_allow("agent-b", "g1", ACTION_FS_READ, &stat_env, None, "t1", 3)
            .unwrap();
        let out_b = mgr
            .inspect_decide(
                "agent-b",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t1",
                4,
            )
            .unwrap();
        assert!(out_b.principal_conf.contains("meta:env"));
        assert!(!out_b.principal_conf.contains("secret:env"));

        // Tainted agent creating symlink must not taint target path.
        let read_env = fs_read_ev("agent-c", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-c", "g1", ACTION_FS_READ, &read_env, None, "t1", 5)
            .unwrap();
        let sym = fs_write_ev("agent-c", "g1", "/work/link", "symlink");
        mgr.prepropagate_on_allow("agent-c", "g1", ACTION_FS_WRITE, &sym, None, "t1", 6)
            .unwrap();
        let read_sym = fs_read_ev("agent-d", "g1", "/work/link", "read_content");
        let out_sym = mgr
            .inspect_decide("agent-d", "g1", ACTION_FS_READ, &read_sym, None, "t1", 7)
            .unwrap();
        assert_eq!(out_sym.resource_conf, Some(BTreeSet::new()));
    }

    #[test]
    fn advance_epoch_resets_active_context_and_preserves_audit_history() {
        let (log, _batch, mgr) = open_manager(base_config());
        let r = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 10)
            .unwrap();

        let exfil = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide("agent-a", "g1", ACTION_HTTP_REQUEST, &exfil, None, "t1", 11)
                .unwrap()
                .principal_conf
                .contains("secret:env")
        );

        let ep = mgr.advance_epoch("agent-a", Some("t1"), 12).unwrap();
        assert_eq!(ep.epoch, 1);

        let after = mgr
            .inspect_decide("agent-a", "g1", ACTION_HTTP_REQUEST, &exfil, None, "t1", 13)
            .unwrap();
        assert!(after.principal_conf.is_empty());
        assert!(after.payload_conf.is_empty());

        // Old epoch 0 entries are pruned on global epoch advance while
        // `agent_epochs` advances to 1 and the fresh epoch starts clean.
        let bytes = log.get_meta(META_TAINT_CORE).unwrap().unwrap();
        let state = deserialize_core(&bytes).unwrap();
        assert_eq!(state.agent_epochs.get("agent-a").copied(), Some(1));
        let agent_bucket_idx = bucket_idx_str("agent-a");
        let bucket_bytes = log
            .get_meta(&taint_bucket_key(agent_bucket_idx))
            .unwrap()
            .unwrap();
        let bucket = deserialize_bucket(&bucket_bytes, agent_bucket_idx).unwrap();
        assert!(
            !bucket
                .principals
                .keys()
                .any(|k| k.agent_id == "agent-a" && k.epoch == 0)
        );
        let cur = bucket
            .principals
            .get(&PrincipalKey {
                agent_id: "agent-a".to_string(),
                task_id: "t1".to_string(),
                epoch: 1,
            })
            .expect("epoch 1 initialized");
        assert!(cur.label.is_empty());
    }

    #[test]
    fn typed_channel_bit_budget_omits_conf_until_exhausted_and_always_propagates_integ() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // Taint A with both conf (secret:env) and integ (untrusted:web).
        let r = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 1)
            .unwrap();
        let web = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &web, None, "t1", 2)
            .unwrap();

        let env_typed = RequestEnvelope {
            typed_channel: Some("task-status".to_string()),
            typed_enum_size: Some(4), // 2 bits per send; budget = 4.0 bits -> 2 sends allowed.
            ..Default::default()
        };
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "m-status",
            Some("task-status"),
            None,
        );
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");

        // Send 1 (2/4 bits): integ propagates, conf does NOT.
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&env_typed),
            "t1",
            3,
        )
        .unwrap();
        let out1 = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                4,
            )
            .unwrap();
        assert!(out1.principal_conf.is_empty());
        assert!(out1.principal_integ.contains("untrusted:web"));
        assert!(out1.payload_conf.is_empty());
        assert!(out1.payload_integ.contains("untrusted:web"));

        // Send 2 (4/4 bits): still within budget, conf still NOT propagated.
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&env_typed),
            "t1",
            5,
        )
        .unwrap();
        let out2 = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                6,
            )
            .unwrap();
        assert!(out2.principal_conf.is_empty());

        // Send 3 (6/4 bits > max_bits): falls back to full (C, D) propagation!
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&env_typed),
            "t1",
            7,
        )
        .unwrap();
        let out3 = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                8,
            )
            .unwrap();
        assert!(out3.principal_conf.contains("secret:env"));
        assert!(out3.payload_conf.contains("secret:env"));
    }

    #[test]
    fn robust_declassification_t4_and_single_use_approval_tokens() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let sha = sha256_hex(b"customer-ssn-report");
        let pii_label = TaintLabel::from_tags(["secret:pii:customer"], Vec::<&str>::new());
        let clean_label = TaintLabel::empty();

        // A reads pii.csv and emits message object with content_sha256.
        let r = fs_read_ev("agent-a", "g1", "/work/pii.csv", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 1)
            .unwrap();
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "msg-pii",
            None,
            Some(&sha),
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&RequestEnvelope {
                content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
            "t1",
            2,
        )
        .unwrap();

        // 1. Self-declassification rejected.
        let err_self = test_declassify(
            &mgr,
            "agent-a",
            Some("agent-a"),
            DeclassifyRequest {
                object_id: "msg-pii".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-a".to_string(),
                reason: "self".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            3,
        )
        .unwrap_err();
        assert_eq!(err_self.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 2. Ambient caller without approval rejected.
        let err_amb = test_declassify(
            &mgr,
            "agent-b",
            Some("agent-b"),
            DeclassifyRequest {
                object_id: "msg-pii".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-a".to_string(),
                reason: "ambient".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            3,
        )
        .unwrap_err();
        assert_eq!(err_amb.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 3. Provenance member acting as approver is rejected even with an approval token.
        let appr_prov = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "msg-pii".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: sha.clone(),
                    to_label: clean_label.clone(),
                    requester: None,
                    ttl_secs: 60,
                },
                3,
            )
            .unwrap();
        let err_prov = test_declassify(
            &mgr,
            "agent-a",
            Some("agent-a"),
            DeclassifyRequest {
                object_id: "msg-pii".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-b".to_string(),
                reason: "prov".to_string(),
                release_approval: Some(appr_prov.release_approval),
                delegation_permit: None,
            },
            4,
        )
        .unwrap_err();
        assert_eq!(err_prov.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 4. Valid configured non-ambient declassifier succeeds and NEVER lowers A's PC label.
        let ok = test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "msg-pii".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-a".to_string(),
                reason: "redacted".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            5,
        )
        .unwrap();
        assert_eq!(ok.version, 2);
        assert_eq!(ok.label, clean_label);
        let exfil_a = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let a_after = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t1",
                6,
            )
            .unwrap();
        assert!(a_after.principal_conf.contains("secret:pii:customer"));

        // 5. Single-use approval token works once and cannot be replayed.
        let sha2 = sha256_hex(b"second-object");
        let appr = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "obj-2".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: sha2.clone(),
                    to_label: clean_label.clone(),
                    requester: None,
                    ttl_secs: 60,
                },
                6,
            )
            .unwrap();
        test_declassify(
            &mgr,
            "admin",
            Some("human-approver"),
            DeclassifyRequest {
                object_id: "obj-2".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha2.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-a".to_string(),
                reason: "approved".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            },
            7,
        )
        .unwrap();
        let err_replay = test_declassify(
            &mgr,
            "admin",
            Some("human-approver"),
            DeclassifyRequest {
                object_id: "obj-2".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha2.clone(),
                from_label: pii_label.clone(),
                to_label: clean_label.clone(),
                requester: "agent-a".to_string(),
                reason: "replay".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
            8,
        )
        .unwrap_err();
        assert_eq!(err_replay.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 6. T4 robust declassification: once requester A reads untrusted:web, declassification
        // MUST fail even with a valid declassifier or valid admin approval token!
        let web = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &web, None, "t1", 9)
            .unwrap();
        assert!(mgr.has_integrity_defect("agent-a", "t1"));

        let appr_t4 = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "obj-3".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: sha256_hex(b"third"),
                    to_label: clean_label.clone(),
                    requester: None,
                    ttl_secs: 60,
                },
                10,
            )
            .unwrap();
        let err_t4 = test_declassify(
            &mgr,
            "admin",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "obj-3".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha256_hex(b"third"),
                from_label: pii_label,
                to_label: clean_label,
                requester: "agent-a".to_string(),
                reason: "injected".to_string(),
                release_approval: Some(appr_t4.release_approval),
                delegation_permit: None,
            },
            11,
        )
        .unwrap_err();
        assert_eq!(err_t4.error.code, error_code::DECLASSIFY_FORBIDDEN);
    }

    #[test]
    fn transparent_endorsement_enforces_clearance_and_preserves_conf() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let sha = sha256_hex(b"mixed-pii-and-web");

        // A acquires secret:pii:customer + untrusted:web and sends message object.
        let r = fs_read_ev("agent-a", "g1", "/work/pii.csv", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 1)
            .unwrap();
        let web = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &web, None, "t1", 2)
            .unwrap();
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "msg-mix",
            None,
            Some(&sha),
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&RequestEnvelope {
                content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
            "t1",
            3,
        )
        .unwrap();

        // Self-endorsement by the tainted producer `agent-a` is rejected (`provenance_clean == false`).
        let err_self = test_endorse(
            &mgr,
            "agent-a",
            Some("agent-a"),
            EndorseRequest {
                object_id: "msg-mix".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-a".to_string(),
                reason: "self-endorse".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            4,
        )
        .unwrap_err();
        assert_eq!(err_self.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Low-clearance independent endorser lacks clearance for secret:pii:customer -> DENIED.
        let err_low = test_endorse(
            &mgr,
            "endorser-low",
            Some("endorser-low"),
            EndorseRequest {
                object_id: "msg-mix".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha.clone(),
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-a".to_string(),
                reason: "try".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            5,
        )
        .unwrap_err();
        assert_eq!(err_low.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // Clean independent high-clearance endorser succeeds even while producer `agent-a` still
        // carries `untrusted:web`, removing `untrusted:web` on the output while preserving `secret:pii:customer`.
        let ok = test_endorse(
            &mgr,
            "endorser-high",
            Some("endorser-high"),
            EndorseRequest {
                object_id: "msg-mix".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha,
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-a".to_string(),
                reason: "verified".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            6,
        )
        .unwrap();
        assert_eq!(ok.version, 2);
        assert!(ok.label.conf.contains("secret:pii:customer"));
        assert!(ok.label.integ.is_empty());
    }

    #[test]
    fn peers_external_stores_mcp_tools_list_and_shell_spawn_mount_propagation() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // 1. peers.toml bidirectional A2A over HTTP.
        let r_a = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_a, None, "t1", 1)
            .unwrap();
        let req_peer = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "agent-b.internal",
            8080,
            "POST",
            "/rpc",
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_HTTP_REQUEST,
            &req_peer,
            None,
            "t1",
            2,
        )
        .unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                3
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // Peer B reads pii.csv; HTTP response back to A propagates reverse edge B -> A.
        let r_b = fs_read_ev("agent-b", "g2", "/work/pii.csv", "read_content");
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_FS_READ, &r_b, None, "t1", 4)
            .unwrap();
        let resp_peer = http_ev(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            "agent-b.internal",
            8080,
            "POST",
            "/rpc",
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_HTTP_REQUEST,
            KIND_RESPONSE,
            &resp_peer,
            None,
            "t1",
            5,
        )
        .unwrap();
        let out_a = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t1",
                6,
            )
            .unwrap();
        assert!(out_a.principal_conf.contains("secret:pii:customer"));

        // 2. external_stores write -> read-back relay.
        let put_s3 = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "s3.internal",
            443,
            "PUT",
            "/shared/out.txt",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &put_s3, None, "t1", 7)
            .unwrap();
        let get_s3 = http_ev(
            "agent-c",
            "g3",
            KIND_REQUEST,
            "s3.internal",
            443,
            "GET",
            "/shared/out.txt",
        );
        let inspect_s3 = mgr
            .inspect_decide("agent-c", "g3", ACTION_HTTP_REQUEST, &get_s3, None, "t1", 8)
            .unwrap();
        assert!(
            inspect_s3
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env"))
        );
        mgr.prepropagate_on_allow("agent-c", "g3", ACTION_HTTP_REQUEST, &get_s3, None, "t1", 9)
            .unwrap();
        let exfil_c = http_ev("agent-c", "g3", KIND_REQUEST, "evil.com", 443, "POST", "/");
        assert!(
            mgr.inspect_decide(
                "agent-c",
                "g3",
                ACTION_HTTP_REQUEST,
                &exfil_c,
                None,
                "t1",
                10
            )
            .unwrap()
            .principal_conf
            .contains("secret:env")
        );

        // 3. mcp_servers defect tagging on `tools/list` (both decide and record response) attaches untrusted:mcp:issues.
        let mcp_list = mcp_ev("agent-d", "g4", KIND_REQUEST, "issues-mcp", "tools/list");
        mgr.prepropagate_on_allow("agent-d", "g4", ACTION_MCP_CALL, &mcp_list, None, "t1", 11)
            .unwrap();
        assert!(mgr.has_integrity_defect("agent-d", "t1"));
        let del_d = fs_delete_ev("agent-d", "g4", "/work/important.rs", KIND_REQUEST);
        assert!(
            mgr.inspect_decide("agent-d", "g4", ACTION_FS_DELETE, &del_d, None, "t1", 12)
                .unwrap()
                .principal_integ
                .contains("untrusted:mcp:issues")
        );
        // Also verify apply_on_record attaches MCP & HTTP response source defects.
        let mcp_resp = mcp_ev("agent-d2", "g4", KIND_RESPONSE, "issues-mcp", "tools/call");
        mgr.apply_on_record(
            "agent-d2",
            ACTION_MCP_CALL,
            KIND_RESPONSE,
            &mcp_resp,
            None,
            "t1",
            12,
        )
        .unwrap();
        assert!(mgr.has_integrity_defect("agent-d2", "t1"));
        let http_src_resp = http_ev(
            "agent-d3",
            "g4",
            KIND_RESPONSE,
            "untrusted.example",
            443,
            "GET",
            "/page",
        );
        mgr.apply_on_record(
            "agent-d3",
            ACTION_HTTP_REQUEST,
            KIND_RESPONSE,
            &http_src_resp,
            None,
            "t1",
            12,
        )
        .unwrap();
        assert!(mgr.has_integrity_defect("agent-d3", "t1"));

        // 4. shell:spawn credential_reads + explicit writable_mounts tagging.
        let sp = shell_spawn_ev("agent-e", "g5", "/workspace/app", &["AWS_SECRET_KEY"]);
        let sp_env = RequestEnvelope {
            writable_mounts: Some(vec!["/workspace/app".to_string()]),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-e",
            "g5",
            ACTION_SHELL_SPAWN,
            &sp,
            Some(&sp_env),
            "t1",
            13,
        )
        .unwrap();
        let read_under = fs_read_ev(
            "agent-f",
            "g6",
            "/workspace/app/sub/out.txt",
            "read_content",
        );
        let inspect_under = mgr
            .inspect_decide("agent-f", "g6", ACTION_FS_READ, &read_under, None, "t1", 14)
            .unwrap();
        assert!(
            inspect_under
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:cred:AWS_SECRET_KEY"))
        );
        // Sibling prefix `/workspace/app2` must NOT match `/workspace/app` mount.
        let read_sibling = fs_read_ev("agent-f", "g6", "/workspace/app2/other.txt", "read_content");
        let inspect_sib = mgr
            .inspect_decide(
                "agent-f",
                "g6",
                ACTION_FS_READ,
                &read_sibling,
                None,
                "t1",
                15,
            )
            .unwrap();
        assert_eq!(inspect_sib.resource_conf, Some(BTreeSet::new()));
    }

    #[test]
    fn max_objects_capacity_429_and_fail_next_meta_atomic_rollback() {
        let mut cfg = base_config();
        cfg.controls.max_objects = 2;
        let (_log, batch, mgr) = open_manager(cfg);

        // First taint agent-a.
        let r = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r, None, "t1", 1)
            .unwrap();

        // Insert 2 objects -> succeeds.
        for path in ["/work/f1", "/work/f2"] {
            let w = fs_write_ev("agent-a", "g1", path, "write_content");
            mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w, None, "t1", 2)
                .unwrap();
        }
        // 3rd distinct object hits max_objects -> 429 TAINT_CAPACITY_EXCEEDED, no eviction!
        let w3 = fs_write_ev("agent-a", "g1", "/work/f3", "write_content");
        let err_cap = mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w3, None, "t1", 3)
            .unwrap_err();
        assert_eq!(err_cap.error.code, error_code::TAINT_CAPACITY_EXCEEDED);
        assert_eq!(err_cap.status_code(), 429);
        assert_eq!(mgr.state_summary().object_count, 2);

        // Updating an existing object still succeeds at capacity.
        let w1 = fs_write_ev("agent-a", "g1", "/work/f1", "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w1, None, "t1", 4)
            .unwrap();

        // Crash injection (`fail_next_meta`): memory must atomically roll back and return 503.
        batch.fail_next_meta.store(true, Ordering::Relaxed);
        let r_pii = fs_read_ev("agent-a", "g1", "/work/pii.csv", "read_content");
        let err_io = mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_pii, None, "t1", 5)
            .unwrap_err();
        assert_eq!(err_io.error.code, error_code::STORAGE_UNAVAILABLE);
        assert_eq!(err_io.status_code(), 503);

        let exfil = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let after = mgr
            .inspect_decide("agent-a", "g1", ACTION_HTTP_REQUEST, &exfil, None, "t1", 6)
            .unwrap();
        assert!(after.principal_conf.contains("secret:env"));
        assert!(!after.principal_conf.contains("secret:pii:customer"));
        assert_eq!(after.taint_version, 1);

        // `fail_next_meta` on `advance_epoch` also rolls back cleanly.
        batch.fail_next_meta.store(true, Ordering::Relaxed);
        let err_ep = mgr.advance_epoch("agent-a", Some("t1"), 7).unwrap_err();
        assert_eq!(err_ep.error.code, error_code::STORAGE_UNAVAILABLE);
        let still_tainted = mgr
            .inspect_decide("agent-a", "g1", ACTION_HTTP_REQUEST, &exfil, None, "t1", 8)
            .unwrap();
        assert!(still_tainted.principal_conf.contains("secret:env"));

        // close_task persists and excludes closed task from active defect checks.
        let web = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &web, None, "t1", 9)
            .unwrap();
        assert!(mgr.has_integrity_defect("agent-a", "t1"));
        mgr.close_task("t1", 10).unwrap();
        assert!(!mgr.has_integrity_defect("agent-a", "t1"));
    }

    // -----------------------------------------------------------------------
    // Pure Functional Reference Model + 500-Step Differential Test
    // -----------------------------------------------------------------------

    /// Pure functional reference model mirroring §7–§9 taint transition semantics for
    /// differential verification against [`TaintManager`].
    #[derive(Clone, Default)]
    struct RefTaintModel {
        epochs: BTreeMap<String, u64>,
        principals: BTreeMap<(String, String, u64), TaintLabel>,
        files: BTreeMap<String, TaintLabel>,
        messages: BTreeMap<String, (TaintLabel, BTreeSet<String>)>,
        typed_bits: BTreeMap<(String, u64, String), f64>,
    }

    impl RefTaintModel {
        fn cur_epoch(&self, agent: &str) -> u64 {
            self.epochs.get(agent).copied().unwrap_or(0)
        }

        fn principal(&self, agent: &str, _task: &str) -> TaintLabel {
            let ep = self.cur_epoch(agent);
            let mut joined = TaintLabel::empty();
            for ((a, _, e), lbl) in &self.principals {
                if a == agent && *e == ep {
                    joined.join_in_place(lbl);
                }
            }
            joined
        }

        fn join_principal(&mut self, agent: &str, task: &str, delta: &TaintLabel) {
            if delta.is_empty() {
                return;
            }
            let ep = self.cur_epoch(agent);
            self.principals
                .entry((agent.to_string(), task.to_string(), ep))
                .or_default()
                .join_in_place(delta);
        }

        fn static_source(path: &str) -> (TaintLabel, TaintLabel) {
            if path.ends_with("/.env") {
                (
                    TaintLabel::from_tags(["secret:env", "meta:env"], Vec::<&str>::new()),
                    TaintLabel::from_tags(["meta:env"], Vec::<&str>::new()),
                )
            } else if path.ends_with("/pii.csv") {
                (
                    TaintLabel::from_tags(["secret:pii:customer"], Vec::<&str>::new()),
                    TaintLabel::empty(),
                )
            } else {
                (TaintLabel::empty(), TaintLabel::empty())
            }
        }

        fn fs_read(&mut self, agent: &str, task: &str, path: &str, meta_only: bool) {
            let file_lbl = self.files.get(path).cloned().unwrap_or_default();
            let (src_content, src_meta) = Self::static_source(path);
            let mut delta = TaintLabel::empty();
            if meta_only {
                delta.join_in_place(&filter_meta_only(&file_lbl));
                delta.join_in_place(&src_meta);
            } else {
                delta.join_in_place(&file_lbl);
                delta.join_in_place(&src_content);
            }
            self.join_principal(agent, task, &delta);
        }

        fn fs_write(&mut self, agent: &str, task: &str, path: &str) {
            let lbl = self.principal(agent, task);
            if !lbl.is_empty() {
                self.files
                    .entry(path.to_string())
                    .or_default()
                    .join_in_place(&lbl);
            }
        }

        fn fs_move(&mut self, agent: &str, task: &str, src: &str, dst: &str) {
            let mut merged = self.principal(agent, task);
            if let Some(s) = self.files.get(src) {
                merged.join_in_place(s);
            }
            merged.join_in_place(&Self::static_source(src).0);
            if let Some(d) = self.files.get(dst) {
                merged.join_in_place(d);
            }
            if !merged.is_empty() {
                self.files.insert(dst.to_string(), merged);
            }
        }

        fn fs_delete(&mut self, path: &str) {
            self.files.remove(path);
        }

        fn a2a(
            &mut self,
            from: &str,
            to: &str,
            task: &str,
            typed: Option<(&str, u32, f64)>,
            sha: Option<&str>,
        ) {
            let mut payload = self.principal(from, task);
            if let Some(s) = sha {
                if let Some((existing, _)) = self.messages.get(s) {
                    payload.join_in_place(existing);
                }
                if !payload.is_empty() {
                    let entry = self
                        .messages
                        .entry(s.to_string())
                        .or_insert_with(|| (TaintLabel::empty(), BTreeSet::new()));
                    entry.0.join_in_place(&payload);
                    entry.1.insert(from.to_string());
                }
            }
            if let Some((ch, enum_size, max_bits)) = typed {
                if payload.conf.is_empty() {
                    let integ_only = TaintLabel {
                        conf: BTreeSet::new(),
                        integ: payload.integ,
                    };
                    self.join_principal(to, task, &integ_only);
                    return;
                }
                let bits = f64::from(enum_size).log2();
                let key = (from.to_string(), self.cur_epoch(from), ch.to_string());
                let used = self.typed_bits.get(&key).copied().unwrap_or(0.0);
                if used + bits <= max_bits {
                    self.typed_bits.insert(key, used + bits);
                    let integ_only = TaintLabel {
                        conf: BTreeSet::new(),
                        integ: payload.integ,
                    };
                    self.join_principal(to, task, &integ_only);
                    return;
                }
            }
            self.join_principal(to, task, &payload);
        }

        fn http_untrusted(&mut self, agent: &str, task: &str) {
            let delta = TaintLabel::from_tags(Vec::<&str>::new(), ["untrusted:web"]);
            self.join_principal(agent, task, &delta);
        }

        fn advance_epoch(&mut self, agent: &str, _task: &str) {
            let ep = self.cur_epoch(agent) + 1;
            self.epochs.insert(agent.to_string(), ep);
            self.principals
                .retain(|(a, _, e), _| a != agent || *e >= ep);
            self.typed_bits
                .retain(|(a, e, _), _| a != agent || *e >= ep);
        }

        fn declassify(
            &mut self,
            caller: &str,
            requester: &str,
            sha: &str,
            from_label: &TaintLabel,
            to_label: &TaintLabel,
        ) -> bool {
            if caller == requester || caller != "redactor-svc" {
                return false;
            }
            let any_defect = |who: &str| !self.principal(who, "").integ.is_empty();
            if any_defect(caller) || any_defect(requester) {
                return false;
            }
            let (existing_present, existing_lbl) = if let Some((lbl, prov)) = self.messages.get(sha)
            {
                if prov.contains(caller)
                    || prov.iter().any(|p| any_defect(p))
                    || lbl.integ != to_label.integ
                {
                    return false;
                }
                (true, lbl.clone())
            } else {
                (false, TaintLabel::empty())
            };
            let effective_from = if !existing_present && existing_lbl.is_empty() {
                let req_lbl = self.principal(requester, "");
                if !from_label.conf.is_empty()
                    && from_label.integ.is_empty()
                    && from_label.leq(&req_lbl)
                {
                    from_label.clone()
                } else {
                    return false;
                }
            } else if existing_lbl.is_empty()
                || (!from_label.is_empty() && !from_label.leq(&existing_lbl))
            {
                return false;
            } else {
                existing_lbl.clone()
            };
            if !to_label.conf.is_subset(&effective_from.conf)
                || to_label.integ != effective_from.integ
                || !to_label.conf.is_empty()
                || !effective_from.conf.iter().all(|t| {
                    t == "secret:env"
                        || t.starts_with("secret:env:")
                        || t == "meta:env"
                        || t == "secret:pii"
                        || t.starts_with("secret:pii:")
                })
            {
                return false;
            }
            let entry = self
                .messages
                .entry(sha.to_string())
                .or_insert_with(|| (TaintLabel::empty(), BTreeSet::new()));
            entry.0 = to_label.clone();
            if !existing_present {
                entry.1.insert(requester.to_string());
            }
            true
        }
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn pick(&mut self, n: usize) -> usize {
            (self.next_u64() as usize) % n
        }
    }

    #[test]
    fn differential_500_steps_matches_reference_model_and_verifies_t3_and_t4() {
        let mut cfg = base_config();
        cfg.controls.max_task_ttl_secs = 10_000;
        cfg.controls.max_objects = 10_000;

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("diff.redb");
        let mut log = Arc::new(DurableLog::open(&db_path).expect("open db"));
        let recovered = recover_from_log(&log, 0, RetentionConfig::default()).unwrap();
        let mut batch = Arc::new(BatchLog::start(log.clone(), &recovered, 16).unwrap());
        let mut mgr = open_with(cfg.clone(), None, batch.clone()).unwrap();

        let mut model = RefTaintModel::default();
        let mut rng = SplitMix64(0x5eed_cafe_beef_1234);

        let agents = ["agent-a", "agent-b", "agent-c", "agent-d"];
        let groups = ["group-g", "group-h"];
        let shared_paths = ["/work/s0", "/work/s1", "/work/s2", "/work/s3"];
        let read_paths = [
            "/work/.env",
            "/work/pii.csv",
            "/work/s0",
            "/work/s1",
            "/work/s2",
            "/work/s3",
        ];
        let task = "diff-task";
        let mut msg_seq = 0u64;

        for step in 0..500u64 {
            let now_ns = ((step + 1) * 1_000_000) as i64;
            let prev_principals: Vec<TaintLabel> =
                agents.iter().map(|a| model.principal(a, task)).collect();
            let prev_files: Vec<TaintLabel> = shared_paths
                .iter()
                .map(|p| model.files.get(*p).cloned().unwrap_or_default())
                .collect();

            let mut is_monotonic_step = true;
            let op = rng.pick(11);
            match op {
                // 0: fs:read (content or metadata-only)
                0 | 1 => {
                    let a = agents[rng.pick(agents.len())];
                    let g = groups[rng.pick(groups.len())];
                    let p = read_paths[rng.pick(read_paths.len())];
                    let meta_only = rng.pick(3) == 0;
                    let ev = fs_read_ev(
                        a,
                        g,
                        p,
                        if meta_only {
                            "read_metadata"
                        } else {
                            "read_content"
                        },
                    );
                    mgr.prepropagate_on_allow(a, g, ACTION_FS_READ, &ev, None, task, now_ns)
                        .unwrap();
                    model.fs_read(a, task, p, meta_only);
                }
                // 2: fs:write
                2 => {
                    let a = agents[rng.pick(agents.len())];
                    let g = groups[rng.pick(groups.len())];
                    let p = shared_paths[rng.pick(shared_paths.len())];
                    let ev = fs_write_ev(a, g, p, "write_content");
                    mgr.prepropagate_on_allow(a, g, ACTION_FS_WRITE, &ev, None, task, now_ns)
                        .unwrap();
                    model.fs_write(a, task, p);
                }
                // 3: correlated fs:move
                3 => {
                    let a = agents[rng.pick(agents.len())];
                    let g = groups[rng.pick(groups.len())];
                    let src = shared_paths[rng.pick(shared_paths.len())];
                    let dst = shared_paths[rng.pick(shared_paths.len())];
                    let mv_env = RequestEnvelope {
                        move_id: Some(format!("mv-{step}")),
                        move_src: Some(src.to_string()),
                        move_dst: Some(dst.to_string()),
                        ..Default::default()
                    };
                    let ev_src = fs_move_ev(a, g, src, KIND_REQUEST);
                    let ev_dst = fs_move_ev(a, g, dst, KIND_REQUEST);
                    mgr.prepropagate_on_allow(
                        a,
                        g,
                        ACTION_FS_MOVE,
                        &ev_src,
                        Some(&mv_env),
                        task,
                        now_ns,
                    )
                    .unwrap();
                    mgr.prepropagate_on_allow(
                        a,
                        g,
                        ACTION_FS_MOVE,
                        &ev_dst,
                        Some(&mv_env),
                        task,
                        now_ns,
                    )
                    .unwrap();
                    model.fs_move(a, task, src, dst);
                }
                // 4: fs:delete response
                4 => {
                    is_monotonic_step = false;
                    let a = agents[rng.pick(agents.len())];
                    let g = groups[rng.pick(groups.len())];
                    let p = shared_paths[rng.pick(shared_paths.len())];
                    let del_snap = mgr.snapshot_fs_path_object(p);
                    let ev = fs_delete_ev(a, g, p, KIND_RESPONSE);
                    mgr.apply_on_record_with_delete(
                        a,
                        ACTION_FS_DELETE,
                        KIND_RESPONSE,
                        &ev,
                        None,
                        task,
                        del_snap.as_ref().map(|(k, v)| (k.as_str(), *v)),
                        now_ns,
                    )
                    .unwrap();
                    model.fs_delete(p);
                }
                // 5: agent:handoff / message (normal or typed channel)
                5 | 6 => {
                    let from = agents[rng.pick(agents.len())];
                    let to = agents[rng.pick(agents.len())];
                    let g1 = groups[rng.pick(groups.len())];
                    let g2 = groups[rng.pick(groups.len())];
                    msg_seq += 1;
                    let sha = sha256_hex(format!("msg-{msg_seq}").as_bytes());
                    let use_typed = rng.pick(2) == 0;
                    let (env, typed_opt) = if use_typed {
                        (
                            RequestEnvelope {
                                content_sha256: Some(sha.clone()),
                                typed_channel: Some("task-status".to_string()),
                                typed_enum_size: Some(4),
                                ..Default::default()
                            },
                            Some(("task-status", 4, 4.0)),
                        )
                    } else {
                        (
                            RequestEnvelope {
                                content_sha256: Some(sha.clone()),
                                ..Default::default()
                            },
                            None,
                        )
                    };
                    let ev = message_ev(
                        (from, g1),
                        (to, g2),
                        task,
                        &format!("m-{msg_seq}"),
                        use_typed.then_some("task-status"),
                        Some(&sha),
                    );
                    mgr.prepropagate_on_allow(
                        from,
                        g1,
                        ACTION_AGENT_MESSAGE,
                        &ev,
                        Some(&env),
                        task,
                        now_ns,
                    )
                    .unwrap();
                    model.a2a(from, to, task, typed_opt, Some(&sha));
                }
                // 7: untrusted HTTP source
                7 => {
                    let a = agents[rng.pick(agents.len())];
                    let g = groups[rng.pick(groups.len())];
                    let ev = http_ev(a, g, KIND_REQUEST, "untrusted.example", 443, "GET", "/feed");
                    mgr.prepropagate_on_allow(a, g, ACTION_HTTP_REQUEST, &ev, None, task, now_ns)
                        .unwrap();
                    model.http_untrusted(a, task);
                }
                // 8: advance_epoch
                8 => {
                    is_monotonic_step = false;
                    let a = agents[rng.pick(agents.len())];
                    mgr.advance_epoch(a, Some(task), now_ns).unwrap();
                    model.advance_epoch(a, task);
                }
                // 9: declassify (verify Theorem T4!)
                9 => {
                    is_monotonic_step = false;
                    let req_agent = agents[rng.pick(agents.len())];
                    let caller = if rng.pick(3) == 0 {
                        req_agent
                    } else {
                        "redactor-svc"
                    };
                    let sha = sha256_hex(format!("msg-{}", msg_seq.max(1)).as_bytes());
                    let from_l = if rng.pick(4) == 0 {
                        TaintLabel::from_tags(
                            ["secret:env", "meta:env", "secret:pii:customer"],
                            Vec::<&str>::new(),
                        )
                    } else if let Some((lbl, _)) = model.messages.get(&sha) {
                        lbl.clone()
                    } else {
                        TaintLabel {
                            conf: model.principal(req_agent, task).conf,
                            integ: BTreeSet::new(),
                        }
                    };
                    let to_l = TaintLabel::empty();

                    let req_had_defect = mgr.has_integrity_defect(req_agent, task);
                    let caller_had_defect = mgr.has_integrity_defect(caller, task);
                    let req_pc_before = model.principal(req_agent, task);

                    let impl_res = test_declassify(
                        &mgr,
                        caller,
                        Some(caller),
                        DeclassifyRequest {
                            object_id: sha.clone(),
                            object_version: None,
                            workspace_id: None,
                            content_sha256: sha.clone(),
                            from_label: from_l.clone(),
                            to_label: to_l.clone(),
                            requester: req_agent.to_string(),
                            reason: "diff-test".to_string(),
                            release_approval: None,
                            delegation_permit: None,
                        },
                        now_ns,
                    );
                    let ref_ok = model.declassify(caller, req_agent, &sha, &from_l, &to_l);
                    assert_eq!(
                        impl_res.is_ok(),
                        ref_ok,
                        "declassify mismatch at step {step}"
                    );
                    if impl_res.is_ok() {
                        // Theorem T4: robust declassification invariant!
                        assert_ne!(caller, req_agent);
                        assert!(
                            !req_had_defect,
                            "T4 violated: requester had integrity defect"
                        );
                        assert!(
                            !caller_had_defect,
                            "T4 violated: caller had integrity defect"
                        );
                        assert_eq!(
                            model.principal(req_agent, task),
                            req_pc_before,
                            "declassify must never lower requester PC label"
                        );
                    }
                }
                // 10: crash-injection rollback or full disk restart
                _ => {
                    if rng.pick(2) == 0 {
                        // Injected set_meta failure: must roll back atomically!
                        let a = agents[rng.pick(agents.len())];
                        let g = groups[rng.pick(groups.len())];
                        batch.fail_next_meta.store(true, Ordering::Relaxed);
                        let ev = fs_read_ev(a, g, "/work/.env", "read_content");
                        let res = mgr.prepropagate_on_allow(
                            a,
                            g,
                            ACTION_FS_READ,
                            &ev,
                            None,
                            task,
                            now_ns,
                        );
                        if res.is_ok() {
                            // Clean no-op (agent already had secret:env and was already registered);
                            // clear injected flag so next step runs normally.
                            batch.fail_next_meta.store(false, Ordering::Relaxed);
                        }
                    } else {
                        // Full restart from DurableLog metadata.
                        drop(mgr);
                        drop(batch);
                        drop(log);
                        log = Arc::new(DurableLog::open(&db_path).expect("reopen db"));
                        let rec =
                            recover_from_log(&log, now_ns, RetentionConfig::default()).unwrap();
                        batch = Arc::new(BatchLog::start(log.clone(), &rec, 16).unwrap());
                        mgr = open_recovered_with(
                            cfg.clone(),
                            rec.taint_state,
                            batch.clone(),
                            SecurityBenchOptions::default(),
                        )
                        .expect("restart taint manager");
                    }
                }
            }

            // Verify 100% equivalence between TaintManager and RefTaintModel + Theorem T3!
            for (idx, a) in agents.iter().enumerate() {
                let expected = model.principal(a, task);
                if is_monotonic_step {
                    assert!(
                        prev_principals[idx].leq(&expected),
                        "T3 violated for principal {a} at step {step}"
                    );
                }
                for host in ["evil.com", "vault.internal"] {
                    let ev = http_ev(a, "group-g", KIND_REQUEST, host, 443, "POST", "/");
                    let out = mgr
                        .inspect_decide(a, "group-g", ACTION_HTTP_REQUEST, &ev, None, task, now_ns)
                        .unwrap();
                    assert_eq!(
                        out.principal_conf, expected.conf,
                        "conf mismatch {a} step {step}"
                    );
                    assert_eq!(
                        out.principal_integ, expected.integ,
                        "integ mismatch {a} step {step}"
                    );
                    assert_eq!(
                        out.payload_conf, expected.conf,
                        "payload_conf mismatch {a} host {host} step {step}"
                    );
                    assert_eq!(
                        out.payload_integ, expected.integ,
                        "payload_integ mismatch {a} host {host} step {step}"
                    );
                }
            }
            for (idx, p) in shared_paths.iter().enumerate() {
                let expected = model.files.get(*p).cloned().unwrap_or_default();
                if is_monotonic_step {
                    assert!(
                        prev_files[idx].leq(&expected),
                        "T3 violated for file {p} at step {step}"
                    );
                }
                let ev = fs_read_ev("agent-a", "group-g", p, "read_content");
                let out = mgr
                    .inspect_decide(
                        "agent-a",
                        "group-g",
                        ACTION_FS_READ,
                        &ev,
                        None,
                        task,
                        now_ns,
                    )
                    .unwrap();
                assert_eq!(
                    out.resource_conf.unwrap_or_default(),
                    expected.conf,
                    "object conf mismatch {p} step {step}"
                );
            }
        }
    }

    #[test]
    fn cross_task_union_blocks_task_id_laundering_and_typed_channel_reset() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // Agent A reads `.env` in `"default"`.
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "default", 1)
            .unwrap();

        // Switching to a brand-new `task_id` CANNOT launder `.env` taint in the same global epoch!
        let exfil = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let switched = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil,
                None,
                "task-fresh",
                2,
            )
            .unwrap();
        assert!(switched.principal_conf.contains("secret:env"));
        assert!(switched.payload_conf.contains("secret:env"));

        // Sending `agent:message` under a different `task_id` still propagates A's global union to B.
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "msg-task",
            "m-cross",
            None,
            None,
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            None,
            "msg-task",
            3,
        )
        .unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let b_out = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "other-task",
                4,
            )
            .unwrap();
        assert!(b_out.principal_conf.contains("secret:env"));
        assert!(b_out.payload_conf.contains("secret:env"));

        // Typed-channel bit budget is keyed by `(agent_id, epoch, channel)`: switching task_id
        // across sends CANNOT reset the 4-bit budget!
        let env_typed = RequestEnvelope {
            typed_channel: Some("task-status".to_string()),
            typed_enum_size: Some(4), // 2 bits each, max 4 bits
            ..Default::default()
        };
        for (idx, tid) in ["t-a", "t-b", "t-c"].iter().enumerate() {
            let m = message_ev(
                ("agent-a", "g1"),
                ("agent-c", "g3"),
                tid,
                &format!("m-tc-{idx}"),
                Some("task-status"),
                None,
            );
            mgr.prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &m,
                Some(&env_typed),
                tid,
                10 + idx as i64,
            )
            .unwrap();
        }
        let exfil_c = http_ev("agent-c", "g3", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let c_out = mgr
            .inspect_decide(
                "agent-c",
                "g3",
                ACTION_HTTP_REQUEST,
                &exfil_c,
                None,
                "t-c",
                20,
            )
            .unwrap();
        assert!(
            c_out.principal_conf.contains("secret:env"),
            "3rd typed send across different task_ids must exhaust 4-bit budget"
        );

        // Quarantined task stays quarantined even after `close_task` (`quarantined_tasks` checked first).
        let r_q = fs_read_ev("agent-q", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-q", "g1", ACTION_FS_READ, &r_q, None, "t-q", 0)
            .unwrap();
        let q_out = mgr
            .inspect_decide(
                "agent-q",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil,
                None,
                "t-q",
                65 * NANOS_PER_SEC,
            )
            .unwrap();
        assert!(q_out.quarantined);
        mgr.close_task("t-q", 66 * NANOS_PER_SEC).unwrap();
        // closed non-default task `t-q` rejects new operations with 403 DELEGATION_REVOKED.
        let err_closed = mgr
            .inspect_decide(
                "agent-q",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil,
                None,
                "t-q",
                67 * NANOS_PER_SEC,
            )
            .unwrap_err();
        assert_eq!(err_closed.error.code, error_code::DELEGATION_REVOKED);
        // closing a quarantined task must NOT lift quarantine on another task of `agent-q`.
        let q_after_close = mgr
            .inspect_decide(
                "agent-q",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil,
                None,
                "t-q-next",
                67 * NANOS_PER_SEC,
            )
            .unwrap();
        assert!(
            q_after_close.quarantined,
            "closing a quarantined task must not lift quarantine"
        );
    }

    #[test]
    fn default_task_never_quarantines_and_real_task_quarantine_persists() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("f07.redb");
        let log = Arc::new(DurableLog::open(&db_path).unwrap());
        let recovered = recover_from_log(&log, 0, RetentionConfig::default()).unwrap();
        let batch = Arc::new(BatchLog::start(log.clone(), &recovered, 16).unwrap());
        let mgr = open_with(base_config(), None, batch.clone()).unwrap();

        // "default" task does not trip max_task_ttl_secs even after 10x TTL.
        let r_def = fs_read_ev("agent-def", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow(
            "agent-def",
            "g1",
            ACTION_FS_READ,
            &r_def,
            None,
            "default",
            0,
        )
        .unwrap();
        let vault = http_ev(
            "agent-def",
            "g1",
            KIND_REQUEST,
            "vault.internal",
            443,
            "POST",
            "/",
        );
        let def_late = mgr
            .inspect_decide(
                "agent-def",
                "g1",
                ACTION_HTTP_REQUEST,
                &vault,
                None,
                "default",
                600 * NANOS_PER_SEC,
            )
            .unwrap();
        assert!(!def_late.quarantined);
        assert!(def_late.principal_conf.contains("secret:env"));

        // Real task `"t-ttl"` triggers quarantine, returns newly_quarantined_agents, and persists.
        let r_real = fs_read_ev("agent-real", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow(
            "agent-real",
            "g1",
            ACTION_FS_READ,
            &r_real,
            None,
            "t-ttl",
            0,
        )
        .unwrap();
        let real_late = mgr
            .inspect_decide_tasks(
                "agent-real",
                "g1",
                ACTION_HTTP_REQUEST,
                &vault,
                None,
                &["t-ttl"],
                65 * NANOS_PER_SEC,
            )
            .unwrap();
        assert!(real_late.quarantined);
        assert_eq!(real_late.newly_quarantined_agents, vec!["agent-real"]);

        // Reopen from disk and confirm quarantine persisted even before checking TTL again.
        drop(mgr);
        drop(batch);
        drop(log);
        let log2 = Arc::new(DurableLog::open(&db_path).unwrap());
        let rec2 = recover_from_log(&log2, 0, RetentionConfig::default()).unwrap();
        let batch2 = Arc::new(BatchLog::start(log2.clone(), &rec2, 16).unwrap());
        let mgr2 = open_recovered_with(
            base_config(),
            rec2.taint_state,
            batch2,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        let after_restart = mgr2
            .inspect_decide(
                "agent-real",
                "g1",
                ACTION_HTTP_REQUEST,
                &vault,
                None,
                "t-ttl",
                10, // even with an earlier clock, persisted `quarantined_tasks` stays quarantined
            )
            .unwrap();
        assert!(after_restart.quarantined);
    }

    #[test]
    fn overwrite_rename_and_hardlink_delete_preserve_inode_taint() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let inode_src = FileObjectMeta::new(1, 100, 0);
        let inode_old_dst = FileObjectMeta::new(1, 200, 0);

        // Agent A reads .env and writes /work/src (Inode 100).
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        let w_src = fs_write_ev("agent-a", "g1", "/work/src", "write_content");
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &w_src,
            Some(&RequestEnvelope {
                file_meta: Some(inode_src),
                ..Default::default()
            }),
            "t1",
            2,
        )
        .unwrap();

        // Overwrite rename /work/src -> /work/dst: record binds /work/dst -> Inode 100 and clears /work/src.
        let mv_env = RequestEnvelope {
            file_meta: Some(inode_src),
            move_id: Some("mv-ov".to_string()),
            move_src: Some("/work/src".to_string()),
            move_dst: Some("/work/dst".to_string()),
            ..Default::default()
        };
        let mv_req = fs_move_ev("agent-a", "g1", "/work/dst", KIND_REQUEST);
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_MOVE,
            &mv_req,
            Some(&mv_env),
            "t1",
            3,
        )
        .unwrap();
        let mv_resp = fs_move_ev("agent-a", "g1", "/work/dst", KIND_RESPONSE);
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_MOVE,
            KIND_RESPONSE,
            &mv_resp,
            Some(&mv_env),
            "t1",
            4,
        )
        .unwrap();

        // Delayed delete event for overwritten old inode (Inode 200) at `/work/dst` MUST NOT erase
        // `/work/dst`'s new `path_index -> Inode 100`!
        let del_old = fs_delete_ev("agent-a", "g1", "/work/dst", KIND_RESPONSE);
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del_old,
            Some(&RequestEnvelope {
                file_meta: Some(inode_old_dst),
                nlink_after_delete: Some(0),
                ..Default::default()
            }),
            "t1",
            5,
        )
        .unwrap();
        let read_dst = fs_read_ev("agent-b", "g2", "/work/dst", "read_content");
        let dst_out = mgr
            .inspect_decide("agent-b", "g2", ACTION_FS_READ, &read_dst, None, "t1", 6)
            .unwrap();
        assert!(
            dst_out
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env")),
            "overwrite-rename dst must keep Inode 100 taint"
        );

        // hardlink delete: deleting /work/dst with nlink_after_delete=None or Some(1) MUST keep
        // ObjectKey::Inode(100) tainted for any surviving hardlink alias `/work/hardlink`!
        for nlink in [None, Some(1)] {
            mgr.apply_on_record(
                "agent-a",
                ACTION_FS_DELETE,
                KIND_RESPONSE,
                &del_old,
                Some(&RequestEnvelope {
                    file_meta: Some(inode_src),
                    nlink_after_delete: nlink,
                    ..Default::default()
                }),
                "t1",
                7,
            )
            .unwrap();
            let read_hl = fs_read_ev("agent-b", "g2", "/work/hardlink", "read_content");
            let hl_out = mgr
                .inspect_decide(
                    "agent-b",
                    "g2",
                    ACTION_FS_READ,
                    &read_hl,
                    Some(&RequestEnvelope {
                        file_meta: Some(inode_src),
                        ..Default::default()
                    }),
                    "t1",
                    8,
                )
                .unwrap();
            assert!(
                hl_out
                    .resource_conf
                    .as_ref()
                    .is_some_and(|s| s.contains("secret:env")),
                "hardlink with nlink={nlink:?} must preserve Inode taint"
            );
        }

        // Only `nlink_after_delete == Some(0)` reclaims `ObjectKey::Inode(100)`.
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del_old,
            Some(&RequestEnvelope {
                file_meta: Some(inode_src),
                nlink_after_delete: Some(0),
                ..Default::default()
            }),
            "t1",
            9,
        )
        .unwrap();
        let read_gone = fs_read_ev("agent-b", "g2", "/work/hardlink", "read_content");
        let gone_out = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_FS_READ,
                &read_gone,
                Some(&RequestEnvelope {
                    file_meta: Some(inode_src),
                    ..Default::default()
                }),
                "t1",
                10,
            )
            .unwrap();
        assert_eq!(gone_out.resource_conf, Some(BTreeSet::new()));
    }

    #[test]
    fn requester_binding_file_hash_message_declass_mounts_and_resource_clearance() {
        let mut cfg = base_config();
        cfg.registry.resources.push(test_resource(
            "secrets-mcp",
            &["mcp:secrets-mcp"],
            &["secret:mcp:vault"],
        ));
        let (_log, _batch, mgr) = open_manager(cfg);
        let secret_env = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
        let clean = TaintLabel::empty();

        // 1. Approval requester binding + forbidding integ stripping under release_approval.
        let sha_m = sha256_hex(b"msg-with-integ");
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        let web = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_HTTP_REQUEST, &web, None, "t1", 2)
            .unwrap();
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "m-integ",
            None,
            Some(&sha_m),
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&RequestEnvelope {
                content_sha256: Some(sha_m.clone()),
                ..Default::default()
            }),
            "t1",
            3,
        )
        .unwrap();
        // Clean agent-a's active epoch so provenance check passes, leaving `msg` with (secret:env, untrusted:web).
        mgr.advance_epoch("agent-a", Some("t1"), 4).unwrap();

        let appr_bound = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "m-integ".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: sha_m.clone(),
                    to_label: clean.clone(),
                    requester: Some("agent-req".to_string()),
                    ttl_secs: 60,
                },
                5,
            )
            .unwrap();
        // Wrong requester -> rejected!
        let err_wrong_req = test_declassify(
            &mgr,
            "admin",
            None,
            DeclassifyRequest {
                object_id: "m-integ".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha_m.clone(),
                from_label: secret_env.clone(),
                to_label: clean.clone(),
                requester: "agent-other".to_string(),
                reason: "wrong-req".to_string(),
                release_approval: Some(appr_bound.release_approval.clone()),
                delegation_permit: None,
            },
            6,
        )
        .unwrap_err();
        assert_eq!(err_wrong_req.error.code, error_code::DECLASSIFY_FORBIDDEN);
        // Right requester, but `to_label` drops `untrusted:web` -> rejected!
        let err_strip_integ = test_declassify(
            &mgr,
            "admin",
            None,
            DeclassifyRequest {
                object_id: "m-integ".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha_m.clone(),
                from_label: secret_env.clone(),
                to_label: clean.clone(),
                requester: "agent-req".to_string(),
                reason: "strip-integ".to_string(),
                release_approval: Some(appr_bound.release_approval),
                delegation_permit: None,
            },
            7,
        )
        .unwrap_err();
        assert_eq!(err_strip_integ.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 2. File content_sha256 binding: unrecorded file hash cannot wipe base taint in place.
        let r_env2 = fs_read_ev("agent-f", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-f", "g1", ACTION_FS_READ, &r_env2, None, "t1", 8)
            .unwrap();
        let w_file = fs_write_ev("agent-f", "g1", "/work/report.txt", "write_content");
        mgr.prepropagate_on_allow("agent-f", "g1", ACTION_FS_WRITE, &w_file, None, "t1", 9)
            .unwrap();
        let fake_sha = sha256_hex(b"fake-hash");
        test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "/work/report.txt".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: fake_sha.clone(),
                from_label: secret_env.clone(),
                to_label: clean.clone(),
                requester: "agent-clean".to_string(),
                reason: "hash-bound".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            10,
        )
        .unwrap();
        // Reading without matching `file_content_sha256` STILL sees `secret:env`!
        let read_rep = fs_read_ev("agent-r", "g2", "/work/report.txt", "read_content");
        let rep_nomatch = mgr
            .inspect_decide("agent-r", "g2", ACTION_FS_READ, &read_rep, None, "t1", 11)
            .unwrap();
        assert!(
            rep_nomatch
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env"))
        );
        // Reading WITH matching `file_content_sha256` honors the declassified label!
        let rep_match = mgr
            .inspect_decide(
                "agent-r",
                "g2",
                ACTION_FS_READ,
                &read_rep,
                Some(&RequestEnvelope {
                    file_content_sha256: Some(fake_sha),
                    ..Default::default()
                }),
                "t1",
                12,
            )
            .unwrap();
        assert_eq!(rep_match.resource_conf, Some(BTreeSet::new()));

        // Recording a real write digest enforces strict hash match on declassify and invalidates old hash.
        let real_sha = sha256_hex(b"real-report-v2");
        let w_resp = build_event(
            &NodeIdentity::new("agent-f", "g1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-resp",
            &[("path", Value::String("/work/report.txt".to_string()))],
            None,
        );
        mgr.apply_on_record(
            "agent-f",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &w_resp,
            Some(&RequestEnvelope {
                file_content_sha256: Some(real_sha.clone()),
                ..Default::default()
            }),
            "t1",
            13,
        )
        .unwrap();
        let err_mismatch = test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "/work/report.txt".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha256_hex(b"wrong-v2"),
                from_label: secret_env.clone(),
                to_label: clean.clone(),
                requester: "agent-clean".to_string(),
                reason: "mismatch".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            14,
        )
        .unwrap_err();
        assert_eq!(err_mismatch.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 3. Explicitly declassified Message substitutes `payload_conf` while preserving sender `payload_integ`.
        let sha_ok = sha256_hex(b"declassified-summary");
        let m_ok = message_ev(
            ("agent-f", "g1"),
            ("agent-g", "g2"),
            "t1",
            "m-ok",
            None,
            Some(&sha_ok),
        );
        mgr.prepropagate_on_allow(
            "agent-f",
            "g1",
            ACTION_AGENT_MESSAGE,
            &m_ok,
            Some(&RequestEnvelope {
                content_sha256: Some(sha_ok.clone()),
                ..Default::default()
            }),
            "t1",
            15,
        )
        .unwrap();
        test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "m-ok".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha_ok.clone(),
                from_label: secret_env,
                to_label: clean,
                requester: "agent-clean".to_string(),
                reason: "ok".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            16,
        )
        .unwrap();
        // Now taint agent-f with untrusted:web too; `sha_ok` MUST NOT override sender conf on
        // `http:request`, applies only to `payload_conf` on A2A (`agent:message`/`agent:handoff`),
        // and sender's `untrusted:web` is STILL preserved in `payload_integ` and `principal_integ`!
        let web_f = http_ev(
            "agent-f",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.prepropagate_on_allow("agent-f", "g1", ACTION_HTTP_REQUEST, &web_f, None, "t1", 17)
            .unwrap();
        let exfil_f = http_ev("agent-f", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let send_declass_http = mgr
            .inspect_decide(
                "agent-f",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_f,
                Some(&RequestEnvelope {
                    content_sha256: Some(sha_ok.clone()),
                    ..Default::default()
                }),
                "t1",
                18,
            )
            .unwrap();
        assert!(
            send_declass_http.payload_conf.contains("secret:env"),
            "explicitly declassified message hash must not substitute payload_conf on http:request"
        );
        let msg_f = message_ev(
            ("agent-f", "g1"),
            ("agent-peer", "g1"),
            "t1",
            "msg-a2a",
            None,
            Some(&sha_ok),
        );
        let send_declass_a2a = mgr
            .inspect_decide(
                "agent-f",
                "g1",
                ACTION_AGENT_MESSAGE,
                &msg_f,
                Some(&RequestEnvelope {
                    content_sha256: Some(sha_ok.clone()),
                    ..Default::default()
                }),
                "t1",
                18,
            )
            .unwrap();
        assert!(
            send_declass_a2a.payload_conf.is_empty(),
            "digest-bound declassified agent:message payload_conf must reflect declassified label"
        );
        assert!(
            send_declass_a2a.principal_conf.contains("secret:env"),
            "principal_conf must never be lowered by digest-bound message"
        );
        assert!(
            send_declass_a2a.payload_integ.contains("untrusted:web"),
            "explicitly declassified message must still preserve sender payload_integ"
        );
        let del_f = fs_delete_ev("agent-f", "g1", "/work/other.txt", KIND_REQUEST);
        let del_with_declass = mgr
            .inspect_decide(
                "agent-f",
                "g1",
                ACTION_FS_DELETE,
                &del_f,
                Some(&RequestEnvelope {
                    content_sha256: Some(sha_ok),
                    ..Default::default()
                }),
                "t1",
                19,
            )
            .unwrap();
        assert!(
            del_with_declass.principal_integ.contains("untrusted:web")
                && del_with_declass.payload_integ.contains("untrusted:web"),
            "explicitly declassified message must still preserve sender integ"
        );

        // 4. shell:spawn without writable_mounts conservatively tags `/`, and inspect_resource_label
        // covers shell:spawn, mcp:call, and read-only external_stores (not PUT).
        let sp_ev = shell_spawn_ev("agent-s", "g1", "/workspace/app", &["DB_PASS"]);
        let sp_insp = mgr
            .inspect_decide("agent-s", "g1", ACTION_SHELL_SPAWN, &sp_ev, None, "t1", 20)
            .unwrap();
        assert!(
            sp_insp
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:cred:DB_PASS"))
        );
        mgr.prepropagate_on_allow("agent-s", "g1", ACTION_SHELL_SPAWN, &sp_ev, None, "t1", 21)
            .unwrap();
        let read_anywhere = fs_read_ev("agent-x", "g2", "/tmp/anywhere.txt", "read_content");
        let root_mount = mgr
            .inspect_decide(
                "agent-x",
                "g2",
                ACTION_FS_READ,
                &read_anywhere,
                None,
                "t1",
                22,
            )
            .unwrap();
        assert!(
            root_mount
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:cred:DB_PASS"))
        );

        let mcp_sec = mcp_ev("agent-x", "g2", KIND_REQUEST, "secrets-mcp", "tools/call");
        let mcp_insp = mgr
            .inspect_decide("agent-x", "g2", ACTION_MCP_CALL, &mcp_sec, None, "t1", 23)
            .unwrap();
        assert!(
            mcp_insp
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:mcp:vault"))
        );

        // External store PUT must NOT return old object's `res_conf`; GET does.
        let put_s3 = http_ev(
            "agent-f",
            "g1",
            KIND_REQUEST,
            "s3.internal",
            443,
            "PUT",
            "/shared/k",
        );
        mgr.prepropagate_on_allow(
            "agent-f",
            "g1",
            ACTION_HTTP_REQUEST,
            &put_s3,
            None,
            "t1",
            24,
        )
        .unwrap();
        let put_insp = mgr
            .inspect_decide(
                "agent-x",
                "g2",
                ACTION_HTTP_REQUEST,
                &put_s3,
                None,
                "t1",
                25,
            )
            .unwrap();
        assert_eq!(put_insp.resource_conf, None);
        let get_s3 = http_ev(
            "agent-x",
            "g2",
            KIND_REQUEST,
            "s3.internal",
            443,
            "GET",
            "/shared/k",
        );
        let get_insp = mgr
            .inspect_decide(
                "agent-x",
                "g2",
                ACTION_HTTP_REQUEST,
                &get_s3,
                None,
                "t1",
                26,
            )
            .unwrap();
        assert!(
            get_insp
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env"))
        );
    }

    #[test]
    fn outbound_classification_reverse_peer_and_clean_default_noop() {
        // 1. WorldClassifier attaches `res:vault` on both HTTP (L7) and net:connect (L4)
        // for `vault.internal`, while unclassified external hosts have empty `res_tags`.
        let (_log1, _batch1, mgr_cls) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr_cls
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        let vault = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "vault.internal",
            443,
            "POST",
            "/",
        );
        let vault_out = mgr_cls
            .inspect_decide("agent-a", "g1", ACTION_HTTP_REQUEST, &vault, None, "t1", 2)
            .unwrap();
        assert!(vault_out.payload_conf.contains("secret:env"));
        assert!(
            mgr_cls
                .classifier()
                .classify_event(ACTION_HTTP_REQUEST, &vault, None)
                .res_tags
                .contains("res:vault")
        );

        let mk_net_connect = |host: &str| {
            build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_NET_CONNECT,
                KIND_REQUEST,
                "req-net",
                &[
                    ("host", Value::String(host.to_string())),
                    ("port", Value::Int(443)),
                ],
                None,
            )
        };
        assert!(
            mgr_cls
                .classifier()
                .classify_event(ACTION_NET_CONNECT, &mk_net_connect("vault.internal"), None)
                .res_tags
                .contains("res:vault")
        );
        assert!(
            mgr_cls
                .classifier()
                .classify_event(ACTION_NET_CONNECT, &mk_net_connect("evil.example"), None)
                .res_tags
                .is_empty()
        );

        // 2. Reverse peer edge (peer -> caller) pre-propagates on decide Allow before record!
        let (log2, _batch2, mgr) = open_manager(base_config());
        // Clean direct "default" request performs ZERO disk writes.
        let clean_read = fs_read_ev("agent-clean", "g1", "/work/readme.txt", "read_content");
        mgr.prepropagate_on_allow(
            "agent-clean",
            "g1",
            ACTION_FS_READ,
            &clean_read,
            None,
            "default",
            1,
        )
        .unwrap();
        assert!(
            log2.get_meta(META_TAINT_STATE).unwrap().is_none()
                && log2.get_meta(META_TAINT_CORE).unwrap().is_none(),
            "clean default request must not trigger taint metadata write"
        );

        // Peer B reads .env, then clean A calls peer B over HTTP -> reverse edge taints A on Allow!
        let r_b = fs_read_ev("agent-b", "g2", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_FS_READ, &r_b, None, "default", 2)
            .unwrap();
        let call_b = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "agent-b.internal",
            8080,
            "POST",
            "/rpc",
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_HTTP_REQUEST,
            &call_b,
            None,
            "t-other",
            3,
        )
        .unwrap();
        let exfil_a = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let a_after = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t-other",
                4,
            )
            .unwrap();
        assert!(
            a_after.principal_conf.contains("secret:env"),
            "reverse peer edge B->A must pre-propagate on Allow across tasks"
        );
        assert!(a_after.payload_conf.contains("secret:env"));

        // 3. Bounded cleanup: expired consumed_nonces, stale pending_moves, audit_trail cap.
        {
            let locked = mgr.write_locked();
            let mut staged = StagedTaintMut::from_state(&locked.state, &mgr.state_clone_count);
            staged
                .core_mut()
                .consumed_nonces
                .insert("expired-nonce".to_string(), 10);
            staged
                .core_mut()
                .consumed_nonces
                .insert("live-nonce".to_string(), 1_000_000_000_000);
            staged.core_mut().pending_moves.insert(
                "stale-mv".to_string(),
                PendingMove {
                    label: TaintLabel::empty(),
                    provenance: BTreeSet::new(),
                    src_key: None,
                    src_version: None,
                    src_path: None,
                    dst_path: None,
                    updated_ns: 0,
                },
            );
            for i in 0..(MAX_AUDIT_TRAIL_LEN + 25) {
                staged.push_audit(AuditRecord {
                    action: "taint:declassify".to_string(),
                    workspace_id: "g1".to_string(),
                    object_id: format!("o-{i}"),
                    content_sha256: "00".to_string(),
                    from: TaintLabel::empty(),
                    to: TaintLabel::empty(),
                    approver: "admin".to_string(),
                    requester: "agent-a".to_string(),
                    reason: "cap".to_string(),
                    model_hash: "test-model".to_string(),
                    ts_ns: i as i64,
                });
            }
            staged.prune_bounded(100 * NANOS_PER_SEC, 60);
            assert!(
                !staged
                    .state
                    .core
                    .consumed_nonces
                    .contains_key("expired-nonce")
            );
            assert!(staged.state.core.consumed_nonces.contains_key("live-nonce"));
            assert!(!staged.state.core.pending_moves.contains_key("stale-mv"));
            assert_eq!(staged.state.audit_trail.len(), MAX_AUDIT_TRAIL_LEN);
            assert_eq!(staged.state.audit_trail[0].object_id, "o-25");
        }
    }

    #[test]
    fn multi_task_propagation_survives_closing_either_task_and_meters_typed_channel_once() {
        let mut cfg = base_config();
        let mut ch = test_resource("status-2bit", &["channel:status-2bit"], &[]);
        ch.max_enum_size = Some(4);
        ch.max_bits = Some(2.0);
        cfg.registry.resources.push(ch);
        let (_log, _batch, mgr) = open_manager(cfg);
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        let tasks = vec!["t1".to_string(), "t2".to_string()];
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_READ,
            &r_env,
            None,
            tasks.as_slice(),
            1,
        )
        .unwrap();

        // Multi-task record propagation also writes to BOTH tasks.
        let web_resp = http_ev(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_HTTP_REQUEST,
            KIND_RESPONSE,
            &web_resp,
            None,
            tasks.as_slice(),
            2,
        )
        .unwrap();

        // Typed channel metered ONCE even with 2 active target tasks: enum_size=4 uses 2.0 bits
        // (exactly within max_bits=2.0), NOT 4.0 bits!
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "",
            "msg-tc-multi",
            Some("status-2bit"),
            None,
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&RequestEnvelope {
                typed_channel: Some("status-2bit".to_string()),
                typed_enum_size: Some(4),
                ..Default::default()
            }),
            tasks.as_slice(),
            3,
        )
        .unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let b_insp = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t2",
                4,
            )
            .unwrap();
        assert!(
            b_insp.principal_conf.is_empty(),
            "typed channel must be metered once (2.0 <= 2.0) and omit conf"
        );
        assert!(
            b_insp.principal_integ.contains("untrusted:web"),
            "integ defect still propagates to all target tasks"
        );

        // Close `t1`: `t2` MUST retain BOTH `secret:env` and `untrusted:web`!
        mgr.close_task("t1", 5).unwrap();
        let exfil_a = http_ev("agent-a", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let a_after = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_a,
                None,
                "t2",
                6,
            )
            .unwrap();
        assert!(a_after.principal_conf.contains("secret:env"));
        assert!(a_after.principal_integ.contains("untrusted:web"));
        assert!(a_after.payload_conf.contains("secret:env"));

        // Also verify reverse close order (`t2` closed first -> `t1` keeps taint).
        let r_env2 = fs_read_ev("agent-c", "g1", "/work/.env", "read_content");
        let tasks2 = vec!["ta".to_string(), "tb".to_string()];
        mgr.prepropagate_on_allow(
            "agent-c",
            "g1",
            ACTION_FS_READ,
            &r_env2,
            None,
            tasks2.as_slice(),
            7,
        )
        .unwrap();
        mgr.close_task("tb", 8).unwrap();
        let exfil_c = http_ev("agent-c", "g1", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let c_after = mgr
            .inspect_decide(
                "agent-c",
                "g1",
                ACTION_HTTP_REQUEST,
                &exfil_c,
                None,
                "ta",
                9,
            )
            .unwrap();
        assert!(c_after.principal_conf.contains("secret:env"));
        assert!(c_after.payload_conf.contains("secret:env"));
    }

    #[test]
    fn closed_non_default_task_rejects_inspect_prepropagate_and_record() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "task-c", 1)
            .unwrap();
        mgr.close_task("task-c", 2).unwrap();

        let err_insp = mgr
            .inspect_decide("agent-a", "g1", ACTION_FS_READ, &r_env, None, "task-c", 3)
            .unwrap_err();
        assert_eq!(err_insp.error.code, error_code::DELEGATION_REVOKED);

        let err_pre = mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "task-c", 4)
            .unwrap_err();
        assert_eq!(err_pre.error.code, error_code::DELEGATION_REVOKED);

        let err_rec_resp = mgr
            .apply_on_record(
                "agent-a",
                ACTION_FS_READ,
                KIND_RESPONSE,
                &r_env,
                None,
                "task-c",
                5,
            )
            .unwrap_err();
        assert_eq!(err_rec_resp.error.code, error_code::DELEGATION_REVOKED);

        let err_rec_err = mgr
            .apply_on_record(
                "agent-a",
                ACTION_FS_READ,
                KIND_ERROR,
                &r_env,
                None,
                "task-c",
                6,
            )
            .unwrap_err();
        assert_eq!(err_rec_err.error.code, error_code::DELEGATION_REVOKED);

        // `"default"` remains exempt from closing.
        mgr.close_task("default", 7).unwrap();
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "default", 8)
            .expect("default task remains open");
    }

    #[test]
    fn file_declassify_preserves_base_label_and_falls_back_on_digest_change() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        let w_req = fs_write_ev("agent-a", "g1", "/work/out.txt", "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_req, None, "t1", 2)
            .unwrap();
        let sha_v1 = sha256_hex(b"redacted-v1");
        let w_resp = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w1",
            &[("path", Value::String("/work/out.txt".to_string()))],
            None,
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &w_resp,
            Some(&RequestEnvelope {
                file_content_sha256: Some(sha_v1.clone()),
                ..Default::default()
            }),
            "t1",
            3,
        )
        .unwrap();

        let secret_env = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
        let clean = TaintLabel::empty();
        test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "/work/out.txt".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha_v1.clone(),
                from_label: secret_env,
                to_label: clean,
                requester: "agent-clean".to_string(),
                reason: "v1 redacted".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            4,
        )
        .unwrap();

        // Base `rec.label` MUST remain `secret:env` untouched in `objects`!
        {
            let locked = mgr.read_locked();
            let rec = locked
                .state
                .get_object(&ObjectKey::Path("/work/out.txt".to_string()))
                .expect("base object exists");
            assert!(
                rec.label.conf.contains("secret:env"),
                "file declassification must never overwrite base rec.label"
            );
        }

        // Reading with matching `sha_v1` sees empty conf (declassified).
        let r_out = fs_read_ev("agent-r", "g2", "/work/out.txt", "read_content");
        let match_out = mgr
            .inspect_decide(
                "agent-r",
                "g2",
                ACTION_FS_READ,
                &r_out,
                Some(&RequestEnvelope {
                    file_content_sha256: Some(sha_v1.clone()),
                    ..Default::default()
                }),
                "t1",
                5,
            )
            .unwrap();
        assert_eq!(match_out.resource_conf, Some(BTreeSet::new()));

        // Reading after content changes (`sha_v2`) or without digest falls back to base `secret:env`!
        let sha_v2 = sha256_hex(b"tampered-v2");
        for env_opt in [
            Some(RequestEnvelope {
                file_content_sha256: Some(sha_v2),
                ..Default::default()
            }),
            None,
        ] {
            let fallback = mgr
                .inspect_decide(
                    "agent-r",
                    "g2",
                    ACTION_FS_READ,
                    &r_out,
                    env_opt.as_ref(),
                    "t1",
                    6,
                )
                .unwrap();
            assert!(
                fallback
                    .resource_conf
                    .as_ref()
                    .is_some_and(|s| s.contains("secret:env")),
                "digest mismatch or absence must fall back to base secret:env"
            );
        }

        // Subsequent `fs:write` clears `declassified_hashes`, so even old `sha_v1` falls back!
        let w_clean = fs_write_ev("agent-clean", "g2", "/work/out.txt", "write_content");
        mgr.prepropagate_on_allow(
            "agent-clean",
            "g2",
            ACTION_FS_WRITE,
            &w_clean,
            None,
            "t1",
            7,
        )
        .unwrap();
        let after_write = mgr
            .inspect_decide(
                "agent-r",
                "g2",
                ACTION_FS_READ,
                &r_out,
                Some(&RequestEnvelope {
                    file_content_sha256: Some(sha_v1),
                    ..Default::default()
                }),
                "t1",
                8,
            )
            .unwrap();
        assert!(
            after_write
                .resource_conf
                .as_ref()
                .is_some_and(|s| s.contains("secret:env")),
            "fs:write must invalidate declassified_hashes override"
        );
    }

    #[test]
    fn l4_net_connect_and_l7_http_unified_world_classification() {
        let mk_nc = |host: &str, port: i64| {
            build_event(
                &NodeIdentity::new("agent-a", "g1"),
                ACTION_NET_CONNECT,
                KIND_REQUEST,
                "req-nc",
                &[
                    ("host", Value::String(host.to_string())),
                    ("port", Value::Int(port)),
                ],
                None,
            )
        };
        let mut cfg = base_config();
        cfg.registry.resources.push(test_resource(
            "api-ingest",
            &["http:POST api.internal/ingest"],
            &["res:ingest"],
        ));
        cfg.registry.resources.push(test_resource(
            "api-l4",
            &["net:api.internal:443"],
            &["res:api_net"],
        ));
        let (_l, _b, mgr) = open_manager(cfg);
        let cls = mgr.classifier();

        // `net:` matches both L4 `net:connect` and L7 `http:request`.
        let nc_api = cls.classify_event(ACTION_NET_CONNECT, &mk_nc("api.internal", 443), None);
        assert!(nc_api.res_tags.contains("res:api_net"));
        assert!(!nc_api.res_tags.contains("res:ingest"));

        let nc_evil = cls.classify_event(ACTION_NET_CONNECT, &mk_nc("evil.example", 443), None);
        assert!(nc_evil.res_tags.is_empty());

        // `http:POST api.internal/ingest` matches POST /ingest and adds `res:ingest` on top of `res:api_net`.
        let http_ok = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "api.internal",
            443,
            "POST",
            "/ingest",
        );
        let http_bad = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "api.internal",
            443,
            "GET",
            "/other",
        );
        let cls_ok = cls.classify_event(ACTION_HTTP_REQUEST, &http_ok, None);
        assert!(cls_ok.res_tags.contains("res:ingest"));
        assert!(cls_ok.res_tags.contains("res:api_net"));

        let cls_bad = cls.classify_event(ACTION_HTTP_REQUEST, &http_bad, None);
        assert!(!cls_bad.res_tags.contains("res:ingest"));
        assert!(cls_bad.res_tags.contains("res:api_net"));
    }

    #[test]
    fn normalization_monotonic_union_version_move_cleanup_and_bounded_prune() {
        // normalize_path delegates to dbox_proto::normalize_lexical_path fail-closed.
        assert_eq!(normalize_path(""), None);
        assert_eq!(normalize_path("   "), None);
        assert_eq!(normalize_path("/a//b/./c").as_deref(), Some("/a/b/c"));
        assert_eq!(
            normalize_path("~/proj/sub/../.env").as_deref(),
            Some("~/proj/.env")
        );
        assert_eq!(
            normalize_path("/../etc/passwd"),
            None,
            "above-root traversal must fail closed"
        );
        assert_eq!(
            normalize_path("relative/path.txt"),
            None,
            "relative filesystem path must fail closed"
        );

        // monotonic union version across tasks and task closure (never decreases!).
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("a13.redb");
        let log = Arc::new(DurableLog::open(&db_path).unwrap());
        let rec = recover_from_log(&log, 0, RetentionConfig::default()).unwrap();
        let batch = Arc::new(BatchLog::start(log.clone(), &rec, 16).unwrap());
        let mgr = open_with(base_config(), None, batch.clone()).unwrap();

        let r_env = fs_read_ev("agent-v", "g1", "/work/.env", "read_content");
        let v1 = mgr
            .prepropagate_on_allow("agent-v", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        assert_eq!(v1, 1);

        let r_pii = fs_read_ev("agent-v", "g1", "/work/pii.csv", "read_content");
        let v2 = mgr
            .prepropagate_on_allow("agent-v", "g1", ACTION_FS_READ, &r_pii, None, "t2", 2)
            .unwrap();
        assert_eq!(
            v2, 2,
            "second task adding new tag must increment union version"
        );

        // Re-reading same tag causes no union change -> version stays 2.
        let v2_same = mgr
            .prepropagate_on_allow("agent-v", "g1", ACTION_FS_READ, &r_pii, None, "t2", 3)
            .unwrap();
        assert_eq!(v2_same, 2);

        // Closing t1 changes active union -> version monotonically increments to 3 (never drops!).
        mgr.close_task("t1", 4).unwrap();
        let insp_after_close = mgr
            .inspect_decide("agent-v", "g1", ACTION_FS_READ, &r_pii, None, "t2", 5)
            .unwrap();
        assert_eq!(
            insp_after_close.taint_version, 3,
            "closing task must never decrease union version"
        );

        // Restart preserves monotonic union version.
        let rec_v = recover_from_log(&log, 6, RetentionConfig::default()).unwrap();
        let mgr_reopened = open_recovered_with(
            base_config(),
            rec_v.taint_state,
            batch.clone(),
            SecurityBenchOptions::default(),
        )
        .unwrap();
        let insp_reopened = mgr_reopened
            .inspect_decide("agent-v", "g1", ACTION_FS_READ, &r_pii, None, "t2", 6)
            .unwrap();
        assert_eq!(insp_reopened.taint_version, 3);

        // (1): Path-only move without inode cleans up stale source `ObjectKey::Path`
        // (1 before rename -> 1 after rename -> 0 after deleting destination!).
        let w_a = fs_write_ev("agent-v", "g1", "/work/src_no_ino", "write_content");
        mgr.prepropagate_on_allow("agent-v", "g1", ACTION_FS_WRITE, &w_a, None, "t2", 10)
            .unwrap();
        assert_eq!(mgr.read_locked().state.object_count(), 1);

        let mv_env = RequestEnvelope {
            move_id: Some("mv-no-ino".to_string()),
            move_src: Some("/work/src_no_ino".to_string()),
            move_dst: Some("/work/dst_no_ino".to_string()),
            ..Default::default()
        };
        let mv_req = fs_move_ev("agent-v", "g1", "/work/src_no_ino", KIND_REQUEST);
        mgr.prepropagate_on_allow(
            "agent-v",
            "g1",
            ACTION_FS_MOVE,
            &mv_req,
            Some(&mv_env),
            "t2",
            11,
        )
        .unwrap();
        let mv_resp = fs_move_ev("agent-v", "g1", "/work/dst_no_ino", KIND_RESPONSE);
        mgr.apply_on_record(
            "agent-v",
            ACTION_FS_MOVE,
            KIND_RESPONSE,
            &mv_resp,
            Some(&mv_env),
            "t2",
            12,
        )
        .unwrap();
        assert_eq!(
            mgr.read_locked().state.object_count(),
            1,
            "path-only rename must reclaim old source ObjectKey::Path"
        );
        let dst_snap = mgr.snapshot_fs_path_object("/work/dst_no_ino");
        let del_dst = fs_delete_ev("agent-v", "g1", "/work/dst_no_ino", KIND_RESPONSE);
        mgr.apply_on_record_with_delete(
            "agent-v",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del_dst,
            None,
            "t2",
            dst_snap.as_ref().map(|(k, v)| (k.as_str(), *v)),
            13,
        )
        .unwrap();
        assert_eq!(
            mgr.read_locked().state.object_count(),
            0,
            "deleting renamed destination leaves zero leaked objects"
        );

        // (2): No-op record skips cloning/serialization (`stage_apply_on_record` returns Ok(None)).
        let benign_http = http_ev(
            "agent-v",
            "g1",
            KIND_RESPONSE,
            "benign.example",
            443,
            "GET",
            "/",
        );
        assert!(
            mgr.stage_apply_on_record(
                "agent-v",
                ACTION_HTTP_REQUEST,
                KIND_RESPONSE,
                &benign_http,
                None,
                "t2",
                None,
                14,
            )
            .unwrap()
            .is_none()
        );

        // (3): Bounded `alerts` cap + safe reclamation of expired closed non-quarantined
        // task indices while keeping `closed_tasks` intact for  rejection.
        {
            let locked = mgr.write_locked();
            let mut staged = StagedTaintMut::from_state(&locked.state, &mgr.state_clone_count);
            for i in 0..(MAX_ALERTS_LEN + 50) {
                staged.push_alert(TaintAlert::legacy(format!("alert-{i}")));
            }
            staged.prune_bounded(200 * NANOS_PER_SEC, 60);
            assert_eq!(staged.state.alerts.len(), MAX_ALERTS_LEN);
            assert_eq!(staged.state.alerts[0].message, "alert-50");
            assert!(
                !staged.state.core.task_opened_ns.contains_key("t1"),
                "expired closed task_opened_ns should be reclaimed"
            );
            assert!(
                !staged
                    .state
                    .buckets
                    .iter()
                    .any(|b| b.principals.keys().any(|k| k.task_id == "t1")),
                "expired closed principal bucket should be reclaimed"
            );
            assert!(
                staged.state.core.closed_tasks.contains_key("t1"),
                "closed_tasks entry must be preserved to keep rejecting closed task"
            );
        }
    }

    #[test]
    fn propagate_a2a_explicit_input_task_id_preserves_full_task_set_and_meters_typed_channel_once()
    {
        let mut cfg = base_config();
        let mut ch = test_resource("status-2bit-r3", &["channel:status-2bit-r3"], &[]);
        ch.max_enum_size = Some(4);
        ch.max_bits = Some(2.0);
        cfg.registry.resources.push(ch);
        let (_log, _batch, mgr) = open_manager(cfg);
        let tasks = vec!["t1".to_string(), "t2".to_string()];

        // Taint `agent-a` across both active tasks with `secret:env` (conf) and `untrusted:web` (integ).
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_READ,
            &r_env,
            None,
            tasks.as_slice(),
            1,
        )
        .unwrap();
        let web_resp = http_ev(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_HTTP_REQUEST,
            KIND_RESPONSE,
            &web_resp,
            None,
            tasks.as_slice(),
            2,
        )
        .unwrap();

        // Send `agent:message` carrying EXPLICIT `input.task_id = "t1"` while active `task_ids = [t1, t2]`
        // over a 2-bit typed channel (`enum_size = 4` -> 2.0 bits).
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "msg-multi-ob",
            Some("status-2bit-r3"),
            None,
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg,
            Some(&RequestEnvelope {
                typed_channel: Some("status-2bit-r3".to_string()),
                typed_enum_size: Some(4),
                ..Default::default()
            }),
            tasks.as_slice(),
            3,
        )
        .unwrap();

        // Typed channel must be metered ONCE (2.0 bits <= 2.0) so `conf` is omitted, while
        // `untrusted:web` propagates to BOTH `t1` and `t2`.
        {
            let locked = mgr.read_locked();
            let used = locked
                .state
                .core
                .typed_channel_bits
                .get(&TypedChannelKey {
                    agent_id: "agent-a".to_string(),
                    epoch: 0,
                    channel: "status-2bit-r3".to_string(),
                })
                .copied()
                .unwrap_or(0.0);
            assert!(
                (used - 2.0).abs() < 1e-9,
                "typed channel must be metered exactly once (2.0 bits), got {used}"
            );
        }

        // Closing `t1` MUST leave `untrusted:web` intact on `agent-b` under `t2`!
        mgr.close_task("t1", 4).unwrap();
        let exfil_b = http_ev("agent-b", "g2", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let b_after_close = mgr
            .inspect_decide(
                "agent-b",
                "g2",
                ACTION_HTTP_REQUEST,
                &exfil_b,
                None,
                "t2",
                5,
            )
            .unwrap();
        assert!(
            b_after_close.principal_conf.is_empty(),
            "typed channel within 2.0-bit budget must omit conf"
        );
        assert!(
            b_after_close.principal_integ.contains("untrusted:web"),
            "closing t1 must not drop untrusted:web propagated to agent-b under t2"
        );

        // Explicit `input.task_id = "t3"` distinct from passed `task_ids = ["t2"]` merges into `[t2, t3]`.
        let msg_extra = message_ev(
            ("agent-a", "g1"),
            ("agent-c", "g3"),
            "t3",
            "m-r3-02b",
            None,
            None,
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg_extra,
            None,
            "t2",
            6,
        )
        .unwrap();
        mgr.close_task("t3", 7).unwrap();
        let exfil_c = http_ev("agent-c", "g3", KIND_REQUEST, "evil.com", 443, "POST", "/");
        let c_after = mgr
            .inspect_decide(
                "agent-c",
                "g3",
                ACTION_HTTP_REQUEST,
                &exfil_c,
                None,
                "t2",
                8,
            )
            .unwrap();
        assert!(c_after.principal_conf.contains("secret:env"));
        assert!(c_after.principal_integ.contains("untrusted:web"));
    }

    #[test]
    fn path_to_inode_migration_invalidates_stale_path_declassified_hash() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();

        // 1. Write `/work/migrate.txt` without `file_meta` -> creates `ObjectKey::Path`.
        let w_req = fs_write_ev("agent-a", "g1", "/work/migrate.txt", "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_req, None, "t1", 2)
            .unwrap();
        let sha_v1 = sha256_hex(b"redacted-path-v1");
        let w_resp = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-r305-1",
            &[("path", Value::String("/work/migrate.txt".to_string()))],
            None,
        );
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &w_resp,
            Some(&RequestEnvelope {
                file_content_sha256: Some(sha_v1.clone()),
                ..Default::default()
            }),
            "t1",
            3,
        )
        .unwrap();

        // 2. Digest-bind declassification on `ObjectKey::Path("/work/migrate.txt")`.
        let secret_env = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
        let clean = TaintLabel::empty();
        test_declassify(
            &mgr,
            "redactor-svc",
            Some("redactor-svc"),
            DeclassifyRequest {
                object_id: "/work/migrate.txt".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: sha_v1.clone(),
                from_label: secret_env,
                to_label: clean,
                requester: "agent-clean".to_string(),
                reason: "path declass".to_string(),
                release_approval: None,
                delegation_permit: None,
            },
            4,
        )
        .unwrap();

        let r_file = fs_read_ev("agent-r", "g2", "/work/migrate.txt", "read_content");
        let before_migrate = mgr
            .inspect_decide(
                "agent-r",
                "g2",
                ACTION_FS_READ,
                &r_file,
                Some(&RequestEnvelope {
                    file_content_sha256: Some(sha_v1.clone()),
                    ..Default::default()
                }),
                "t1",
                5,
            )
            .unwrap();
        assert_eq!(before_migrate.resource_conf, Some(BTreeSet::new()));

        // 3. Migrate `ObjectKey::Path` -> `ObjectKey::Inode` via write with `file_meta`.
        let ino = FileObjectMeta {
            dev: 7,
            inode: 707,
            r#gen: 1,
        };
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &w_req,
            Some(&RequestEnvelope {
                file_meta: Some(ino),
                ..Default::default()
            }),
            "t1",
            6,
        )
        .unwrap();
        {
            let locked = mgr.read_locked();
            assert!(
                !locked
                    .state
                    .contains_object(&ObjectKey::Path("/work/migrate.txt".to_string())),
                "old Path object must be migrated to Inode"
            );
            assert!(
                !locked
                    .state
                    .contains_declassified_hash(&ObjectKey::Path("/work/migrate.txt".to_string())),
                "stale Path declassified_hashes entry must be removed upon migration"
            );
            assert!(locked.state.contains_object(&ObjectKey::from(ino)));
        }

        // Reading with old `sha_v1` (with or without `file_meta`) MUST fall back to `secret:env`!
        for meta_opt in [None, Some(ino)] {
            let after_migrate = mgr
                .inspect_decide(
                    "agent-r",
                    "g2",
                    ACTION_FS_READ,
                    &r_file,
                    Some(&RequestEnvelope {
                        file_meta: meta_opt,
                        file_content_sha256: Some(sha_v1.clone()),
                        ..Default::default()
                    }),
                    "t1",
                    7,
                )
                .unwrap();
            assert!(
                after_migrate
                    .resource_conf
                    .as_ref()
                    .is_some_and(|c| c.contains("secret:env")),
                "old Path digest override must not apply after migration (meta={meta_opt:?})"
            );
        }

        // 4. Defense-in-depth: even if a legacy persisted snapshot left an orphan Path entry in
        // `declassified_hashes`, `lookup_fs_object_with_declass` must ignore it!
        {
            let mut locked = mgr.write_locked();
            let path_key = ObjectKey::Path("/work/migrate.txt".to_string());
            let idx = bucket_idx_object_key(&path_key);
            Arc::make_mut(&mut locked.state.buckets[idx])
                .declassified_hashes
                .insert(path_key, (sha_v1.clone(), TaintLabel::empty()));
        }
        let orphan_check = mgr
            .inspect_decide(
                "agent-r",
                "g2",
                ACTION_FS_READ,
                &r_file,
                Some(&RequestEnvelope {
                    file_meta: Some(ino),
                    file_content_sha256: Some(sha_v1),
                    ..Default::default()
                }),
                "t1",
                8,
            )
            .unwrap();
        assert!(
            orphan_check
                .resource_conf
                .as_ref()
                .is_some_and(|c| c.contains("secret:env")),
            "orphan migrated Path key in declassified_hashes must never match"
        );
    }

    #[test]
    fn no_inode_move_delayed_record_preserves_newly_written_source_object() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();
        let r_pii = fs_read_ev("agent-b", "g1", "/work/pii.csv", "read_content");
        mgr.prepropagate_on_allow("agent-b", "g1", ACTION_FS_READ, &r_pii, None, "t1", 2)
            .unwrap();

        // 1. Write `/work/src_race` without inode (`ObjectKey::Path`, version v1).
        let w_src_a = fs_write_ev("agent-a", "g1", "/work/src_race", "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_src_a, None, "t1", 3)
            .unwrap();
        let v1 = mgr
            .snapshot_fs_path_object("/work/src_race")
            .expect("initial source object")
            .1;

        // 2. Admit path-only rename `/work/src_race` -> `/work/dst_race` (`src_version == Some(v1)`).
        let mv_env = RequestEnvelope {
            move_id: Some("mv-r306".to_string()),
            move_src: Some("/work/src_race".to_string()),
            move_dst: Some("/work/dst_race".to_string()),
            ..Default::default()
        };
        let mv_req = fs_move_ev("agent-a", "g1", "/work/src_race", KIND_REQUEST);
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_MOVE,
            &mv_req,
            Some(&mv_env),
            "t1",
            4,
        )
        .unwrap();
        assert_eq!(
            mgr.read_locked()
                .state
                .core
                .pending_moves
                .get("mv-r306")
                .and_then(|pm| pm.src_version),
            Some(v1)
        );

        // 3. Before the rename record arrives, a new write hits `/work/src_race` (same or new label),
        // advancing `/work/src_race` to a strictly newer monotonic global version `v_new > v1`.
        let w_src_b = fs_write_ev("agent-b", "g1", "/work/src_race", "write_content");
        mgr.prepropagate_on_allow("agent-b", "g1", ACTION_FS_WRITE, &w_src_b, None, "t1", 5)
            .unwrap();
        let v_new = mgr
            .snapshot_fs_path_object("/work/src_race")
            .expect("overwritten source object")
            .1;
        assert!(v_new > v1, "new write must advance global version");

        // 4. Delayed `fs:move::record` arrives: must preserve `/work/src_race` (v_new) and keep
        // `/work/dst_race` tainted with the moved file's label!
        let mv_resp = fs_move_ev("agent-a", "g1", "/work/dst_race", KIND_RESPONSE);
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_MOVE,
            KIND_RESPONSE,
            &mv_resp,
            Some(&mv_env),
            "t1",
            6,
        )
        .unwrap();

        let src_after = mgr.snapshot_fs_path_object("/work/src_race");
        assert_eq!(
            src_after.map(|(_, v)| v),
            Some(v_new),
            "delayed no-inode move record must never clear newly written source object"
        );
        let r_src = fs_read_ev("agent-r", "g2", "/work/src_race", "read_content");
        let src_insp = mgr
            .inspect_decide("agent-r", "g2", ACTION_FS_READ, &r_src, None, "t1", 7)
            .unwrap();
        assert!(
            src_insp
                .resource_conf
                .as_ref()
                .is_some_and(|c| c.contains("secret:pii:customer")),
            "newly written source object must retain its full taint label"
        );
        let r_dst = fs_read_ev("agent-r2", "g2", "/work/dst_race", "read_content");
        let dst_insp = mgr
            .inspect_decide("agent-r2", "g2", ACTION_FS_READ, &r_dst, None, "t1", 8)
            .unwrap();
        assert!(
            dst_insp
                .resource_conf
                .as_ref()
                .is_some_and(|c| c.contains("secret:env")),
            "rename destination must retain moved object taint"
        );
    }

    #[test]
    fn state_summary_caps_dynamic_spread_alert_to_max_alerts_len() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 1)
            .unwrap();

        {
            let mut locked = mgr.write_locked();
            let alerts = Arc::make_mut(&mut locked.state.alerts);
            alerts.clear();
            for i in 0..MAX_ALERTS_LEN {
                alerts.push_back(TaintAlert::legacy(format!("persisted-alert-{i}")));
            }
            assert_eq!(alerts.len(), MAX_ALERTS_LEN);
        }

        let summary = mgr.state_summary();
        assert_eq!(
            summary.alerts.len(),
            MAX_ALERTS_LEN,
            "state_summary must enforce MAX_ALERTS_LEN after appending dynamic spread alert"
        );
        assert_eq!(summary.alerts[0], "persisted-alert-1");
        assert!(
            summary
                .alerts
                .last()
                .is_some_and(|a| a.starts_with("taint_spread ")),
            "newest dynamic spread alert must be preserved at tail"
        );
    }

    #[test]
    fn non_default_task_zero_clone_fast_path_on_unchanged_reads_and_records() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        let web_req = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "untrusted.example",
            443,
            "GET",
            "/",
        );
        let web_resp = http_ev(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            "untrusted.example",
            443,
            "GET",
            "/",
        );

        // Prime non-default task `t-fast` so task is open and principal holds `secret:env` + `untrusted:web`.
        let v1 = mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t-fast", 1)
            .unwrap();
        let v2 = mgr
            .prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &web_req,
                None,
                "t-fast",
                2,
            )
            .unwrap();
        assert_eq!(v1, 1);
        assert_eq!(v2, 2);

        let clones_before = mgr.state_clone_count.load(Ordering::Relaxed);

        // Repeating the same `fs:read`, `http:request` allow, and `http:request::response` record
        // on non-default task `t-fast` MUST hit zero-clone fast path and return Ok((v2, None)) / Ok(None)!
        let (ver_read, staged_read) = mgr
            .stage_prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t-fast", 3)
            .unwrap();
        assert_eq!(ver_read, v2);
        assert!(
            staged_read.is_none(),
            "repeated read of already-held source on non-default task must return Ok((_, None))"
        );

        let (ver_http, staged_http) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &web_req,
                None,
                "t-fast",
                4,
            )
            .unwrap();
        assert_eq!(ver_http, v2);
        assert!(staged_http.is_none());

        let staged_rec = mgr
            .stage_apply_on_record(
                "agent-a",
                ACTION_HTTP_REQUEST,
                KIND_RESPONSE,
                &web_resp,
                None,
                "t-fast",
                None,
                5,
            )
            .unwrap();
        assert!(staged_rec.is_none());

        assert_eq!(
            mgr.state_clone_count.load(Ordering::Relaxed),
            clones_before,
            "zero-clone fast path must skip state.clone() completely"
        );

        // Reading a NEW sensitive source (`pii.csv`) still mutates state and returns `Some(commit)`.
        let r_pii = fs_read_ev("agent-a", "g1", "/work/pii.csv", "read_content");
        let (ver_new, staged_new) = mgr
            .stage_prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_pii, None, "t-fast", 6)
            .unwrap();
        assert_eq!(ver_new, v2 + 1);
        assert!(staged_new.is_some());
        assert_eq!(
            mgr.state_clone_count.load(Ordering::Relaxed),
            clones_before + 1
        );
    }

    #[test]
    fn sharded_64_buckets_restart_fail_closed_monolithic_parity_and_1k_write_amp() {
        // 1. Cross-restart recovery of 64-bucket sharded layout across all ObjectKey variants.
        let (log, batch) = ephemeral_log();
        let mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            batch.clone(),
            SecurityBenchOptions::default(),
        )
        .expect("open sharded manager");

        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();

        let w_path = fs_write_ev("agent-a", "g1", "/work/path_only.txt", "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_path, None, "t1", 11)
            .unwrap();

        let inode_meta = FileObjectMeta::new(7, 42, 0);
        let w_inode = fs_write_ev("agent-a", "g1", "/work/inoded.txt", "write_content");
        let env_inode = RequestEnvelope {
            file_meta: Some(inode_meta),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &w_inode,
            Some(&env_inode),
            "t1",
            12,
        )
        .unwrap();

        let sh_ev = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-sh-mount",
            &[
                ("command", Value::String("touch /mnt/shared/x".to_string())),
                ("program", Value::String("touch".to_string())),
                ("arg_count", Value::Int(1)),
                ("cwd", Value::String("/mnt/shared".to_string())),
            ],
            None,
        );
        let env_mount = RequestEnvelope {
            writable_mounts: Some(vec!["/mnt/shared".to_string()]),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_SHELL_SPAWN,
            &sh_ev,
            Some(&env_mount),
            "t1",
            13,
        )
        .unwrap();

        let ext_put = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "s3.internal",
            443,
            "PUT",
            "/shared/report.txt",
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_HTTP_REQUEST,
            &ext_put,
            None,
            "t1",
            14,
        )
        .unwrap();

        let msg_sha = sha256_hex(b"secret-payload");
        let msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t1",
            "msg-sharded-1",
            None,
            Some(&msg_sha),
        );
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_AGENT_MESSAGE, &msg, None, "t1", 15)
            .unwrap();

        let file_sha = sha256_hex(b"redacted-file-body");
        let approval = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "/work/path_only.txt".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: file_sha.clone(),
                    to_label: TaintLabel::empty(),
                    requester: None,
                    ttl_secs: 120,
                },
                16,
            )
            .unwrap();
        test_declassify(
            &mgr,
            "human-approver",
            None,
            DeclassifyRequest {
                object_id: "/work/path_only.txt".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: file_sha,
                from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
                to_label: TaintLabel::empty(),
                requester: "agent-clean".to_string(),
                reason: "approved".to_string(),
                release_approval: Some(approval.release_approval),
                delegation_permit: None,
            },
            17,
        )
        .unwrap();

        assert!(
            log.get_meta(META_TAINT_STATE).unwrap().is_none(),
            "sharded mode must not write legacy monolithic key"
        );
        assert!(log.get_meta(META_TAINT_CORE).unwrap().is_some());
        assert!(mgr.persisted_bytes() > 0);

        let recovered = recover_from_log(&log, 20, RetentionConfig::default()).unwrap();
        assert!(!recovered.taint_state.buckets.is_empty());
        let batch2 = Arc::new(BatchLog::start(log.clone(), &recovered, 16).unwrap());
        let mgr_reopened = open_recovered_with(
            base_config(),
            recovered.taint_state.clone(),
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .expect("reopen sharded taint manager");

        assert_eq!(mgr_reopened.state_summary(), mgr.state_summary());
        {
            let locked = mgr_reopened.read_locked();
            assert!(
                locked
                    .state
                    .contains_object(&ObjectKey::Path("/work/path_only.txt".to_string()))
            );
            assert!(locked.state.contains_object(&ObjectKey::Inode {
                dev: 7,
                inode: 42,
                r#gen: 0,
            }));
            assert_eq!(
                locked.state.get_path_index("/work/inoded.txt"),
                Some(&ObjectKey::Inode {
                    dev: 7,
                    inode: 42,
                    r#gen: 0,
                })
            );
            assert!(
                locked
                    .state
                    .contains_object(&ObjectKey::Mount("/mnt/shared".to_string()))
            );
            assert!(locked.state.contains_object(&ObjectKey::External {
                host: "s3.internal".to_string(),
                path: "/shared/report.txt".to_string(),
            }));
            assert!(
                locked
                    .state
                    .contains_object(&ObjectKey::Message(msg_sha.clone()))
            );
            assert_eq!(
                locked.state.get_object_index("msg-sharded-1"),
                Some(&ObjectKey::Message(msg_sha.clone()))
            );
            assert!(
                locked
                    .state
                    .get_declassified_hash(&ObjectKey::Path("/work/path_only.txt".to_string()))
                    .is_some()
            );
        }

        // 2. Fail-closed checks for every corruption/orphan/misplacement scenario.
        let (first_idx, _) = recovered.taint_state.buckets[0];
        let mut corrupt_bucket = recovered.taint_state.clone();
        corrupt_bucket.buckets[0].1 = b"{broken-bucket".to_vec();
        let err = open_recovered_with(
            base_config(),
            corrupt_bucket,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("corrupt bucket must fail closed");
        assert!(err.contains("corrupt persisted taint state"), "err={err}");

        let wrong_key = ObjectKey::Path("/work/misplaced.txt".to_string());
        let expected_idx = bucket_idx_object_key(&wrong_key);
        let wrong_idx = (expected_idx + 1) % TAINT_BUCKET_COUNT;
        let mut wrong_bucket = TaintObjectBucket::default();
        wrong_bucket.objects.insert(
            wrong_key,
            ObjectRecord {
                label: TaintLabel::empty(),
                version: 1,
                updated_ns: 1,
                provenance: BTreeSet::new(),
                content_sha256: None,
                explicitly_declassified: false,
                pre_send_source_label: None,
            },
        );
        let wrong_bytes = serialize_bucket(&wrong_bucket).unwrap();
        let misplaced_rec = RecoveredTaintState {
            legacy_state: None,
            core: recovered.taint_state.core.clone(),
            buckets: vec![(wrong_idx, wrong_bytes)],
            ..Default::default()
        };
        let err = open_recovered_with(
            base_config(),
            misplaced_rec,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("misplaced key in wrong bucket must fail closed");
        assert!(err.contains("misplaced"), "err={err}");

        let mut corrupt_core = recovered.taint_state.clone();
        corrupt_core.core = Some(b"{broken-core".to_vec());
        assert!(
            open_recovered_with(
                base_config(),
                corrupt_core,
                batch2.clone(),
                SecurityBenchOptions::default(),
            )
            .is_err()
        );

        let orphan_bucket = RecoveredTaintState {
            legacy_state: None,
            core: None,
            buckets: vec![(first_idx, recovered.taint_state.buckets[0].1.clone())],
            ..Default::default()
        };
        assert!(
            open_recovered_with(
                base_config(),
                orphan_bucket,
                batch2.clone(),
                SecurityBenchOptions::default(),
            )
            .is_err()
        );

        let mut corrupt_legacy = recovered.taint_state.clone();
        corrupt_legacy.legacy_state = Some(b"{corrupt-legacy".to_vec());
        assert!(
            open_recovered_with(
                base_config(),
                corrupt_legacy,
                batch2,
                SecurityBenchOptions::default(),
            )
            .is_err()
        );

        // 3. Monolithic contrast mode (`monolithic_taint_meta = true`) parity.
        let mono_opts = SecurityBenchOptions {
            monolithic_taint_meta: true,
            ..SecurityBenchOptions::default()
        };
        let (mono_log, mono_batch) = ephemeral_log();
        let mono_mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            mono_batch,
            mono_opts,
        )
        .unwrap();
        mono_mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        mono_mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_path, None, "t1", 11)
            .unwrap();
        assert!(mono_log.get_meta(META_TAINT_STATE).unwrap().is_some());
        assert!(mono_log.get_meta(META_TAINT_CORE).unwrap().is_none());

        let mono_rec = recover_from_log(&mono_log, 20, RetentionConfig::default()).unwrap();
        let mono_batch2 = Arc::new(BatchLog::start(mono_log, &mono_rec, 16).unwrap());
        let mono_reopened =
            open_recovered_with(base_config(), mono_rec.taint_state, mono_batch2, mono_opts)
                .unwrap();
        let exfil_ev = http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "evil.example",
            443,
            "POST",
            "/leak",
        );
        assert!(
            mono_reopened
                .inspect_decide(
                    "agent-a",
                    "g1",
                    ACTION_HTTP_REQUEST,
                    &exfil_ev,
                    None,
                    "t1",
                    25,
                )
                .unwrap()
                .principal_conf
                .contains("secret:env")
        );
        assert!(
            mgr_reopened
                .inspect_decide(
                    "agent-a",
                    "g1",
                    ACTION_HTTP_REQUEST,
                    &exfil_ev,
                    None,
                    "t1",
                    25,
                )
                .unwrap()
                .principal_conf
                .contains("secret:env")
        );

        // 4. Write-amplification comparison at N = 1,000 objects: sharded << monolithic (>= 20x).
        let mut seed_state = TaintPersistedState::default();
        let secret_label = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
        seed_state.principals.insert(
            PrincipalKey {
                agent_id: "agent-a".to_string(),
                task_id: "t1".to_string(),
                epoch: 0,
            },
            VersionedLabel {
                label: secret_label.clone(),
                version: 1,
                updated_ns: 1,
            },
        );
        seed_state
            .principal_union_versions
            .insert(("agent-a".to_string(), 0), 1);
        seed_state.task_opened_ns.insert("t1".to_string(), 1);
        for i in 0..1_000_u64 {
            let path = format!("/work/bulk/object_{i:04}.txt");
            seed_state.objects.insert(
                ObjectKey::Path(path),
                ObjectRecord {
                    label: secret_label.clone(),
                    version: i + 1,
                    updated_ns: 1,
                    provenance: BTreeSet::from(["agent-a".to_string()]),
                    content_sha256: None,
                    explicitly_declassified: false,
                    pre_send_source_label: None,
                },
            );
        }
        seed_state.next_object_version = 1_000;
        let legacy_seed_bytes = serialize_state(&seed_state).unwrap();

        let mut bulk_cfg = base_config();
        bulk_cfg.controls.max_objects = 2_000;

        let (_sl, s_batch) = ephemeral_log();
        let sharded_bulk = open_recovered_with(
            bulk_cfg.clone(),
            RecoveredTaintState {
                legacy_state: Some(legacy_seed_bytes.clone()),
                ..Default::default()
            },
            s_batch,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        let prime_w = fs_write_ev("agent-a", "g1", "/work/bulk/prime.txt", "write_content");
        sharded_bulk
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &prime_w, None, "t1", 2)
            .unwrap();

        let (_ml, m_batch) = ephemeral_log();
        let mono_bulk = open_recovered_with(
            bulk_cfg,
            RecoveredTaintState {
                legacy_state: Some(legacy_seed_bytes),
                ..Default::default()
            },
            m_batch,
            mono_opts,
        )
        .unwrap();
        mono_bulk
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &prime_w, None, "t1", 2)
            .unwrap();

        let single_w = fs_write_ev(
            "agent-a",
            "g1",
            "/work/bulk/single_new.txt",
            "write_content",
        );
        let (_, mut sharded_staged) = sharded_bulk
            .stage_prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &single_w, None, "t1", 3)
            .unwrap();
        let sharded_entries = sharded_staged
            .as_mut()
            .expect("new write mutates taint")
            .take_meta_entries();
        assert!(
            sharded_entries.len() <= 2,
            "single object write must touch at most core + 1 dirty bucket, got {}",
            sharded_entries.len()
        );
        let sharded_bytes: usize = sharded_entries.iter().map(|(_, v)| v.len()).sum();

        let (_, mut mono_staged) = mono_bulk
            .stage_prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &single_w, None, "t1", 3)
            .unwrap();
        let mono_entries = mono_staged
            .as_mut()
            .expect("new write mutates monolithic taint")
            .take_meta_entries();
        assert_eq!(mono_entries.len(), 1);
        let mono_bytes: usize = mono_entries.iter().map(|(_, v)| v.len()).sum();

        assert!(
            mono_bytes >= sharded_bytes.saturating_mul(20),
            "at N=1000 objects, sharded dirty write ({sharded_bytes} B) must be >= 20x smaller than monolithic ({mono_bytes} B)"
        );
    }

    #[test]
    fn clean_a2a_message_and_handoff_zero_clone_fast_path() {
        let (_log, _batch, mgr) = open_manager(base_config());

        // 1. Clean agent:message and agent:handoff on default task -> zero clones, zero writes.
        let clean_msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            DEFAULT_TASK_ID,
            "m-clean-1",
            None,
            None,
        );
        let clean_ho = handoff_ev(
            "agent-a",
            "g1",
            "agent-b",
            "g2",
            DEFAULT_TASK_ID,
            "h-clean-1",
            None,
        );
        let clones_before = mgr.clone_count();
        let (_, staged_m) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &clean_msg,
                None,
                DEFAULT_TASK_ID,
                1,
            )
            .unwrap();
        let (_, staged_h) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_HANDOFF,
                &clean_ho,
                None,
                DEFAULT_TASK_ID,
                2,
            )
            .unwrap();
        assert!(staged_m.is_none());
        assert!(staged_h.is_none());
        assert_eq!(
            mgr.clone_count(),
            clones_before,
            "clean default-task A2A must not clone state"
        );

        // 2. Non-default task where recipient already covers sender's label -> zero clones, zero writes.
        let r_env_a = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        let r_env_b = fs_read_ev("agent-b", "g2", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env_a, None, "t-a2a", 3)
            .unwrap();
        mgr.prepropagate_on_allow("agent-b", "g2", ACTION_FS_READ, &r_env_b, None, "t-a2a", 4)
            .unwrap();

        let clones_before_repeat = mgr.clone_count();
        let repeat_msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t-a2a",
            "m-repeat",
            None,
            None,
        );
        let repeat_ho = handoff_ev("agent-a", "g1", "agent-b", "g2", "t-a2a", "h-repeat", None);
        let (_, s_rm) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &repeat_msg,
                None,
                "t-a2a",
                5,
            )
            .unwrap();
        let (_, s_rh) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_HANDOFF,
                &repeat_ho,
                None,
                "t-a2a",
                6,
            )
            .unwrap();
        assert!(s_rm.is_none());
        assert!(s_rh.is_none());
        assert_eq!(
            mgr.clone_count(),
            clones_before_repeat,
            "already-covered A2A on primed non-default task must hit zero-clone fast path"
        );

        // 3. Tainted -> clean recipient, typed channel bit metering, and hashed message still mutate.
        let taint_to_c = message_ev(
            ("agent-a", "g1"),
            ("agent-c", "g2"),
            "t-a2a",
            "m-taint-c",
            None,
            None,
        );
        let (_, s_tc) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &taint_to_c,
                None,
                "t-a2a",
                7,
            )
            .unwrap();
        assert!(s_tc.is_some());

        let typed_msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t-a2a",
            "m-typed",
            Some("task-status"),
            None,
        );
        let typed_env = RequestEnvelope {
            typed_channel: Some("task-status".to_string()),
            typed_enum_size: Some(4),
            ..Default::default()
        };
        let (_, s_typed) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &typed_msg,
                Some(&typed_env),
                "t-a2a",
                8,
            )
            .unwrap();
        assert!(s_typed.is_some());

        let sha = sha256_hex(b"msg-body");
        let hashed_msg = message_ev(
            ("agent-a", "g1"),
            ("agent-b", "g2"),
            "t-a2a",
            "m-hashed",
            None,
            Some(&sha),
        );
        let (_, s_hashed) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_AGENT_MESSAGE,
                &hashed_msg,
                None,
                "t-a2a",
                9,
            )
            .unwrap();
        assert!(s_hashed.is_some());
    }

    #[test]
    fn sharded_monolithic_guard_nonempty_mask_and_cross_bucket_path_index() {
        let mono_opts = SecurityBenchOptions {
            monolithic_taint_meta: true,
            ..SecurityBenchOptions::default()
        };

        // 1. Sharded DB records exact `nonempty_buckets` mask and rejects monolithic reopen.
        let (log, batch) = ephemeral_log();
        let mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            batch,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        let meta = FileObjectMeta::new(7, 77, 1);
        let env_meta = RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        };
        let w_inode = fs_write_ev("agent-a", "g1", "/work/linked.txt", "write_content");
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_FS_WRITE,
            &w_inode,
            Some(&env_meta),
            "t1",
            11,
        )
        .unwrap();

        let rec = recover_from_log(&log, 20, RetentionConfig::default()).unwrap();
        let batch2 = Arc::new(BatchLog::start(log.clone(), &rec, 16).unwrap());
        let core_decoded = deserialize_core(rec.taint_state.core.as_ref().unwrap()).unwrap();
        let agent_bucket_bit = 1u64 << bucket_idx_str("agent-a");
        let expected_mask = agent_bucket_bit
            | (1u64 << bucket_idx_str("/work/linked.txt"))
            | (1u64 << bucket_idx_object_key(&ObjectKey::from(meta)));
        assert_eq!(core_decoded.nonempty_buckets, expected_mask);

        // Hardening: opening sharded DB in monolithic mode fails closed.
        let err_mono = open_recovered_with(
            base_config(),
            rec.taint_state.clone(),
            batch2.clone(),
            mono_opts,
        )
        .err()
        .expect("sharded DB must refuse monolithic_taint_meta mode");
        assert!(
            err_mono.contains("cannot open sharded taint database in monolithic_taint_meta mode"),
            "err={err_mono}"
        );

        // Hardening-02a: deleting a non-empty bucket fails closed.
        let mut missing_bucket = rec.taint_state.clone();
        missing_bucket.buckets.pop();
        let err_missing = open_recovered_with(
            base_config(),
            missing_bucket,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("missing non-empty bucket must fail closed");
        assert!(
            err_missing.contains("missing non-empty taint bucket"),
            "err={err_missing}"
        );

        // Hardening-02b: empty payload for a bucket marked non-empty in mask fails closed.
        let mut emptied_bucket = rec.taint_state.clone();
        emptied_bucket.buckets[0].1 = serialize_bucket(&TaintObjectBucket::default()).unwrap();
        let err_empty = open_recovered_with(
            base_config(),
            emptied_bucket,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("empty bucket for non-empty mask bit must fail closed");
        assert!(
            err_empty.contains("missing non-empty taint bucket"),
            "err={err_empty}"
        );

        // Hardening-02c: unexpected non-empty bucket not set in `nonempty_buckets` fails closed.
        let mut extra_core = core_decoded.clone();
        let extra_path = "/work/unexpected_bucket_obj.txt".to_string();
        let extra_idx = bucket_idx_str(&extra_path);
        extra_core.nonempty_buckets &= !(1u64 << extra_idx);
        let mut extra_bucket = TaintObjectBucket::default();
        extra_bucket.objects.insert(
            ObjectKey::Path(extra_path),
            ObjectRecord {
                label: TaintLabel::empty(),
                version: 99,
                updated_ns: 12,
                provenance: BTreeSet::new(),
                content_sha256: None,
                explicitly_declassified: false,
                pre_send_source_label: None,
            },
        );
        let mut unexpected_rec = rec.taint_state.clone();
        unexpected_rec.core = Some(serialize_core(&extra_core).unwrap());
        unexpected_rec.buckets.retain(|(i, _)| *i != extra_idx);
        unexpected_rec
            .buckets
            .push((extra_idx, serialize_bucket(&extra_bucket).unwrap()));
        let err_unexpected = open_recovered_with(
            base_config(),
            unexpected_rec,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("unexpected non-empty bucket must fail closed");
        assert!(
            err_unexpected.contains("unexpected non-empty taint bucket"),
            "err={err_unexpected}"
        );

        // Hardening-02d: dangling cross-bucket `path_index` fails closed even when masks match.
        let dangling_path = "/work/dangling.txt".to_string();
        let dangling_idx = bucket_idx_str(&dangling_path);
        let missing_inode = ObjectKey::Inode {
            dev: 99,
            inode: 999,
            r#gen: 1,
        };
        let dangling_core = TaintCoreState {
            nonempty_buckets: 1u64 << dangling_idx,
            ..Default::default()
        };
        let mut dangling_bucket = TaintObjectBucket::default();
        dangling_bucket
            .path_index
            .insert(dangling_path, missing_inode);
        let dangling_rec = RecoveredTaintState {
            legacy_state: None,
            core: Some(serialize_core(&dangling_core).unwrap()),
            buckets: vec![(dangling_idx, serialize_bucket(&dangling_bucket).unwrap())],
            ..Default::default()
        };
        let err_dangling = open_recovered_with(
            base_config(),
            dangling_rec,
            batch2.clone(),
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("dangling path_index must fail closed");
        assert!(
            err_dangling.contains("dangling path_index"),
            "err={err_dangling}"
        );

        // Hardening-02e: deleting the last object in a bucket clears its bit in `nonempty_buckets`
        // atomically and reopens cleanly.
        let del_ev = fs_delete_ev("agent-a", "g1", "/work/linked.txt", KIND_RESPONSE);
        let del_env = RequestEnvelope {
            file_meta: Some(meta),
            nlink_after_delete: Some(0),
            ..Default::default()
        };
        mgr.apply_on_record(
            "agent-a",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del_ev,
            Some(&del_env),
            "t1",
            15,
        )
        .unwrap();
        let rec_after_del = recover_from_log(&log, 25, RetentionConfig::default()).unwrap();
        let core_after_del =
            deserialize_core(rec_after_del.taint_state.core.as_ref().unwrap()).unwrap();
        assert_eq!(core_after_del.nonempty_buckets, agent_bucket_bit);
        let batch3 = Arc::new(BatchLog::start(log, &rec_after_del, 16).unwrap());
        open_recovered_with(
            base_config(),
            rec_after_del.taint_state,
            batch3,
            SecurityBenchOptions::default(),
        )
        .expect("reopen after bucket emptied must succeed");

        // Hardening-01b: legacy monolithic -> sharded migration writes core + all non-empty buckets
        // with exact `nonempty_buckets` and preserves all principals and objects on next restart.
        let (leg_log, leg_batch) = ephemeral_log();
        let leg_mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            leg_batch,
            mono_opts,
        )
        .unwrap();
        leg_mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        let w_legacy = fs_write_ev("agent-a", "g1", "/work/from_legacy.txt", "write_content");
        leg_mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_legacy, None, "t1", 11)
            .unwrap();
        assert!(leg_log.get_meta(META_TAINT_STATE).unwrap().is_some());
        assert!(leg_log.get_meta(META_TAINT_CORE).unwrap().is_none());

        let leg_rec = recover_from_log(&leg_log, 20, RetentionConfig::default()).unwrap();
        let mig_batch = Arc::new(BatchLog::start(leg_log.clone(), &leg_rec, 16).unwrap());
        let mig_mgr = open_recovered_with(
            base_config(),
            leg_rec.taint_state,
            mig_batch,
            SecurityBenchOptions::default(),
        )
        .expect("migrate legacy monolithic DB to sharded");
        let w_after = fs_write_ev("agent-a", "g1", "/work/after_mig.txt", "write_content");
        mig_mgr
            .prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_after, None, "t1", 21)
            .unwrap();
        assert!(leg_log.get_meta(META_TAINT_CORE).unwrap().is_some());

        let mig_rec = recover_from_log(&leg_log, 30, RetentionConfig::default()).unwrap();
        let mig_batch2 = Arc::new(BatchLog::start(leg_log, &mig_rec, 16).unwrap());
        let reopened_mig = open_recovered_with(
            base_config(),
            mig_rec.taint_state,
            mig_batch2,
            SecurityBenchOptions::default(),
        )
        .expect("reopen migrated sharded DB");
        assert_eq!(reopened_mig.state_summary(), mig_mgr.state_summary());
        assert!(
            reopened_mig
                .read_locked()
                .state
                .contains_object(&ObjectKey::Path("/work/from_legacy.txt".to_string()))
        );
        assert!(
            reopened_mig
                .read_locked()
                .state
                .contains_object(&ObjectKey::Path("/work/after_mig.txt".to_string()))
        );
    }

    #[test]
    fn legacy_dangling_path_index_and_missing_nonempty_buckets_fail_closed() {
        let (_log, batch) = ephemeral_log();
        let mut legacy = TaintPersistedState::default();
        legacy
            .path_index
            .insert("/a".to_string(), ObjectKey::Path("/b".to_string()));
        let legacy_bytes = serialize_state(&legacy).unwrap();

        for monolithic in [false, true] {
            let err = open_recovered_with(
                base_config(),
                RecoveredTaintState {
                    legacy_state: Some(legacy_bytes.clone()),
                    ..Default::default()
                },
                batch.clone(),
                SecurityBenchOptions {
                    monolithic_taint_meta: monolithic,
                    ..SecurityBenchOptions::default()
                },
            )
            .err()
            .expect("legacy dangling path_index must fail closed");
            assert!(
                err.contains("dangling path_index"),
                "monolithic={monolithic}, err={err}"
            );
        }

        // Missing `nonempty_buckets` field in `dbox.taint.core` must fail closed.
        let missing_mask_json = br#"{"v":1,"state":{"bucket_count":64}}"#.to_vec();
        let err_core = open_recovered_with(
            base_config(),
            RecoveredTaintState {
                core: Some(missing_mask_json),
                ..Default::default()
            },
            batch,
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("core missing nonempty_buckets must fail closed");
        assert!(
            err_core.contains("nonempty_buckets"),
            "expected missing field error for nonempty_buckets, got: {err_core}"
        );
    }

    #[test]
    fn taint_state_bytes_excludes_emptied_buckets_hot_and_cold() {
        let (log, batch) = ephemeral_log();
        let mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            batch,
            SecurityBenchOptions::default(),
        )
        .unwrap();

        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        let agent_idx = bucket_idx_str("agent-a");
        let ephemeral_path = if bucket_idx_str("/work/ephemeral.txt") != agent_idx {
            "/work/ephemeral.txt"
        } else {
            "/work/ephemeral_alt.txt"
        };
        let idx = bucket_idx_str(ephemeral_path);
        assert_ne!(idx, agent_idx);
        let w_file = fs_write_ev("agent-a", "g1", ephemeral_path, "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_file, None, "t1", 11)
            .unwrap();
        let core_with_obj = log.get_meta(META_TAINT_CORE).unwrap().unwrap().len() as u64;
        let seq_bytes = log.get_meta(META_TAINT_SEQ).unwrap().unwrap().len() as u64;
        assert_eq!(seq_bytes, 8);
        let agent_bucket_len = log
            .get_meta(&taint_bucket_key(agent_idx))
            .unwrap()
            .unwrap()
            .len() as u64;
        let bucket_with_obj = log.get_meta(&taint_bucket_key(idx)).unwrap().unwrap().len() as u64;
        assert_eq!(
            mgr.persisted_bytes(),
            core_with_obj + seq_bytes + agent_bucket_len + bucket_with_obj
        );
        let written_before_del = mgr.written_bytes_total();

        let del_ev = fs_delete_ev("agent-a", "g1", ephemeral_path, KIND_RESPONSE);
        let expected_del = mgr.snapshot_fs_path_object(ephemeral_path);
        let expected_ref = expected_del.as_ref().map(|(k, v)| (k.as_str(), *v));
        let mut staged = mgr
            .stage_apply_on_record(
                "agent-a",
                ACTION_FS_DELETE,
                KIND_RESPONSE,
                &del_ev,
                None,
                "t1",
                expected_ref,
                12,
            )
            .unwrap()
            .expect("delete must stage taint commit");
        let entries = staged.take_meta_entries();
        mgr.log.set_meta_batch(entries).unwrap();
        mgr.commit_staged_taint(staged);

        let core_after_del_bytes = log.get_meta(META_TAINT_CORE).unwrap().unwrap();
        let core_after_del = deserialize_core(&core_after_del_bytes).unwrap();
        assert_eq!(core_after_del.nonempty_buckets, 1u64 << agent_idx);
        let core_after_del_len = core_after_del_bytes.len() as u64;
        let empty_bucket_len = log.get_meta(&taint_bucket_key(idx)).unwrap().unwrap().len() as u64;
        assert!(empty_bucket_len > 0);
        let expected_after_del = core_after_del_len + seq_bytes + agent_bucket_len;

        // Hot active persisted state excludes the emptied object bucket.
        assert_eq!(mgr.persisted_bytes(), expected_after_del);
        assert_ne!(mgr.persisted_bytes(), expected_after_del + empty_bucket_len);
        // Cumulative written bytes still count both core and empty-bucket writes.
        assert_eq!(
            mgr.written_bytes_total(),
            written_before_del + core_after_del_len + empty_bucket_len
        );

        // Cold restart matches hot active persisted state.
        let rec = recover_from_log(&log, 20, RetentionConfig::default()).unwrap();
        let batch2 = Arc::new(BatchLog::start(log, &rec, 16).unwrap());
        let reopened = open_recovered_with(
            base_config(),
            rec.taint_state,
            batch2,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        assert_eq!(reopened.persisted_bytes(), expected_after_del);
    }

    #[test]
    fn declassified_message_hash_only_applies_to_a2a_not_http_or_mcp() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let env_ev = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &env_ev, None, "t1", 10)
            .unwrap();

        let msg_sha = sha256_hex(b"public-summary");
        let appr = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "msg-f09".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: msg_sha.clone(),
                    to_label: TaintLabel::empty(),
                    requester: Some("agent-a".to_string()),
                    ttl_secs: 60,
                },
                11,
            )
            .unwrap();
        test_declassify(
            &mgr,
            "admin",
            None,
            DeclassifyRequest {
                object_id: "msg-f09".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: msg_sha.clone(),
                from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                to_label: TaintLabel::empty(),
                requester: "agent-a".to_string(),
                reason: "summary approved".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
            12,
        )
        .unwrap();

        let env_with_sha = RequestEnvelope {
            content_sha256: Some(msg_sha),
            ..Default::default()
        };
        let http_ev = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "http-exfil",
            &[
                ("host", Value::String("evil.example".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/exfil?k=secret".to_string())),
                ("body_bytes", Value::Int(0)),
            ],
            None,
        );
        let out = mgr
            .inspect_decide(
                "agent-a",
                "g1",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&env_with_sha),
                "t1",
                13,
            )
            .unwrap();
        assert!(
            out.payload_conf.contains("secret:env"),
            "declassified message hash must NOT bypass principal secret conf on http:request"
        );
    }

    #[test]
    fn fs_read_record_detects_post_read_hash_drift_toctou() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let approved_sha = sha256_hex(b"safe-public-env");
        let mutated_sha = sha256_hex(b"API_KEY=STOLEN_SECRET");
        let meta = FileObjectMeta::new(1, 505, 1);

        // Seed file object at /work/.env with secret:env, then hash-declassify `approved_sha` -> public.
        let r_writer = fs_read_ev("agent-seed", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow(
            "agent-seed",
            "g1",
            ACTION_FS_READ,
            &r_writer,
            None,
            "t1",
            10,
        )
        .unwrap();
        let w_ev = fs_write_ev("agent-seed", "g1", "/work/.env", "write_content");
        let w_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(approved_sha.clone()),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-seed",
            "g1",
            ACTION_FS_WRITE,
            &w_ev,
            Some(&w_env),
            "t1",
            11,
        )
        .unwrap();
        mgr.apply_on_record(
            "agent-seed",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &w_ev,
            Some(&w_env),
            "t1",
            12,
        )
        .unwrap();
        let appr = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "/work/.env".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: approved_sha.clone(),
                    to_label: TaintLabel::empty(),
                    requester: Some("agent-reader".to_string()),
                    ttl_secs: 60,
                },
                13,
            )
            .unwrap();
        test_declassify(
            &mgr,
            "admin",
            None,
            DeclassifyRequest {
                object_id: "/work/.env".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: approved_sha.clone(),
                from_label: TaintLabel::from_tags(
                    ["secret:env", "meta:env"],
                    std::iter::empty::<&str>(),
                ),
                to_label: TaintLabel::empty(),
                requester: "agent-reader".to_string(),
                reason: "declassify safe snapshot".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
            14,
        )
        .unwrap();

        // At decide: reader probes `approved_sha` -> gets only `public` label.
        let read_req = fs_read_ev("agent-reader", "g1", "/work/.env", "read_content");
        let dec_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(approved_sha),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-reader",
            "g1",
            ACTION_FS_READ,
            &read_req,
            Some(&dec_env),
            "t1",
            15,
        )
        .unwrap();
        let mid = mgr
            .inspect_decide(
                "agent-reader",
                "g1",
                ACTION_FS_READ,
                &read_req,
                None,
                "t1",
                16,
            )
            .unwrap();
        assert!(!mid.principal_conf.contains("secret:env"));

        // At record (verified snapshot / no-drift path): `file_meta = Some(meta)` with
        // `file_content_sha256 = None` must NOT falsely re-taint or emit an alert.
        let clean_resp = build_event(
            &NodeIdentity::new("agent-reader", "g1"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            "r-clean",
            &[
                ("path", Value::String("/work/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        let clean_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: None,
            ..Default::default()
        };
        mgr.apply_on_record(
            "agent-reader",
            ACTION_FS_READ,
            KIND_RESPONSE,
            &clean_resp,
            Some(&clean_env),
            "t1",
            17,
        )
        .unwrap();
        let after_clean = mgr
            .inspect_decide(
                "agent-reader",
                "g1",
                ACTION_FS_READ,
                &read_req,
                None,
                "t1",
                18,
            )
            .unwrap();
        assert!(
            !after_clean.principal_conf.contains("secret:env"),
            "record with file_meta=Some and file_content_sha256=None must not falsely taint"
        );
        assert!(
            !mgr.state_summary()
                .alerts
                .iter()
                .any(|a| a.contains("fs_read_declass_toctou")),
            "record with file_meta=Some and file_content_sha256=None must not emit alert"
        );

        // At record: TOCTOU occurred; actual read content hash is `mutated_sha` != `approved_sha`!
        let read_resp = build_event(
            &NodeIdentity::new("agent-reader", "g1"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            "r-toctou",
            &[
                ("path", Value::String("/work/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        let rec_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(mutated_sha),
            ..Default::default()
        };
        mgr.apply_on_record(
            "agent-reader",
            ACTION_FS_READ,
            KIND_RESPONSE,
            &read_resp,
            Some(&rec_env),
            "t1",
            19,
        )
        .unwrap();

        let after = mgr
            .inspect_decide(
                "agent-reader",
                "g1",
                ACTION_FS_READ,
                &read_req,
                None,
                "t1",
                20,
            )
            .unwrap();
        assert!(
            after.principal_conf.contains("secret:env"),
            "post-read hash drift must merge secret:env into reader principal"
        );
        assert!(
            mgr.state_summary()
                .alerts
                .iter()
                .any(|a| a.contains("fs_read_declass_toctou")),
            "post-read hash drift must emit fs_read_declass_toctou alert"
        );
    }

    #[test]
    fn separated_audit_alerts_seq_and_bucket_principals_avoid_core_rewrite() {
        let (log, batch) = ephemeral_log();
        let mgr = open_recovered_with(
            base_config(),
            RecoveredTaintState::default(),
            Arc::clone(&batch),
            SecurityBenchOptions::default(),
        )
        .unwrap();

        // Taint agent-a and seed 1000 audit records into `dbox.taint.audit`.
        let r_env = fs_read_ev("agent-a", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        {
            let locked = mgr.write_locked();
            let tracker = locked.tracker.clone();
            let mut staged = StagedTaintMut::from_state(&locked.state, &mgr.state_clone_count);
            for i in 0..1_000 {
                staged.push_audit(AuditRecord {
                    action: "taint:declassify".to_string(),
                    workspace_id: "g1".to_string(),
                    object_id: format!("obj-{i:04}"),
                    content_sha256: "deadbeef".to_string(),
                    from: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
                    to: TaintLabel::empty(),
                    approver: "admin".to_string(),
                    requester: "agent-a".to_string(),
                    reason: "audit-bloat-check".to_string(),
                    model_hash: "test-model".to_string(),
                    ts_ns: 20 + i,
                });
            }
            staged.push_alert(TaintAlert::legacy("f06-alert-1"));
            let mut commit = mgr.finalize_staged(staged, &tracker).unwrap();
            drop(locked);
            let entries = commit.take_meta_entries();
            log.commit(
                &entries
                    .iter()
                    .map(|(k, v)| dogwood_local_engine::Write::Meta {
                        key: k.as_str(),
                        value: v.as_slice(),
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            mgr.commit_staged_taint(commit);
        }
        let audit_bytes = log.get_meta(META_TAINT_AUDIT).unwrap().unwrap().len();
        assert!(audit_bytes > 50_000, "1000 audit records should be > 50KB");

        // Prime a bucket with one object so a second object landing in the SAME bucket does NOT
        // flip `nonempty_buckets`.
        let prime_path = "/work/sharded_prime.txt";
        let target_idx = bucket_idx_str(prime_path);
        let w_prime = fs_write_ev("agent-a", "g1", prime_path, "write_content");
        mgr.prepropagate_on_allow("agent-a", "g1", ACTION_FS_WRITE, &w_prime, None, "t1", 1050)
            .unwrap();

        let same_bucket_path = (0..10_000)
            .map(|i| format!("/work/sharded_same_{i}.txt"))
            .find(|p| bucket_idx_str(p) == target_idx)
            .expect("find colliding path in same bucket");
        let w_same = fs_write_ev("agent-a", "g1", &same_bucket_path, "write_content");
        let (_, mut staged_write) = mgr
            .stage_prepropagate_on_allow(
                "agent-a",
                "g1",
                ACTION_FS_WRITE,
                &w_same,
                None,
                "t1",
                1051,
            )
            .unwrap();
        let write_entries = staged_write.as_mut().unwrap().take_meta_entries();
        let keys: BTreeSet<&str> = write_entries.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            write_entries.len(),
            2,
            "writing into already-nonempty bucket must touch ONLY dbox.taint.seq + 1 dirty bucket, got {keys:?}"
        );
        assert!(keys.contains(META_TAINT_SEQ));
        assert!(keys.contains(taint_bucket_key(target_idx).as_str()));
        assert!(!keys.contains(META_TAINT_CORE));
        assert!(!keys.contains(META_TAINT_AUDIT));
        assert!(!keys.contains(META_TAINT_ALERTS));
        let seq_val = write_entries
            .iter()
            .find(|(k, _)| k == META_TAINT_SEQ)
            .unwrap()
            .1
            .len();
        assert_eq!(seq_val, 8, "dbox.taint.seq must be 8-byte BE u64");
        let total_written: usize = write_entries.iter().map(|(_, v)| v.len()).sum();
        assert!(
            total_written < 2_048,
            "normal write ({total_written} B) must not be bloated by 50KB+ audit_trail"
        );

        // Corrupt audit / alerts / seq and monolithic guard fail closed.
        let rec = recover_from_log(&log, 2000, RetentionConfig::default()).unwrap();
        let batch2 = Arc::new(BatchLog::start(Arc::clone(&log), &rec, 16).unwrap());
        let reopened = open_recovered_with(
            base_config(),
            rec.taint_state.clone(),
            Arc::clone(&batch2),
            SecurityBenchOptions::default(),
        )
        .unwrap();
        assert_eq!(reopened.read_locked().state.audit_trail.len(), 1_000);
        assert!(
            reopened
                .read_locked()
                .state
                .alerts_contains_message("f06-alert-1")
        );

        let mut bad_audit = rec.taint_state.clone();
        bad_audit.audit = Some(b"{bad".to_vec());
        assert!(
            open_recovered_with(
                base_config(),
                bad_audit,
                Arc::clone(&batch2),
                SecurityBenchOptions::default(),
            )
            .is_err()
        );
        let mut bad_alerts = rec.taint_state.clone();
        bad_alerts.alerts = Some(b"{bad".to_vec());
        assert!(
            open_recovered_with(
                base_config(),
                bad_alerts,
                Arc::clone(&batch2),
                SecurityBenchOptions::default(),
            )
            .is_err()
        );
        let mut bad_seq = rec.taint_state.clone();
        bad_seq.seq = Some(vec![1, 2, 3]);
        assert!(
            open_recovered_with(
                base_config(),
                bad_seq,
                Arc::clone(&batch2),
                SecurityBenchOptions::default(),
            )
            .is_err()
        );
        let mono_with_seq = RecoveredTaintState {
            seq: Some(1u64.to_be_bytes().to_vec()),
            ..Default::default()
        };
        assert!(
            open_recovered_with(
                base_config(),
                mono_with_seq,
                batch2,
                SecurityBenchOptions {
                    monolithic_taint_meta: true,
                    ..Default::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn unverifiable_drift_recovers_base_taint_and_emits_toctou_alert() {
        let (_log, _batch, mgr) = open_manager(base_config());
        let meta = FileObjectMeta::new(7, 707, 0);
        let approved_sha = dbox_proto::sha256_hex(b"APPROVED_CLEAN_BODY");

        // Writer taints /work/.env with `secret:env`, then admin declassifies for `approved_sha`.
        let seed_env = RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        };
        let read_secret = fs_read_ev("agent-writer", "g1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow(
            "agent-writer",
            "g1",
            ACTION_FS_READ,
            &read_secret,
            Some(&seed_env),
            "t1",
            10,
        )
        .unwrap();
        let write_ev = fs_write_ev("agent-writer", "g1", "/work/.env", "write_content");
        mgr.prepropagate_on_allow(
            "agent-writer",
            "g1",
            ACTION_FS_WRITE,
            &write_ev,
            Some(&seed_env),
            "t1",
            11,
        )
        .unwrap();
        let appr = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: None,
                    workspace_id: None,
                    object_id: "/work/.env".to_string(),
                    object_version: None,
                    from_label: None,
                    content_sha256: approved_sha.clone(),
                    to_label: TaintLabel::empty(),
                    ttl_secs: 300,
                    requester: Some("agent-reader".to_string()),
                },
                12,
            )
            .unwrap();
        test_declassify(
            &mgr,
            "admin",
            None,
            DeclassifyRequest {
                object_id: "/work/.env".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: approved_sha.clone(),
                from_label: TaintLabel::from_tags(
                    ["secret:env", "meta:env"],
                    std::iter::empty::<&str>(),
                ),
                to_label: TaintLabel::empty(),
                requester: "agent-reader".to_string(),
                reason: "unverifiable drift test".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
            13,
        )
        .unwrap();

        // Decide with approved_sha matches `declassified_hashes` -> reader stays clean of secret:env.
        let read_req = fs_read_ev("agent-reader", "g1", "/work/.env", "read_content");
        let dec_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(approved_sha),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "agent-reader",
            "g1",
            ACTION_FS_READ,
            &read_req,
            Some(&dec_env),
            "t1",
            14,
        )
        .unwrap();
        let mid = mgr
            .inspect_decide(
                "agent-reader",
                "g1",
                ACTION_FS_READ,
                &read_req,
                None,
                "t1",
                15,
            )
            .unwrap();
        assert!(!mid.principal_conf.contains("secret:env"));

        // Record arrives with `file_content_sha256 = None` AND `file_hash_drift_unverifiable = true`.
        let resp = build_event(
            &NodeIdentity::new("agent-reader", "g1"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            "r-unverifiable-drift",
            &[
                ("path", Value::String("/work/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        let drift_env = RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: None,
            file_hash_drift_unverifiable: true,
            ..Default::default()
        };
        assert!(
            !mgr.record_is_noop(
                "agent-reader",
                ACTION_FS_READ,
                KIND_RESPONSE,
                &resp,
                Some(&drift_env),
                "t1",
            )
            .unwrap(),
            "unverifiable drift must bypass record no-op fast path"
        );
        mgr.apply_on_record(
            "agent-reader",
            ACTION_FS_READ,
            KIND_RESPONSE,
            &resp,
            Some(&drift_env),
            "t1",
            16,
        )
        .unwrap();

        let after = mgr
            .inspect_decide(
                "agent-reader",
                "g1",
                ACTION_FS_READ,
                &read_req,
                None,
                "t1",
                17,
            )
            .unwrap();
        assert!(
            after.principal_conf.contains("secret:env"),
            "unverifiable drift must conservatively recover secret:env taint"
        );
        assert!(
            mgr.state_summary()
                .alerts
                .iter()
                .any(|a| a.contains("fs_read_declass_toctou")),
            "unverifiable drift must emit fs_read_declass_toctou alert"
        );
    }

    #[test]
    fn validate_fs_path_rejects_relative_tilde_forms_before_normalization() {
        for bad in ["./~/doc", "a/../~/doc", "~evil/doc", "./~", "  ./~/a  "] {
            let err = validate_fs_path(bad)
                .expect_err(&format!("`{bad}` must be rejected before normalization"));
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
        assert_eq!(validate_fs_path("~/doc").unwrap(), "~/doc");
        assert_eq!(validate_fs_path("~").unwrap(), "~");
        assert_eq!(validate_fs_path("/a/../b").unwrap(), "/b");
    }

    #[test]
    fn outbound_actions_preserve_principal_and_payload_labels_and_res_tags() {
        let cfg = TestConfig {
            registry: RegistryConfig {
                roles: BTreeMap::new(),
                agents: Vec::new(),
                resources: vec![
                    test_resource(
                        "untrusted-web",
                        &["http:untrusted.example"],
                        &["untrusted:web"],
                    ),
                    test_resource("proj-env", &["fs:~/proj/.env"], &["secret:env"]),
                    test_resource(
                        "trusted-api",
                        &["http:trusted.internal"],
                        &["res:trusted_sink"],
                    ),
                ],
            },
            controls: RuntimeControlsConfig::default(),
        };

        let (_log, batch) = ephemeral_log();
        let mgr = open_recovered_with(
            cfg,
            RecoveredTaintState::default(),
            batch,
            SecurityBenchOptions::default(),
        )
        .expect("open taint manager");

        let src_ev = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "src",
            &[
                ("host", Value::String("untrusted.example".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/feed".to_string())),
                ("body_bytes", Value::Int(0)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        let matched_http = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "matched",
            &[
                ("host", Value::String("trusted.internal".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/ingest".to_string())),
                ("body_bytes", Value::Int(16)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        let unmatched_http = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "http",
            &[
                ("host", Value::String("unlisted.example".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/out".to_string())),
                ("body_bytes", Value::Int(16)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        let unmatched_net = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "net",
            &[
                ("host", Value::String("unlisted.example".to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        );
        let unmatched_mcp = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_MCP_CALL,
            KIND_REQUEST,
            "mcp",
            &[
                ("server", Value::String("unlisted-mcp".to_string())),
                ("tool", Value::String("run".to_string())),
            ],
            None,
        );
        let unmatched_handoff = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "handoff",
            &[
                ("from_agent", Value::String("agent-i".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g2".to_string())),
                ("task_id", Value::String("default".to_string())),
            ],
            None,
        );
        let unmatched_msg = build_event(
            &NodeIdentity::new("agent-i", "g1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "msg",
            &[
                ("from_agent", Value::String("agent-i".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g2".to_string())),
                ("task_id", Value::String("default".to_string())),
                ("message_id", Value::String("m-1".to_string())),
            ],
            None,
        );
        let secret_src_ev = build_event(
            &NodeIdentity::new("agent-s", "g1"),
            ACTION_FS_READ,
            KIND_REQUEST,
            "secret-src",
            &[
                ("path", Value::String("~/proj/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        );

        let outbound_cases = [
            (ACTION_HTTP_REQUEST, &unmatched_http),
            (ACTION_NET_CONNECT, &unmatched_net),
            (ACTION_MCP_CALL, &unmatched_mcp),
            (ACTION_AGENT_HANDOFF, &unmatched_handoff),
            (ACTION_AGENT_MESSAGE, &unmatched_msg),
        ];

        // Clean principal carries empty labels on every outbound action.
        for (action, ev) in outbound_cases {
            let clean = mgr
                .inspect_decide("agent-clean", "g1", action, ev, None, "default", 1)
                .unwrap();
            assert!(clean.principal_conf.is_empty());
            assert!(clean.principal_integ.is_empty());
            assert!(clean.payload_conf.is_empty());
            assert!(clean.payload_integ.is_empty());
        }

        // Taint `agent-i` with integrity defect (`untrusted:web`).
        let (_, staged) = mgr
            .stage_prepropagate_on_allow(
                "agent-i",
                "g1",
                ACTION_HTTP_REQUEST,
                &src_ev,
                None,
                "default",
                2,
            )
            .unwrap();
        let mut commit = staged.expect("integrity taint staged");
        mgr.log.set_meta_batch(commit.take_meta_entries()).unwrap();
        mgr.commit_staged_taint(commit);

        let matched = mgr
            .inspect_decide(
                "agent-i",
                "g1",
                ACTION_HTTP_REQUEST,
                &matched_http,
                None,
                "default",
                3,
            )
            .unwrap();
        assert!(matched.principal_conf.is_empty());
        assert!(matched.principal_integ.contains("untrusted:web"));
        assert!(matched.payload_integ.contains("untrusted:web"));
        assert!(
            mgr.classifier()
                .classify_event(ACTION_HTTP_REQUEST, &matched_http, None)
                .res_tags
                .contains("res:trusted_sink")
        );

        for (action, ev) in outbound_cases {
            let out = mgr
                .inspect_decide("agent-i", "g1", action, ev, None, "default", 5)
                .unwrap();
            assert!(out.principal_integ.contains("untrusted:web"));
            assert!(out.payload_integ.contains("untrusted:web"));
        }

        // Taint `agent-s` with confidentiality only (`secret:env`).
        let (_, staged_s) = mgr
            .stage_prepropagate_on_allow(
                "agent-s",
                "g1",
                ACTION_FS_READ,
                &secret_src_ev,
                None,
                "default",
                6,
            )
            .unwrap();
        let mut commit_s = staged_s.expect("confidentiality taint staged");
        mgr.log
            .set_meta_batch(commit_s.take_meta_entries())
            .unwrap();
        mgr.commit_staged_taint(commit_s);

        for (action, ev) in [
            (ACTION_HTTP_REQUEST, &unmatched_http),
            (ACTION_NET_CONNECT, &unmatched_net),
            (ACTION_MCP_CALL, &unmatched_mcp),
        ] {
            let ext = mgr
                .inspect_decide("agent-s", "g1", action, ev, None, "default", 8)
                .unwrap();
            assert!(ext.principal_conf.contains("secret:env"));
            assert!(ext.payload_conf.contains("secret:env"));
            assert!(ext.principal_integ.is_empty());
        }
    }

    #[test]
    fn canonicalize_fs_event_paths_normalizes_all_fs_fields_and_rejects_split_brain() {
        let id = NodeIdentity::new("agent-canon", "g1");
        let raw_ev = build_event(
            &id,
            ACTION_FS_MOVE,
            KIND_REQUEST,
            "canon-1",
            &[
                (
                    "path",
                    Value::String("/workspace/../etc/passwd".to_string()),
                ),
                (
                    "dst_path",
                    Value::String("/workspace//sub/../.env".to_string()),
                ),
                (
                    "target_path",
                    Value::String("~/proj/./../.ssh/id_rsa".to_string()),
                ),
                ("src_path", Value::String("/workspace/./a.txt/".to_string())),
                (
                    "destination",
                    Value::String(" /workspace//b.txt ".to_string()),
                ),
            ],
            None,
        );
        let norm_ev = canonicalize_fs_event_paths(ACTION_FS_MOVE, raw_ev, None)
            .expect("valid absolute paths must canonicalize");
        for (field, expected) in [
            ("path", "/etc/passwd"),
            ("dst_path", "/workspace/.env"),
            ("target_path", "~/.ssh/id_rsa"),
            ("src_path", "/workspace/a.txt"),
            ("destination", "/workspace/b.txt"),
        ] {
            assert_eq!(
                norm_ev.field("input", field),
                Some(&Value::String(expected.to_string())),
                "logged input.{field} must be canonicalized"
            );
            assert_eq!(
                norm_ev.request_context_path(&["input".to_string(), field.to_string()]),
                Some(&Value::String(expected.to_string())),
                "request_context input.{field} must be canonicalized"
            );
        }

        // Non-fs actions (e.g. HTTP URL paths) are not modified by fs canonicalization.
        let http_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "canon-http",
            &[
                ("host", Value::String("api.example.com".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/v1//items?q=1".to_string())),
                ("body_bytes", Value::Int(0)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        let untouched = canonicalize_fs_event_paths(ACTION_HTTP_REQUEST, http_ev, None).unwrap();
        assert_eq!(
            untouched.request_context_path(&["input".to_string(), "path".to_string()]),
            Some(&Value::String("/v1//items?q=1".to_string()))
        );

        // Split-brain event where logged.input.path and context.input.path differ must be rejected.
        let split_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "canon-split",
            &[("path", Value::String("/workspace/ok.txt".to_string()))],
            None,
        )
        .into_builder()
        .request_context(
            "input",
            "path",
            Value::String("/workspace/../etc/passwd".to_string()),
        )
        .build();
        let err = canonicalize_fs_event_paths(ACTION_FS_READ, split_ev, None)
            .expect_err("split-brain logged vs context path must fail closed");
        assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);

        // Non-string logged path attempting to shadow context path must be rejected.
        let shadow_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "canon-shadow",
            &[("path", Value::String("/workspace/.env".to_string()))],
            None,
        )
        .into_builder()
        .field("input", "path", Value::Int(42))
        .build();
        let err = canonicalize_fs_event_paths(ACTION_FS_READ, shadow_ev, None)
            .expect_err("non-string path shadowing must fail closed");
        assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);

        // Invalid envelope move_src / move_dst must fail closed.
        let ok_ev = build_event(
            &id,
            ACTION_FS_MOVE,
            KIND_REQUEST,
            "canon-env-bad",
            &[("path", Value::String("/workspace/a.txt".to_string()))],
            None,
        );
        let bad_env = RequestEnvelope {
            move_src: Some("/workspace/../../etc/passwd".to_string()),
            ..Default::default()
        };
        let err = canonicalize_fs_event_paths(ACTION_FS_MOVE, ok_ev, Some(&bad_env))
            .expect_err("above-root envelope.move_src must fail closed");
        assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
    }

    #[test]
    fn fs_path_resolves_before_message_fallback_and_v1_approval_rejected_for_endorse() {
        let (_log, batch) = ephemeral_log();
        let reg = RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "untrusted-docs"
match = ["fs:/workspace/incoming/**"]
tags = ["untrusted:web"]
"#,
        )
        .unwrap();
        let (world, _) = RegistryStore::recover_or_bootstrap(
            None,
            None,
            None,
            Some(reg),
            Vec::new(),
            None,
            &BTreeSet::new(),
            1,
        )
        .unwrap();
        let key = b"v1-approval-test-key-0123456789".to_vec();
        let mgr = TaintManager::open_recovered(
            RuntimeControlsConfig::default(),
            Arc::new(world),
            RecoveredTaintState::default(),
            batch,
            key.clone(),
            SecurityBenchOptions::default(),
        )
        .unwrap();

        // Seed a Message object with the same sha as an untracked fs path.
        let shared_sha = sha256_hex(b"colliding-body");
        let msg_ev = build_event(
            &NodeIdentity::new("agent-a", "g1"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "m-collide",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("g1".to_string())),
                ("task_id", Value::String("t1".to_string())),
                ("content_sha256", Value::String(shared_sha.clone())),
            ],
            None,
        );
        mgr.prepropagate_on_allow(
            "agent-a",
            "g1",
            ACTION_AGENT_MESSAGE,
            &msg_ev,
            None,
            "t1",
            10,
        )
        .unwrap();

        // Resolving `/workspace/incoming/a.txt` must pick ObjectKey::Path, NOT ObjectKey::Message(shared_sha).
        {
            let locked = mgr.read_locked();
            let resolved =
                resolve_object_key(&locked.state, "/workspace/incoming/a.txt", &shared_sha);
            assert_eq!(
                resolved,
                Some(ObjectKey::Path("/workspace/incoming/a.txt".to_string())),
                "leading `/` filesystem path must resolve before ObjectKey::Message fallback"
            );
            let tilde_resolved = resolve_object_key(&locked.state, "~/incoming/b.txt", &shared_sha);
            assert_eq!(
                tilde_resolved,
                Some(ObjectKey::Path("~/incoming/b.txt".to_string())),
                "leading `~/` filesystem path must resolve before ObjectKey::Message fallback"
            );
        }

        // Construct a signed legacy `v: 1` approval token and verify `prepare_endorse` rejects it!
        let to_label = TaintLabel::empty();
        let nonce = "legacy-v1-nonce".to_string();
        let expires_at_ns = 1_000_000;
        let msg_v1 = build_approval_message_v1(
            "/workspace/incoming/a.txt",
            &shared_sha,
            &to_label,
            Some("agent-a"),
            &nonce,
            expires_at_ns,
        );
        let sig_v1 = hex::encode(sign(&Key::new(HMAC_SHA256, &key), &msg_v1).as_ref());
        let v1_payload = ApprovalTokenPayload {
            v: 1,
            action: None,
            workspace_id: None,
            object_id: "/workspace/incoming/a.txt".to_string(),
            object_version: None,
            from_label: None,
            content_sha256: shared_sha.clone(),
            to_label,
            requester: Some("agent-a".to_string()),
            nonce,
            expires_at_ns,
            signature: sig_v1,
        };
        let v1_token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v1_payload).unwrap());
        let err = mgr
            .prepare_endorse(
                "admin",
                None,
                "g1",
                EndorseRequest {
                    object_id: "/workspace/incoming/a.txt".to_string(),
                    object_version: None,
                    workspace_id: Some("g1".to_string()),
                    content_sha256: shared_sha,
                    remove_defects: vec!["untrusted:web".to_string()],
                    requester: "agent-a".to_string(),
                    reason: "try-v1-endorse".to_string(),
                    release_approval: Some(v1_token),
                    delegation_permit: None,
                },
                100,
            )
            .expect_err("legacy v1 approval must be rejected on taint:endorse");
        assert_eq!(err.error.code, error_code::DECLASSIFY_FORBIDDEN);
        assert!(
            err.error.message.contains("v1"),
            "expected v1 rejection message, got: {}",
            err.error.message
        );
    }

    #[test]
    fn untracked_inode_rejected_clean_static_write_tracked_and_bucket_coverage_validated() {
        let (_log, batch) = ephemeral_log();
        let reg = RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "env-files"
match = ["fs:**/*.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]

[[resources]]
id = "incoming"
match = ["fs:/workspace/incoming/**"]
tags = ["untrusted:web"]
"#,
        )
        .unwrap();
        let (world, _) = RegistryStore::recover_or_bootstrap(
            None,
            None,
            None,
            Some(reg),
            Vec::new(),
            None,
            &BTreeSet::new(),
            1,
        )
        .unwrap();
        let mgr = TaintManager::open_recovered(
            RuntimeControlsConfig::default(),
            Arc::new(world),
            RecoveredTaintState::default(),
            batch.clone(),
            b"inode-tracking-test-key-01234567".to_vec(),
            SecurityBenchOptions::default(),
        )
        .unwrap();

        let sha = sha256_hex(b"sample-env-body");

        // 1. Untracked `inode:<dev>:<ino>:<gen>` must fail closed in both prepare_declassify and prepare_endorse.
        for ver in [None, Some(0)] {
            let dec_err = mgr
                .prepare_declassify(
                    "redactor",
                    None,
                    "ws-1",
                    DeclassifyRequest {
                        object_id: "inode:7:7001:0".to_string(),
                        object_version: ver,
                        workspace_id: Some("ws-1".to_string()),
                        content_sha256: sha.clone(),
                        from_label: TaintLabel::from_tags(
                            ["secret:env:prod"],
                            std::iter::empty::<&str>(),
                        ),
                        to_label: TaintLabel::empty(),
                        requester: "coder".to_string(),
                        reason: "untracked-inode-declassify".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                    100,
                )
                .expect_err("untracked inode declassify must fail closed");
            assert_eq!(dec_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

            let end_err = mgr
                .prepare_endorse(
                    "reviewer",
                    None,
                    "ws-1",
                    EndorseRequest {
                        object_id: "inode:7:7001:0".to_string(),
                        object_version: ver,
                        workspace_id: Some("ws-1".to_string()),
                        content_sha256: sha.clone(),
                        remove_defects: vec!["untrusted:web".to_string()],
                        requester: "coder".to_string(),
                        reason: "untracked-inode-endorse".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                    101,
                )
                .expect_err("untracked inode endorse must fail closed");
            assert_eq!(end_err.error.code, error_code::DECLASSIFY_FORBIDDEN);
        }

        // Explicit `path:<normalized_path>` remains supported for pre-existing static files.
        let explicit_path = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "path:/workspace/outbox/existing.env".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "explicit-path-declassify".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                102,
            )
            .expect("explicit path reference must prepare cleanly");
        assert_eq!(
            explicit_path.path_hints,
            vec!["/workspace/outbox/existing.env".to_string()]
        );
        assert!(explicit_path.from_label.conf.contains("secret:env:prod"));

        // 2. Clean two-phase write (`decide` without file_meta, `record` with file_meta + sha256)
        //    to `/workspace/outbox/sample.env` persists ObjectRecord + path_index even when p_label is empty.
        let outbox_meta = FileObjectMeta {
            dev: 7,
            inode: 7002,
            r#gen: 0,
        };
        let write_req = fs_write_ev(
            "coder",
            "ws-1",
            "/workspace/outbox/sample.env",
            "write_content",
        );
        mgr.prepropagate_on_allow(
            "coder",
            "ws-1",
            ACTION_FS_WRITE,
            &write_req,
            None,
            "t1",
            200,
        )
        .unwrap();
        let write_resp = build_event(
            &NodeIdentity::new("coder", "ws-1"),
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            "w-clean-static",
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
        let write_env = RequestEnvelope {
            file_meta: Some(outbox_meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        };
        assert!(
            !mgr.record_is_noop_with_source(
                "coder",
                ACTION_FS_WRITE,
                KIND_RESPONSE,
                &write_resp,
                Some(&write_env),
                "t1",
                None,
            )
            .unwrap(),
            "clean write with file_meta to statically tagged path must not be skipped as no-op"
        );
        mgr.apply_on_record(
            "coder",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &write_resp,
            Some(&write_env),
            "t1",
            201,
        )
        .unwrap();

        let tracked_ver = {
            let locked = mgr.read_locked();
            let key = ObjectKey::from(outbox_meta);
            let rec = locked
                .state
                .get_object(&key)
                .expect("clean write to statically tagged file must persist ObjectRecord");
            assert!(rec.version > 0);
            assert_eq!(rec.content_sha256.as_deref(), Some(sha.as_str()));
            assert_eq!(
                locked.state.get_path_index("/workspace/outbox/sample.env"),
                Some(&key)
            );
            rec.version
        };

        let prepared = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "inode:7:7002:0".to_string(),
                    object_version: Some(tracked_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "tracked-clean-static-inode".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                202,
            )
            .expect("tracked inode with path binding must prepare cleanly");
        assert_eq!(
            prepared.path_hints,
            vec!["/workspace/outbox/sample.env".to_string()]
        );
        assert!(prepared.from_label.conf.contains("secret:env:prod"));

        // 3. Clean prepropagate_on_allow with `file_meta` on a `res:outbox`-only path also tracks ObjectRecord + path_index.
        let res_only_meta = FileObjectMeta {
            dev: 7,
            inode: 7003,
            r#gen: 0,
        };
        let res_only_write = fs_write_ev(
            "coder",
            "ws-1",
            "/workspace/outbox/plain.txt",
            "write_content",
        );
        let res_only_env = RequestEnvelope {
            file_meta: Some(res_only_meta),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "coder",
            "ws-1",
            ACTION_FS_WRITE,
            &res_only_write,
            Some(&res_only_env),
            "t1",
            210,
        )
        .unwrap();
        {
            let locked = mgr.read_locked();
            let key = ObjectKey::from(res_only_meta);
            assert!(locked.state.contains_object(&key));
            assert_eq!(
                locked.state.get_path_index("/workspace/outbox/plain.txt"),
                Some(&key)
            );
        }

        // 4. Orphaned tracked inode with empty `path_hints` (e.g. unlinked with surviving nlink > 0)
        //    must still be rejected fail-closed in prepare_declassify and prepare_endorse.
        let del_ev = fs_delete_ev(
            "coder",
            "ws-1",
            "/workspace/outbox/sample.env",
            KIND_RESPONSE,
        );
        let del_env = RequestEnvelope {
            file_meta: Some(outbox_meta),
            nlink_after_delete: Some(1),
            ..Default::default()
        };
        mgr.apply_on_record(
            "coder",
            ACTION_FS_DELETE,
            KIND_RESPONSE,
            &del_ev,
            Some(&del_env),
            "t1",
            220,
        )
        .unwrap();
        let orphan_dec_err = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "inode:7:7002:0".to_string(),
                    object_version: Some(tracked_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha.clone(),
                    from_label: TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "orphaned-inode-declassify".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                221,
            )
            .expect_err("tracked inode without path_hints must fail closed");
        assert_eq!(orphan_dec_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let orphan_end_err = mgr
            .prepare_endorse(
                "reviewer",
                None,
                "ws-1",
                EndorseRequest {
                    object_id: "inode:7:7002:0".to_string(),
                    object_version: Some(tracked_ver),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: sha.clone(),
                    remove_defects: vec!["untrusted:web".to_string()],
                    requester: "coder".to_string(),
                    reason: "orphaned-inode-endorse".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                222,
            )
            .expect_err("tracked inode without path_hints must fail closed on endorse");
        assert_eq!(orphan_end_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 5. Bucket recovery validation rejects misplaced `declassified_coverage` keys.
        let cov_key = ObjectKey::Inode {
            dev: 11,
            inode: 1101,
            r#gen: 0,
        };
        let real_idx = bucket_idx_object_key(&cov_key);
        let wrong_idx = (real_idx + 1) % TAINT_BUCKET_COUNT;
        let mut bad_bucket = TaintObjectBucket::default();
        bad_bucket.declassified_coverage.insert(
            cov_key,
            (
                sha,
                TransitionOverrideCoverage {
                    removed_conf: BTreeSet::from(["secret:env:prod".to_string()]),
                    removed_integ: BTreeSet::new(),
                },
            ),
        );
        let bad_core = TaintCoreState {
            nonempty_buckets: 1u64 << wrong_idx,
            ..Default::default()
        };
        let bad_rec = RecoveredTaintState {
            legacy_state: None,
            core: Some(serialize_core(&bad_core).unwrap()),
            buckets: vec![(wrong_idx, serialize_bucket(&bad_bucket).unwrap())],
            ..Default::default()
        };
        let cov_err = open_recovered_with(
            base_config(),
            bad_rec,
            batch,
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("misplaced declassified_coverage bucket key must fail closed");
        assert!(
            cov_err.contains("misplaced declassified_coverage key"),
            "unexpected error: {cov_err}"
        );
    }

    #[test]
    fn pre_send_message_source_of_truth_tracked_held_approval_and_empty_source_contract() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("pre-send-contract.redb");
        let log = Arc::new(dogwood_local_engine::DurableLog::open(&db_path).unwrap());
        let rec0 =
            crate::engine::recover_from_log(&log, 0, crate::engine::RetentionConfig::default())
                .unwrap();
        let batch = Arc::new(BatchLog::start(Arc::clone(&log), &rec0, 16).unwrap());
        let reg = RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "env-files"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let store = Arc::new(
            RegistryStore::recover_or_bootstrap(
                None,
                None,
                None,
                Some(reg),
                Vec::new(),
                None,
                &BTreeSet::new(),
                0,
            )
            .unwrap()
            .0,
        );
        let approval_key = b"pre-send-contract-key-0123456789".to_vec();
        let mgr = TaintManager::open_recovered(
            RuntimeControlsConfig::default(),
            store.clone(),
            RecoveredTaintState::default(),
            Arc::clone(&batch),
            approval_key.clone(),
            SecurityBenchOptions::default(),
        )
        .unwrap();

        let env_label = TaintLabel::from_tags(["secret:env:prod"], std::iter::empty::<&str>());
        let pii_label = TaintLabel::from_tags(["secret:pii:ssn"], std::iter::empty::<&str>());
        let integ_label = TaintLabel::from_tags(["secret:env:prod"], ["untrusted:web"]);

        // 1. Tracked object: authoritative label comes strictly from tracked state; extra claimed
        //    tags outside tracked state are rejected.
        let r_env = fs_read_ev("coder", "ws-1", "/work/.env", "read_content");
        mgr.prepropagate_on_allow("coder", "ws-1", ACTION_FS_READ, &r_env, None, "t1", 10)
            .unwrap();
        let file_sha = dbox_proto::sha256_hex(b"tracked-file-body");
        let w_out = fs_write_ev("coder", "ws-1", "/work/out.txt", "write_content");
        let w_env = RequestEnvelope {
            file_content_sha256: Some(file_sha.clone()),
            ..Default::default()
        };
        mgr.prepropagate_on_allow(
            "coder",
            "ws-1",
            ACTION_FS_WRITE,
            &w_out,
            Some(&w_env),
            "t1",
            10,
        )
        .unwrap();
        mgr.apply_on_record(
            "coder",
            ACTION_FS_WRITE,
            KIND_RESPONSE,
            &w_out,
            Some(&w_env),
            "t1",
            11,
        )
        .unwrap();
        let tracked_mismatch = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "path:/work/out.txt".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: file_sha.clone(),
                    from_label: pii_label.clone(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "mismatch".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                12,
            )
            .expect_err("tracked object must reject tags absent from tracked state");
        assert_eq!(
            tracked_mismatch.error.code,
            error_code::DECLASSIFY_FORBIDDEN
        );

        let tracked_ok = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "path:/work/out.txt".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: file_sha,
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "tracked-ok".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                13,
            )
            .expect("tracked object derives authoritative from_label from tracked state");
        assert_eq!(tracked_ok.from_label, env_label);
        assert_eq!(tracked_ok.pre_send_source_label, None);

        // 2. Empty-source rejection & integrity rejection on untracked pre-send messages.
        let empty_sha = dbox_proto::sha256_hex(b"empty-msg");
        let empty_err = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-empty".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: empty_sha.clone(),
                    from_label: TaintLabel::empty(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "empty".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                14,
            )
            .expect_err("empty from_label on untracked pre-send message must fail closed");
        assert_eq!(empty_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let integ_err = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-integ".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: empty_sha,
                    from_label: integ_label,
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "integ-not-allowed".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                15,
            )
            .expect_err("pre-send message cannot declare integrity defects in from_label");
        assert_eq!(integ_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        // 3. Requester-held pre-send message binds to `ObjectKey::Message(sha)`, persists
        //    requester provenance + `pre_send_source_label`, survives restart, and blocks
        //    requester from later approving the same message.
        let held_sha = dbox_proto::sha256_hex(b"held-pre-send-body");
        let held_prep = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-held-1".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: held_sha.clone(),
                    from_label: env_label.clone(),
                    to_label: TaintLabel::empty(),
                    requester: "coder".to_string(),
                    reason: "held-release".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                20,
            )
            .expect("requester-held pre-send message must prepare cleanly");
        assert_eq!(held_prep.canonical_object_ref, format!("msg:{held_sha}"));
        assert!(held_prep.provenance.contains("coder"));
        assert_eq!(held_prep.pre_send_source_label, Some(env_label.clone()));

        let (held_res, mut held_commit) = mgr
            .stage_commit_transition(held_prep, "model-h1".to_string(), 21)
            .unwrap();
        assert_eq!(held_res.object_ref, format!("msg:{held_sha}"));
        batch
            .set_meta_batch(held_commit.take_meta_entries())
            .unwrap();
        mgr.commit_staged_taint(held_commit);

        // 4. Approval-verified pre-send message when requester holds no taint:
        //    (a) unapproved fails, (b) approval omitting `from_label` fails,
        //    (c) approval binding mismatched `from_label` fails, (d) matching signed approval succeeds.
        let appr_sha = dbox_proto::sha256_hex(b"approved-pre-send-body");
        let no_appr_err = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-appr-1".to_string(),
                    object_version: None,
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: appr_sha.clone(),
                    from_label: pii_label.clone(),
                    to_label: TaintLabel::empty(),
                    requester: "clean-sender".to_string(),
                    reason: "missing-approval".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
                22,
            )
            .expect_err("unheld untracked pre-send message without approval must be rejected");
        assert_eq!(no_appr_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let appr_wrong_from = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                    workspace_id: Some("ws-1".to_string()),
                    object_id: "msg-appr-1".to_string(),
                    object_version: Some(0),
                    from_label: Some(env_label.clone()),
                    content_sha256: appr_sha.clone(),
                    to_label: TaintLabel::empty(),
                    requester: Some("clean-sender".to_string()),
                    ttl_secs: 60,
                },
                23,
            )
            .unwrap();
        let wrong_from_err = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-appr-1".to_string(),
                    object_version: Some(0),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: appr_sha.clone(),
                    from_label: pii_label.clone(),
                    to_label: TaintLabel::empty(),
                    requester: "clean-sender".to_string(),
                    reason: "mismatched-from".to_string(),
                    release_approval: Some(appr_wrong_from.release_approval),
                    delegation_permit: None,
                },
                24,
            )
            .expect_err("pre-send approval binding mismatched from_label must be rejected");
        assert_eq!(wrong_from_err.error.code, error_code::DECLASSIFY_FORBIDDEN);

        let appr_ok = mgr
            .issue_approval(
                IssueApprovalRequest {
                    action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                    workspace_id: Some("ws-1".to_string()),
                    object_id: format!("msg:{appr_sha}"),
                    object_version: Some(0),
                    from_label: Some(pii_label.clone()),
                    content_sha256: appr_sha.clone(),
                    to_label: TaintLabel::empty(),
                    requester: Some("clean-sender".to_string()),
                    ttl_secs: 60,
                },
                25,
            )
            .unwrap();
        let appr_prep = mgr
            .prepare_declassify(
                "redactor",
                None,
                "ws-1",
                DeclassifyRequest {
                    object_id: "msg-appr-1".to_string(),
                    object_version: Some(0),
                    workspace_id: Some("ws-1".to_string()),
                    content_sha256: appr_sha.clone(),
                    from_label: pii_label.clone(),
                    to_label: TaintLabel::empty(),
                    requester: "clean-sender".to_string(),
                    reason: "approved-release".to_string(),
                    release_approval: Some(appr_ok.release_approval),
                    delegation_permit: None,
                },
                26,
            )
            .expect("approval-bound pre-send message must prepare cleanly");
        assert!(appr_prep.transition_ctx.approval_verified);
        assert!(appr_prep.provenance.contains("clean-sender"));
        assert_eq!(appr_prep.pre_send_source_label, Some(pii_label.clone()));

        let (_, mut appr_commit) = mgr
            .stage_commit_transition(appr_prep, "model-h1".to_string(), 27)
            .unwrap();
        batch
            .set_meta_batch(appr_commit.take_meta_entries())
            .unwrap();
        mgr.commit_staged_taint(appr_commit);

        // 5. Durable restart recovery preserves `ObjectKey::Message(...)`, `provenance`, and
        //    `pre_send_source_label` for replay inspection.
        drop(mgr);
        drop(batch);
        drop(log);
        let log2 = Arc::new(dogwood_local_engine::DurableLog::open(&db_path).unwrap());
        let rec2 =
            crate::engine::recover_from_log(&log2, 100, crate::engine::RetentionConfig::default())
                .unwrap();
        let batch2 = Arc::new(BatchLog::start(Arc::clone(&log2), &rec2, 16).unwrap());
        let reopened = TaintManager::open_recovered(
            RuntimeControlsConfig::default(),
            store,
            rec2.taint_state,
            batch2,
            approval_key,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        {
            let locked = reopened.read_locked();
            let held_rec = locked
                .state
                .get_object(&ObjectKey::Message(held_sha.clone()))
                .expect("held pre-send message must survive restart");
            assert!(held_rec.explicitly_declassified);
            assert!(held_rec.provenance.contains("coder"));
            assert_eq!(held_rec.pre_send_source_label, Some(env_label));

            let appr_rec = locked
                .state
                .get_object(&ObjectKey::Message(appr_sha.clone()))
                .expect("approved pre-send message must survive restart");
            assert!(appr_rec.explicitly_declassified);
            assert!(appr_rec.provenance.contains("clean-sender"));
            assert_eq!(appr_rec.pre_send_source_label, Some(pii_label));
        }
    }

    #[test]
    fn structured_taint_alerts_persist_and_recover_alongside_legacy_string_alerts() {
        // Legacy string-only persisted alerts recover cleanly into `TaintAlert::legacy`.
        let legacy_json = br#"{"v":1,"alerts":["legacy-raw-alert","fs_read_declass_toctou: agent 'a1' task 't1' path '/x' post-read hash drift detected"]}"#;
        let recovered = deserialize_alerts(legacy_json).expect("legacy string alerts must decode");
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0], TaintAlert::legacy("legacy-raw-alert"));
        assert!(!recovered[0].has_structured_scope());
        assert_eq!(
            recovered[1].message,
            "fs_read_declass_toctou: agent 'a1' task 't1' path '/x' post-read hash drift detected"
        );

        // Structured alerts persist `(agent_id, workspace_id, task_id)` losslessly.
        let mut structured = VecDeque::new();
        structured.push_back(TaintAlert::new(
            "task 't-shared' exceeded max_task_ttl (60s) and entered quarantine",
            Some("agent-a".to_string()),
            Some("ws-1".to_string()),
            Some("t-shared".to_string()),
        ));
        let bytes = serialize_alerts(&structured).expect("serialize structured alerts");
        let decoded = deserialize_alerts(&bytes).expect("deserialize structured alerts");
        assert_eq!(decoded, structured);
        assert_eq!(decoded[0].agent_id.as_deref(), Some("agent-a"));
        assert_eq!(decoded[0].workspace_id.as_deref(), Some("ws-1"));
        assert_eq!(decoded[0].task_id.as_deref(), Some("t-shared"));
    }
}
