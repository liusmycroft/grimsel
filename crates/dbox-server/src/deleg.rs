//! Multi-hop chained-HMAC delegation management, obligation tracking, fanout accounting,
//! real-time risk propagation, and stateless non-temporal upstream policy re-evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ApiError, CloseTaskResponse, DelegationCaveat, DelegationScope,
    DelegationToken, IssueDelegationRequest, IssueDelegationResponse, KIND_REQUEST, NodeIdentity,
    PRINCIPAL_TYPE, RESOURCE_TYPE, RootDelegationParams, Value, VerifiedDelegation, build_event,
    error_code, random_nonce_hex, tag_matches,
};
use dogwood_language::cedar::Schema;
use dogwood_language::{
    Authorizer, Decision, Error as DogwoodError, Event, EventSignature, IdSource, MirrorRule,
    ParsedPolicySet, PolicyIdErrorKind, TemporalBindings, TemporalEngine, TemporalField, Validator,
};
use serde::{Deserialize, Serialize};

use crate::NANOS_PER_SEC;
#[cfg(test)]
use crate::engine::RetentionConfig;
use crate::engine::{BatchLog, RecoveredDelegationState};
use crate::pdp::{ObligationSnapshot, SecurityBenchOptions, SecuritySnapshot};
use crate::schema::{BoxSchemas, DboxDelegationCtx};

/// Durable log metadata key storing lightweight delegation core state (or legacy monolithic blob).
pub(crate) const META_DELEGATION_STATE: &str = "dbox.deleg.state";
/// Durable log metadata key prefix for 64-bucket FNV-1a sharded delegation tasks & obligations.
pub(crate) const META_DELEGATION_BUCKET_PREFIX: &str = "dbox.deleg.bucket.";
/// Fixed number of deterministic FNV-1a delegation shards (`dbox.deleg.bucket.00..63`).
pub(crate) const DELEG_BUCKET_COUNT: usize = 64;

const DELEG_SHARDED_VERSION: u8 = 2;
const DEFAULT_ACTIVE_KID: &str = "k1";
const DEFAULT_RISK_THRESHOLD: u32 = 3;
const DEFAULT_RISK_WINDOW_NS: i64 = 3_600 * NANOS_PER_SEC;
const INTEG_DEFECT_MIN_RISK: u32 = 2;
pub(crate) const QUARANTINED_RISK: u32 = 100;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

/// Returns the durable metadata key for delegation shard `idx` (`0..64`).
pub(crate) fn deleg_bucket_key(idx: usize) -> String {
    debug_assert!(idx < DELEG_BUCKET_COUNT);
    format!("{META_DELEGATION_BUCKET_PREFIX}{idx:02}")
}

/// Parses a `dbox.deleg.bucket.NN` metadata key, accepting strictly two ASCII digits `< 64`.
pub(crate) fn parse_deleg_bucket_key(key: &str) -> Option<usize> {
    let suffix = key.strip_prefix(META_DELEGATION_BUCKET_PREFIX)?;
    if suffix.len() != 2 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = suffix.parse::<usize>().ok()?;
    (idx < DELEG_BUCKET_COUNT).then_some(idx)
}

fn deleg_bucket_idx(key: &str) -> usize {
    let mut hash = FNV1A_OFFSET_BASIS;
    for &b in key.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    (hash as usize) & (DELEG_BUCKET_COUNT - 1)
}

/// Configuration for multi-hop delegation signing, verification, and enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationConfig {
    /// Key identifier (`kid`) used when signing newly issued root delegation tokens.
    pub active_kid: String,
    /// Map of key identifiers to HMAC-SHA256 key bytes; supports dual-window key rotation
    /// where retired keys remain available for verification without signing new tokens.
    pub keys: BTreeMap<String, Vec<u8>>,
    /// Service agents configured with `ambient = false` that must present a valid
    /// delegation token on every request.
    pub non_ambient_agents: BTreeSet<String>,
    /// Risk score threshold at or above which delegated requests are denied (default: `3`).
    pub risk_threshold: u32,
    /// Sliding window duration in nanoseconds after which idle `@risk` hit scores decay to zero
    /// (default: 1 hour). Non-positive values disable time-based decay.
    pub risk_window_ns: i64,
}

impl Default for DelegationConfig {
    fn default() -> Self {
        Self {
            active_kid: DEFAULT_ACTIVE_KID.to_string(),
            keys: BTreeMap::new(),
            non_ambient_agents: BTreeSet::new(),
            risk_threshold: DEFAULT_RISK_THRESHOLD,
            risk_window_ns: DEFAULT_RISK_WINDOW_NS,
        }
    }
}

impl DelegationConfig {
    /// Creates a [`DelegationConfig`] with `kid` set as [`Self::active_kid`] and registered
    /// in [`Self::keys`].
    pub fn with_key(kid: impl Into<String>, key: Vec<u8>) -> Self {
        let active_kid = kid.into();
        let mut keys = BTreeMap::new();
        keys.insert(active_kid.clone(), key);
        Self {
            active_kid,
            keys,
            ..Self::default()
        }
    }

    /// Registers an additional verification-only key without changing [`Self::active_kid`].
    pub fn add_verify_key(mut self, kid: impl Into<String>, key: Vec<u8>) -> Self {
        self.keys.insert(kid.into(), key);
        self
    }

    /// Marks `agent_id` as a non-ambient (`ambient = false`) service agent.
    pub fn with_non_ambient(mut self, agent_id: impl Into<String>) -> Self {
        self.non_ambient_agents.insert(agent_id.into());
        self
    }

    /// Sets the sliding decay window (in nanoseconds) for `@risk` hit scores.
    pub fn with_risk_window_ns(mut self, window_ns: i64) -> Self {
        self.risk_window_ns = window_ns;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TaskRecord {
    origin: String,
    nonce: String,
    open: bool,
    opened_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed_ns: Option<i64>,
    expires_at_ns: i64,
    max_fanout: u32,
    max_total: u32,
    #[serde(default)]
    clearance: Vec<String>,
    #[serde(default)]
    total_derived: u32,
    #[serde(default)]
    fanout_children: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObligationRecord {
    task_id: String,
    encoded_token: String,
    tail_sig_hex: String,
    opened_ns: i64,
    closed: bool,
    #[serde(default)]
    propagated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_caveat_expires_at_ns: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct RiskEntry {
    score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_hit_ns: Option<i64>,
}

impl<'de> Deserialize<'de> for RiskEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RiskWire {
            Legacy(u32),
            Windowed {
                score: u32,
                #[serde(default)]
                last_hit_ns: Option<i64>,
            },
        }
        match RiskWire::deserialize(deserializer)? {
            RiskWire::Legacy(score) => Ok(Self {
                score,
                last_hit_ns: None,
            }),
            RiskWire::Windowed { score, last_hit_ns } => Ok(Self { score, last_hit_ns }),
        }
    }
}

fn is_risk_expired(entry: &RiskEntry, now_ns: i64, risk_window_ns: i64) -> bool {
    risk_window_ns > 0
        && entry
            .last_hit_ns
            .is_some_and(|hit_ns| now_ns.saturating_sub(hit_ns) > risk_window_ns)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegCoreState {
    version: u8,
    bucket_count: u16,
    nonempty_buckets: u64,
    #[serde(default)]
    revoked_nonces: BTreeSet<String>,
    #[serde(default)]
    risk_scores: BTreeMap<String, RiskEntry>,
    #[serde(default)]
    quarantined_agents: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    task_ttl_quarantined_agents: BTreeSet<String>,
}

impl Default for DelegCoreState {
    fn default() -> Self {
        Self {
            version: DELEG_SHARDED_VERSION,
            bucket_count: DELEG_BUCKET_COUNT as u16,
            nonempty_buckets: 0,
            revoked_nonces: BTreeSet::new(),
            risk_scores: BTreeMap::new(),
            quarantined_agents: BTreeSet::new(),
            task_ttl_quarantined_agents: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegCoreOrLegacyWire {
    #[serde(default)]
    version: Option<u8>,
    #[serde(default)]
    bucket_count: Option<u16>,
    #[serde(default)]
    nonempty_buckets: Option<u64>,
    #[serde(default)]
    tasks: BTreeMap<String, TaskRecord>,
    #[serde(default)]
    obligations: BTreeMap<String, Vec<ObligationRecord>>,
    #[serde(default)]
    revoked_nonces: BTreeSet<String>,
    #[serde(default)]
    risk_scores: BTreeMap<String, RiskEntry>,
    #[serde(default)]
    quarantined_agents: BTreeSet<String>,
    #[serde(default)]
    task_ttl_quarantined_agents: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegBucketState {
    #[serde(default)]
    tasks: BTreeMap<String, TaskRecord>,
    #[serde(default)]
    obligations: BTreeMap<String, Vec<ObligationRecord>>,
}

impl DelegBucketState {
    fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.obligations.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DelegState {
    core: Arc<DelegCoreState>,
    buckets: [Arc<DelegBucketState>; DELEG_BUCKET_COUNT],
}

impl Default for DelegState {
    fn default() -> Self {
        let empty = Arc::new(DelegBucketState::default());
        Self {
            core: Arc::new(DelegCoreState::default()),
            buckets: std::array::from_fn(|_| Arc::clone(&empty)),
        }
    }
}

impl DelegState {
    fn compute_nonempty_buckets(&self) -> u64 {
        let mut mask = 0u64;
        for (i, bucket) in self.buckets.iter().enumerate() {
            if !bucket.is_empty() {
                mask |= 1u64 << i;
            }
        }
        mask
    }

    fn get_task(&self, task_id: &str) -> Option<&TaskRecord> {
        self.buckets[deleg_bucket_idx(task_id)].tasks.get(task_id)
    }

    fn contains_task(&self, task_id: &str) -> bool {
        self.get_task(task_id).is_some()
    }

    fn get_obligations(&self, agent_id: &str) -> Option<&Vec<ObligationRecord>> {
        self.buckets[deleg_bucket_idx(agent_id)]
            .obligations
            .get(agent_id)
    }
}

struct StagedDelegMut {
    state: DelegState,
    dirty_core: bool,
    dirty_buckets: u64,
}

impl StagedDelegMut {
    fn from_state(state: &DelegState) -> Self {
        Self {
            state: state.clone(),
            dirty_core: false,
            dirty_buckets: 0,
        }
    }

    fn core_mut(&mut self) -> &mut DelegCoreState {
        self.dirty_core = true;
        Arc::make_mut(&mut self.state.core)
    }

    fn bucket_mut(&mut self, idx: usize) -> &mut DelegBucketState {
        self.dirty_buckets |= 1u64 << idx;
        Arc::make_mut(&mut self.state.buckets[idx])
    }

    fn prune_expired_temp_state(&mut self, now_ns: i64, retention_ns: i64, risk_window_ns: i64) {
        let buffer_ns = retention_ns.max(0);
        let nonempty = self.state.compute_nonempty_buckets();

        // 1. Prune inactive obligations only in buckets that actually contain one.
        let mut ob_dirty_buckets = 0u64;
        for idx in 0..DELEG_BUCKET_COUNT {
            if (nonempty & (1u64 << idx)) == 0 {
                continue;
            }
            let has_inactive = self.state.buckets[idx].obligations.values().any(|records| {
                records.is_empty()
                    || records
                        .iter()
                        .any(|ob| !is_obligation_active(&self.state, ob, now_ns))
            });
            if has_inactive {
                ob_dirty_buckets |= 1u64 << idx;
            }
        }
        if ob_dirty_buckets != 0 {
            let snapshot = self.state.clone();
            for idx in 0..DELEG_BUCKET_COUNT {
                if (ob_dirty_buckets & (1u64 << idx)) == 0 {
                    continue;
                }
                let bucket = self.bucket_mut(idx);
                bucket.obligations.retain(|_, records| {
                    records.retain(|ob| is_obligation_active(&snapshot, ob, now_ns));
                    !records.is_empty()
                });
            }
        }

        // 2. Reclaim ALL expired tasks past `expires_at_ns + buffer_ns` regardless of `task.open`,
        // and clear `fanout_children` on expired tasks within the buffer window.
        let mut reclaimed_nonces = Vec::new();
        for idx in 0..DELEG_BUCKET_COUNT {
            if (nonempty & (1u64 << idx)) == 0 {
                continue;
            }
            let needs_task_prune = self.state.buckets[idx].tasks.values().any(|task| {
                now_ns > task.expires_at_ns.saturating_add(buffer_ns)
                    || (now_ns > task.expires_at_ns && !task.fanout_children.is_empty())
            });
            if !needs_task_prune {
                continue;
            }
            let bucket = self.bucket_mut(idx);
            bucket.tasks.retain(|_, task| {
                if now_ns > task.expires_at_ns.saturating_add(buffer_ns) {
                    reclaimed_nonces.push(task.nonce.clone());
                    return false;
                }
                if now_ns > task.expires_at_ns {
                    task.fanout_children.clear();
                }
                true
            });
        }
        if reclaimed_nonces
            .iter()
            .any(|n| self.state.core.revoked_nonces.contains(n))
        {
            let core = self.core_mut();
            for nonce in reclaimed_nonces {
                core.revoked_nonces.remove(&nonce);
            }
        }

        // 3. Reclaim decayed risk scores past `risk_window_ns`.
        if self
            .state
            .core
            .risk_scores
            .values()
            .any(|entry| is_risk_expired(entry, now_ns, risk_window_ns))
        {
            self.core_mut()
                .risk_scores
                .retain(|_, entry| !is_risk_expired(entry, now_ns, risk_window_ns));
        }
    }
}

#[derive(Debug, Clone)]
struct DelegMetaTracker {
    core_persisted: bool,
    needs_full_shard_sync: bool,
    core_bytes: u64,
    bucket_bytes: [u64; DELEG_BUCKET_COUNT],
    legacy_bytes: u64,
}

impl Default for DelegMetaTracker {
    fn default() -> Self {
        Self {
            core_persisted: false,
            needs_full_shard_sync: false,
            core_bytes: 0,
            bucket_bytes: [0; DELEG_BUCKET_COUNT],
            legacy_bytes: 0,
        }
    }
}

impl DelegMetaTracker {
    fn apply(&mut self, update: &StagedDelegSizeUpdate) {
        if let Some(cb) = update.core {
            self.core_persisted = true;
            self.core_bytes = cb;
        }
        for &(idx, bb) in &update.buckets {
            self.bucket_bytes[idx] = bb;
        }
        if update.cleared_full_sync {
            self.needs_full_shard_sync = false;
        }
    }

    fn total_bytes(&self, nonempty_buckets: u64) -> u64 {
        if self.core_persisted {
            let active_bucket_bytes: u64 = self
                .bucket_bytes
                .iter()
                .enumerate()
                .filter(|&(idx, _)| (nonempty_buckets & (1u64 << idx)) != 0)
                .map(|(_, &b)| b)
                .sum();
            self.core_bytes.saturating_add(active_bucket_bytes)
        } else {
            self.legacy_bytes
        }
    }
}

#[derive(Debug, Clone)]
struct StagedDelegSizeUpdate {
    core: Option<u64>,
    buckets: Vec<(usize, u64)>,
    cleared_full_sync: bool,
}

struct LockedDelegState {
    state: DelegState,
    tracker: DelegMetaTracker,
}

/// Staged `(parent_sig, child_sig)` fanout edges validated during read-only evaluation and
/// committed atomically inside the post-decision `set_meta_batch` transaction upon `Allow`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PendingFanout {
    edges_by_task: BTreeMap<String, Vec<(String, String)>>,
}

impl PendingFanout {
    /// Returns `true` when no new fanout edges were staged during evaluation.
    pub(crate) fn is_empty(&self) -> bool {
        self.edges_by_task.is_empty()
    }
}

/// Result of evaluating delegation tokens, obligations, risk, upstream policies, and clearance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DelegationEvalOutcome {
    /// Context record exposed as `context.dbox.delegation`, or `None` for direct requests.
    pub(crate) delegation_ctx: Option<DboxDelegationCtx>,
    /// Maximum real-time risk score across the caller and all upstream delegation principals.
    pub(crate) risk: u32,
    /// Primary task identifier associated with the evaluated delegation context, if any.
    pub(crate) task_id: Option<String>,
    /// All distinct task identifiers across the presented token and every active obligation.
    pub(crate) task_ids: Vec<String>,
    /// Whether the request falls within the scope intersection of every active delegation layer.
    pub(crate) in_scope: bool,
    /// Whether every upstream principal on the chain passes stateless non-temporal `Cedar_nt`.
    pub(crate) chain_policies_ok: bool,
    /// Whether the resource confidentiality tags are covered by the delegation origin clearance.
    pub(crate) clearance_ok: bool,
    /// Combined diagnostic reason when delegation constraints deny the request.
    pub(crate) deny_reason: Option<String>,
    /// Newly validated fanout edges deferred until `Allow` for atomic `set_meta_batch` commit.
    pub(crate) pending_fanout: PendingFanout,
}

impl DelegationEvalOutcome {
    /// Constructs a direct (non-delegated) evaluation outcome carrying `agent_risk`.
    pub(crate) fn direct(agent_risk: u32) -> Self {
        Self {
            delegation_ctx: None,
            risk: agent_risk,
            task_id: None,
            task_ids: Vec::new(),
            in_scope: true,
            chain_policies_ok: true,
            clearance_ok: true,
            deny_reason: None,
            pending_fanout: PendingFanout::default(),
        }
    }
}

struct NoopTemporalEngine;

impl TemporalEngine for NoopTemporalEngine {
    fn prepare(
        &mut self,
        leaves: &[TemporalField],
        _schema: &Schema,
        _events: &[EventSignature],
    ) -> Result<(), DogwoodError> {
        if !leaves.is_empty() {
            return Err(DogwoodError::PolicyUpdateUnsupported(
                "stateless non-temporal authorizer cannot accept temporal leaves",
            ));
        }
        Ok(())
    }

    fn observe(&mut self, _event: &Event) {}

    fn evaluate(&mut self) -> Result<TemporalBindings, String> {
        Ok(TemporalBindings::new())
    }
}

struct TokenSnapshot {
    clearance: Vec<String>,
    base_risk: u32,
}

struct SingleEval {
    delegation_ctx: DboxDelegationCtx,
    task_id: String,
    risk: u32,
    in_scope: bool,
    chain_policies_ok: bool,
    clearance_ok: bool,
    deny_reason: Option<String>,
}

/// Staged delegation metadata mutation awaiting atomic durable commit before in-memory publication.
pub(crate) struct StagedDelegCommit {
    state: DelegState,
    meta_entries: Option<Vec<(String, Vec<u8>)>>,
    size_update: StagedDelegSizeUpdate,
}

impl StagedDelegCommit {
    /// Takes all dirty `(meta_key, serialized_bytes)` entries for inclusion in an atomic
    /// [`BatchLog::set_meta_batch`] or [`BatchLog::append_bytes_with_meta`] commit.
    pub(crate) fn take_meta_entries(&mut self) -> Vec<(String, Vec<u8>)> {
        self.meta_entries
            .take()
            .expect("staged delegation metadata entries already consumed")
    }
}

struct CedarNtState {
    authorizer: Option<Authorizer>,
    fail_closed_empty: bool,
}

/// Manages persistent delegation tasks, obligations, revocation, fanout limits, risk scores,
/// and stateless non-temporal upstream policy re-evaluation (`Cedar_nt`).
pub(crate) struct DelegationManager {
    config: DelegationConfig,
    log: Arc<BatchLog>,
    schemas: RwLock<Arc<BoxSchemas>>,
    locked: RwLock<LockedDelegState>,
    cedar_nt: Mutex<CedarNtState>,
    retention_ns: i64,
    bench_options: SecurityBenchOptions,
    persisted_bytes: AtomicU64,
}

impl DelegationManager {
    /// Opens a [`DelegationManager`] with default retention and production security options.
    #[cfg(test)]
    pub(crate) fn open(
        config: DelegationConfig,
        persisted_bytes: Option<Vec<u8>>,
        log: impl Into<Arc<BatchLog>>,
        schemas: BoxSchemas,
        initial_policy_source: &str,
    ) -> Result<Self, String> {
        Self::open_recovered(
            config,
            RecoveredDelegationState {
                core_or_legacy: persisted_bytes,
                buckets: Vec::new(),
            },
            log,
            Arc::new(schemas),
            initial_policy_source,
            RetentionConfig::default().retention_ns,
            SecurityBenchOptions::default(),
        )
    }

    /// Opens a [`DelegationManager`] from recovered durable metadata (sharded v2 or legacy v1),
    /// failing closed if any persisted metadata key is corrupt, missing, or misplaced.
    pub(crate) fn open_recovered(
        config: DelegationConfig,
        recovered: RecoveredDelegationState,
        log: impl Into<Arc<BatchLog>>,
        schemas: Arc<BoxSchemas>,
        initial_policy_source: &str,
        retention_ns: i64,
        bench_options: SecurityBenchOptions,
    ) -> Result<Self, String> {
        let (state, tracker) = match (recovered.core_or_legacy, recovered.buckets) {
            (None, buckets) if buckets.is_empty() => {
                (DelegState::default(), DelegMetaTracker::default())
            }
            (None, _) => {
                return Err(format!(
                    "corrupt persisted delegation state: found bucket metadata without `{META_DELEGATION_STATE}`"
                ));
            }
            (Some(bytes), buckets) => {
                let wire: DelegCoreOrLegacyWire = serde_json::from_slice(&bytes)
                    .map_err(|err| format!("corrupt `{META_DELEGATION_STATE}` metadata: {err}"))?;
                match wire.version {
                    None | Some(1) => {
                        // Legacy monolithic single-blob format -> transparently upgrade on write.
                        if !buckets.is_empty()
                            || wire.nonempty_buckets.is_some()
                            || wire.bucket_count.is_some()
                        {
                            return Err(format!(
                                "corrupt `{META_DELEGATION_STATE}` metadata: legacy state mixed with sharded fields"
                            ));
                        }
                        let mut raw_buckets: [DelegBucketState; DELEG_BUCKET_COUNT] =
                            std::array::from_fn(|_| DelegBucketState::default());
                        for (tid, task) in wire.tasks {
                            let idx = deleg_bucket_idx(&tid);
                            raw_buckets[idx].tasks.insert(tid, task);
                        }
                        for (agent, mut records) in wire.obligations {
                            for ob in &mut records {
                                validate_or_backfill_obligation_expiry(ob)?;
                            }
                            let idx = deleg_bucket_idx(&agent);
                            raw_buckets[idx].obligations.insert(agent, records);
                        }
                        let arr = raw_buckets.map(Arc::new);
                        let mut nonempty_buckets = 0u64;
                        for (i, b) in arr.iter().enumerate() {
                            if !b.is_empty() {
                                nonempty_buckets |= 1u64 << i;
                            }
                        }
                        let core = DelegCoreState {
                            version: DELEG_SHARDED_VERSION,
                            bucket_count: DELEG_BUCKET_COUNT as u16,
                            nonempty_buckets,
                            revoked_nonces: wire.revoked_nonces,
                            risk_scores: wire.risk_scores,
                            quarantined_agents: wire.quarantined_agents,
                            task_ttl_quarantined_agents: wire.task_ttl_quarantined_agents,
                        };
                        let tracker = DelegMetaTracker {
                            core_persisted: false,
                            needs_full_shard_sync: true,
                            core_bytes: 0,
                            bucket_bytes: [0; DELEG_BUCKET_COUNT],
                            legacy_bytes: bytes.len() as u64,
                        };
                        (
                            DelegState {
                                core: Arc::new(core),
                                buckets: arr,
                            },
                            tracker,
                        )
                    }
                    Some(DELEG_SHARDED_VERSION) => {
                        if !wire.tasks.is_empty() || !wire.obligations.is_empty() {
                            return Err(format!(
                                "corrupt `{META_DELEGATION_STATE}` metadata: sharded core must not embed tasks or obligations"
                            ));
                        }
                        if wire.bucket_count != Some(DELEG_BUCKET_COUNT as u16) {
                            return Err(format!(
                                "corrupt persisted delegation state: unsupported bucket_count {:?} (expected {DELEG_BUCKET_COUNT})",
                                wire.bucket_count
                            ));
                        }
                        let Some(expected_mask) = wire.nonempty_buckets else {
                            return Err(format!(
                                "corrupt `{META_DELEGATION_STATE}` metadata: missing nonempty_buckets"
                            ));
                        };
                        let mut tracker = DelegMetaTracker {
                            core_persisted: true,
                            needs_full_shard_sync: false,
                            core_bytes: bytes.len() as u64,
                            bucket_bytes: [0; DELEG_BUCKET_COUNT],
                            legacy_bytes: 0,
                        };
                        let empty_bucket = Arc::new(DelegBucketState::default());
                        let mut arr: [Arc<DelegBucketState>; DELEG_BUCKET_COUNT] =
                            std::array::from_fn(|_| Arc::clone(&empty_bucket));
                        let mut present = [false; DELEG_BUCKET_COUNT];
                        for (idx, bucket_bytes) in buckets {
                            if idx >= DELEG_BUCKET_COUNT {
                                return Err(format!(
                                    "corrupt persisted delegation state: bucket index {idx} out of range"
                                ));
                            }
                            if present[idx] {
                                return Err(format!(
                                    "corrupt persisted delegation state: duplicate bucket {idx:02}"
                                ));
                            }
                            let mut decoded = deserialize_deleg_bucket(&bucket_bytes, idx)?;
                            for records in decoded.obligations.values_mut() {
                                for ob in records.iter_mut() {
                                    validate_or_backfill_obligation_expiry(ob)?;
                                }
                            }
                            tracker.bucket_bytes[idx] = bucket_bytes.len() as u64;
                            arr[idx] = Arc::new(decoded);
                            present[idx] = true;
                        }
                        for idx in 0..DELEG_BUCKET_COUNT {
                            let expected_nonempty = (expected_mask & (1u64 << idx)) != 0;
                            let actual_nonempty = !arr[idx].is_empty();
                            if expected_nonempty && (!present[idx] || !actual_nonempty) {
                                return Err(format!(
                                    "corrupt persisted delegation state: missing non-empty delegation bucket {idx:02} (`{}`)",
                                    deleg_bucket_key(idx)
                                ));
                            }
                            if !expected_nonempty && actual_nonempty {
                                return Err(format!(
                                    "corrupt persisted delegation state: unexpected non-empty delegation bucket {idx:02} (`{}`) not recorded in nonempty_buckets",
                                    deleg_bucket_key(idx)
                                ));
                            }
                        }
                        let core = DelegCoreState {
                            version: DELEG_SHARDED_VERSION,
                            bucket_count: DELEG_BUCKET_COUNT as u16,
                            nonempty_buckets: expected_mask,
                            revoked_nonces: wire.revoked_nonces,
                            risk_scores: wire.risk_scores,
                            quarantined_agents: wire.quarantined_agents,
                            task_ttl_quarantined_agents: wire.task_ttl_quarantined_agents,
                        };
                        (
                            DelegState {
                                core: Arc::new(core),
                                buckets: arr,
                            },
                            tracker,
                        )
                    }
                    Some(other) => {
                        return Err(format!(
                            "unsupported persisted delegation state version {other} (expected {DELEG_SHARDED_VERSION})"
                        ));
                    }
                }
            }
        };
        let cedar_nt = build_non_temporal_authorizer(initial_policy_source, &schemas)?;
        let initial_bytes = tracker.total_bytes(state.core.nonempty_buckets);
        Ok(Self {
            config,
            log: log.into(),
            schemas: RwLock::new(schemas),
            locked: RwLock::new(LockedDelegState { state, tracker }),
            cedar_nt: Mutex::new(cedar_nt),
            retention_ns: retention_ns.max(0),
            bench_options,
            persisted_bytes: AtomicU64::new(initial_bytes),
        })
    }

    fn finalize_staged(
        &self,
        mut staged: StagedDelegMut,
        tracker: &DelegMetaTracker,
    ) -> Result<StagedDelegCommit, ApiError> {
        let new_nonempty = staged.state.compute_nonempty_buckets();
        let nonempty_changed = staged.state.core.nonempty_buckets != new_nonempty;
        if nonempty_changed {
            staged.core_mut().nonempty_buckets = new_nonempty;
        }

        let mut dirty_core = staged.dirty_core
            || nonempty_changed
            || !tracker.core_persisted
            || tracker.needs_full_shard_sync;
        let mut dirty_buckets = staged.dirty_buckets;
        if tracker.needs_full_shard_sync {
            dirty_buckets |= new_nonempty;
        }
        if !dirty_core && dirty_buckets == 0 {
            dirty_core = true;
        }

        let dirty_bucket_count = dirty_buckets.count_ones() as usize;
        let mut entries = Vec::with_capacity(usize::from(dirty_core) + dirty_bucket_count);
        let core_size = if dirty_core {
            let bytes = serialize_deleg_core(&staged.state.core)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            let len = bytes.len() as u64;
            entries.push((META_DELEGATION_STATE.to_string(), bytes));
            Some(len)
        } else {
            None
        };
        let mut bucket_sizes = Vec::with_capacity(dirty_bucket_count);
        if dirty_buckets != 0 {
            for (idx, bucket) in staged.state.buckets.iter().enumerate() {
                if (dirty_buckets & (1u64 << idx)) != 0 {
                    let bytes = serialize_deleg_bucket(bucket)
                        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                    let len = bytes.len() as u64;
                    entries.push((deleg_bucket_key(idx), bytes));
                    bucket_sizes.push((idx, len));
                }
            }
        }
        Ok(StagedDelegCommit {
            state: staged.state,
            meta_entries: Some(entries),
            size_update: StagedDelegSizeUpdate {
                core: core_size,
                buckets: bucket_sizes,
                cleared_full_sync: tracker.needs_full_shard_sync,
            },
        })
    }

    /// Returns the latest persisted delegation metadata size in bytes.
    pub(crate) fn persisted_bytes(&self) -> u64 {
        self.persisted_bytes.load(Ordering::Relaxed)
    }

    /// Populates read-only normalized delegation state fields in `out` for differential
    /// verification.
    pub(crate) fn populate_security_snapshot(&self, now_ns: i64, out: &mut SecuritySnapshot) {
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        let mut open_tasks = BTreeSet::new();
        let mut closed_tasks = BTreeSet::new();
        for bucket in &state.buckets {
            for (task_id, task) in &bucket.tasks {
                if task.open
                    && now_ns <= task.expires_at_ns
                    && !state.core.revoked_nonces.contains(&task.nonce)
                {
                    open_tasks.insert(task_id.clone());
                } else {
                    closed_tasks.insert(task_id.clone());
                }
            }
        }
        out.open_tasks.extend(open_tasks);
        out.closed_tasks.extend(closed_tasks);
        if !self.bench_options.disable_obligations {
            for bucket in &state.buckets {
                for (agent_id, records) in &bucket.obligations {
                    let mut snapshots = Vec::new();
                    for ob in records {
                        if !is_obligation_active(state, ob, now_ns) {
                            continue;
                        }
                        let Some(task) = state.get_task(&ob.task_id) else {
                            continue;
                        };
                        let decoded = DelegationToken::decode(&ob.encoded_token).ok();
                        let origin_agent = decoded
                            .as_ref()
                            .map_or_else(|| task.origin.clone(), |t| t.origin.clone());
                        let origin_group = decoded
                            .as_ref()
                            .and_then(|t| t.origin_group.clone())
                            .unwrap_or_default();
                        let clearance_patterns: Vec<String> = task
                            .clearance
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        let max_remaining_hops = decoded.as_ref().map_or(0, |t| {
                            t.max_hops
                                .saturating_sub(u8::try_from(t.caveats.len()).unwrap_or(u8::MAX))
                        });
                        let mut risk_score = persisted_subject_risk(
                            state,
                            &origin_agent,
                            now_ns,
                            self.config.risk_window_ns,
                        )
                        .max(persisted_subject_risk(
                            state,
                            agent_id,
                            now_ns,
                            self.config.risk_window_ns,
                        ));
                        if let Some(ref tok) = decoded {
                            for caveat in &tok.caveats {
                                risk_score = risk_score.max(persisted_subject_risk(
                                    state,
                                    &caveat.to_agent,
                                    now_ns,
                                    self.config.risk_window_ns,
                                ));
                            }
                        }
                        let expires_at_ns = ob
                            .last_caveat_expires_at_ns
                            .map_or(task.expires_at_ns, |exp| exp.min(task.expires_at_ns));
                        snapshots.push(ObligationSnapshot {
                            task_id: ob.task_id.clone(),
                            root_nonce: task.nonce.clone(),
                            origin_agent,
                            origin_group,
                            clearance_patterns,
                            max_remaining_hops,
                            risk_score,
                            expires_at_ns,
                        });
                    }
                    if !snapshots.is_empty() {
                        snapshots.sort();
                        out.active_obligations.insert(agent_id.clone(), snapshots);
                    }
                }
            }
        }
        out.revoked_nonces = state.core.revoked_nonces.iter().cloned().collect();
    }

    /// Rebuilds the stateless non-temporal `Cedar_nt` authorizer from `policy_source`
    /// using the currently active schema.
    pub(crate) fn update_policy(&self, policy_source: &str) -> Result<(), String> {
        let schemas = Arc::clone(&read_lock(&self.schemas));
        let updated = build_non_temporal_authorizer(policy_source, &schemas)?;
        *self.cedar_nt.lock().unwrap_or_else(|err| err.into_inner()) = updated;
        Ok(())
    }

    /// Atomically updates the active schema and rebuilds the stateless non-temporal `Cedar_nt`
    /// authorizer against the new schema and `policy_source`.
    pub(crate) fn update_schemas_and_policy(
        &self,
        schemas: Arc<BoxSchemas>,
        policy_source: &str,
    ) -> Result<(), String> {
        let updated = build_non_temporal_authorizer(policy_source, &schemas)?;
        *write_lock(&self.schemas) = schemas;
        *self.cedar_nt.lock().unwrap_or_else(|err| err.into_inner()) = updated;
        Ok(())
    }

    /// Issues a signed root delegation token and durably records its `TaskRecord` together with
    /// an initial active obligation bound to `req.to_agent`.
    #[cfg(test)]
    pub(crate) fn issue_root(
        &self,
        req: IssueDelegationRequest,
        now_ns: i64,
    ) -> Result<IssueDelegationResponse, ApiError> {
        let (resp, mut commit) = self.stage_issue_root(req, now_ns)?;
        let entries = commit.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(commit);
        Ok(resp)
    }

    /// Stages issuing a signed root delegation token without writing to disk or mutating
    /// in-memory state, enabling single-transaction atomic commit with IFC task-parent metadata.
    pub(crate) fn stage_issue_root(
        &self,
        req: IssueDelegationRequest,
        now_ns: i64,
    ) -> Result<(IssueDelegationResponse, StagedDelegCommit), ApiError> {
        let key = self
            .config
            .keys
            .get(&self.config.active_kid)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "active delegation signing key '{}' is not configured",
                        self.config.active_kid
                    ),
                )
            })?;
        if req.scopes.is_empty() {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation scopes must not be empty",
            ));
        }
        for scope in &req.scopes {
            DelegationScope::parse(scope)
                .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))?;
        }
        if req.ttl_secs == 0 {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation ttl_secs must be positive",
            ));
        }
        let ttl_ns = i64::try_from(req.ttl_secs)
            .ok()
            .and_then(|secs| secs.checked_mul(NANOS_PER_SEC))
            .ok_or_else(|| {
                ApiError::new(
                    error_code::DELEGATION_INVALID,
                    "delegation ttl_secs overflow",
                )
            })?;
        let expires_at_ns = now_ns.checked_add(ttl_ns).ok_or_else(|| {
            ApiError::new(
                error_code::DELEGATION_INVALID,
                "delegation expires_at_ns overflow",
            )
        })?;

        let raw_parent = req
            .parent_task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if raw_parent == Some(req.task_id.as_str()) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("delegation task '{}' cannot be its own parent", req.task_id),
            ));
        }
        let parent_task_id = raw_parent.map(ToString::to_string);

        let nonce = random_nonce_hex();
        let to_agent = req.to_agent.clone();
        let to_group = req.to_group.clone();
        let token = DelegationToken::issue_root(
            key,
            RootDelegationParams {
                kid: self.config.active_kid.clone(),
                origin: req.origin.clone(),
                origin_group: req.origin_group.clone(),
                task_id: req.task_id.clone(),
                nonce: nonce.clone(),
                max_hops: req.max_hops,
                max_fanout: req.max_fanout,
                max_total: req.max_total,
                clearance: req.clearance.clone(),
                root_caveat: DelegationCaveat {
                    to_agent: req.to_agent,
                    to_group: req.to_group,
                    scopes: req.scopes,
                    expires_at_ns,
                    redelegate: req.redelegate,
                    cross_group_allowed: req.cross_group_allowed,
                },
            },
        )
        .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))?;
        let encoded = token
            .encode()
            .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))?;
        let tail_sig_hex = token.signature.clone();

        let record = TaskRecord {
            origin: req.origin,
            nonce: nonce.clone(),
            open: true,
            opened_ns: now_ns,
            closed_ns: None,
            expires_at_ns,
            max_fanout: req.max_fanout,
            max_total: req.max_total,
            clearance: req.clearance,
            total_derived: 0,
            fanout_children: BTreeMap::new(),
            parent_task_id: parent_task_id.clone(),
            workspace_id: Some(to_group),
        };
        let initial_obligation = ObligationRecord {
            task_id: req.task_id.clone(),
            encoded_token: encoded.clone(),
            tail_sig_hex,
            opened_ns: now_ns,
            closed: false,
            propagated: false,
            last_caveat_expires_at_ns: Some(expires_at_ns),
        };

        let guard = read_lock(&self.locked);
        if guard.state.contains_task(&req.task_id) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("delegation task '{}' already exists", req.task_id),
            ));
        }
        if let Some(ref parent_tid) = parent_task_id {
            let mut visited = BTreeSet::new();
            let mut cur = Some(parent_tid.as_str());
            while let Some(tid) = cur {
                if tid == req.task_id.as_str() || !visited.insert(tid.to_string()) {
                    return Err(ApiError::new(
                        error_code::DELEGATION_INVALID,
                        format!(
                            "parent_task_id '{parent_tid}' would create a cycle for task '{}'",
                            req.task_id
                        ),
                    ));
                }
                cur = guard
                    .state
                    .get_task(tid)
                    .and_then(|t| t.parent_task_id.as_deref());
            }
        }
        let mut staged = StagedDelegMut::from_state(&guard.state);
        staged.prune_expired_temp_state(now_ns, self.retention_ns, self.config.risk_window_ns);
        let task_bucket = deleg_bucket_idx(&req.task_id);
        staged
            .bucket_mut(task_bucket)
            .tasks
            .insert(req.task_id.clone(), record);
        if !self.bench_options.disable_obligations {
            let ob_bucket = deleg_bucket_idx(&to_agent);
            staged
                .bucket_mut(ob_bucket)
                .obligations
                .entry(to_agent)
                .or_default()
                .push(initial_obligation);
        }
        let commit = self.finalize_staged(staged, &guard.tracker)?;
        let resp = IssueDelegationResponse {
            delegation_permit: encoded.clone(),
            token: encoded,
            task_id: req.task_id,
            nonce,
            expires_at_ns,
        };
        Ok((resp, commit))
    }

    /// Validates an optional client-supplied `envelope.parent_task_id` against the authoritative
    /// server-registered `TaskRecord.parent_task_id`. Fails closed on any mismatch or forged parent.
    pub(crate) fn validate_envelope_parent_task_id(
        &self,
        task_id: &str,
        claimed_parent: Option<&str>,
    ) -> Result<(), ApiError> {
        let Some(claimed) = claimed_parent.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let locked = read_lock(&self.locked);
        let registered = locked
            .state
            .get_task(task_id)
            .and_then(|t| t.parent_task_id.as_deref());
        if registered != Some(claimed) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!(
                    "envelope.parent_task_id '{claimed}' does not match registered parent task for '{task_id}'"
                ),
            ));
        }
        Ok(())
    }

    /// Returns all known workspaces associated with `task_id` across its `TaskRecord` and active
    /// obligation chains (used to enforce workspace isolation for task-level `taint:endorse`).
    pub(crate) fn task_workspaces(&self, task_id: &str) -> BTreeSet<String> {
        let mut workspaces = BTreeSet::new();
        let locked = read_lock(&self.locked);
        if let Some(task) = locked.state.get_task(task_id)
            && let Some(ref ws) = task.workspace_id
        {
            workspaces.insert(ws.clone());
        }
        for bucket in &locked.state.buckets {
            for records in bucket.obligations.values() {
                for ob in records {
                    if ob.task_id == task_id
                        && let Ok(tok) = DelegationToken::decode(&ob.encoded_token)
                    {
                        if let Some(ref og) = tok.origin_group {
                            workspaces.insert(og.clone());
                        }
                        for c in &tok.caveats {
                            workspaces.insert(c.to_group.clone());
                        }
                    }
                }
            }
        }
        workspaces
    }

    /// Publishes a previously staged delegation mutation into in-memory state after durable commit.
    pub(crate) fn commit_staged_deleg(&self, staged: StagedDelegCommit) {
        let mut guard = write_lock(&self.locked);
        guard.state = staged.state;
        guard.tracker.apply(&staged.size_update);
        let total = guard.tracker.total_bytes(guard.state.core.nonempty_buckets);
        self.persisted_bytes.store(total, Ordering::Relaxed);
    }

    /// Stages closing `task_id` without writing to disk or mutating in-memory state.
    pub(crate) fn stage_close_task(
        &self,
        task_id: &str,
        now_ns: i64,
    ) -> Result<Option<(CloseTaskResponse, StagedDelegCommit)>, ApiError> {
        let (had_task, staged) = self.stage_close_task_with_ttl_cleanup(task_id, &[], now_ns)?;
        if !had_task {
            return Ok(None);
        }
        Ok(staged.map(|commit| {
            (
                CloseTaskResponse {
                    task_id: task_id.to_string(),
                    closed: true,
                },
                commit,
            )
        }))
    }

    /// Stages closing `task_id` (if present in delegation state) AND removing any agents in
    /// `clear_ttl_quarantined` from `task_ttl_quarantined_agents` in one atomic staged commit.
    /// Returns `(had_delegation_task, Option<StagedDelegCommit>)`.
    pub(crate) fn stage_close_task_with_ttl_cleanup(
        &self,
        task_id: &str,
        clear_ttl_quarantined: &[String],
        now_ns: i64,
    ) -> Result<(bool, Option<StagedDelegCommit>), ApiError> {
        let locked = read_lock(&self.locked);
        let existing_nonce = locked.state.get_task(task_id).map(|t| t.nonce.clone());
        let has_ttl_to_clear = clear_ttl_quarantined
            .iter()
            .any(|a| locked.state.core.task_ttl_quarantined_agents.contains(a));
        if existing_nonce.is_none() && !has_ttl_to_clear {
            return Ok((false, None));
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);

        let had_task = if let Some(nonce) = existing_nonce {
            staged.core_mut().revoked_nonces.insert(nonce);
            let nonempty = staged.state.compute_nonempty_buckets();
            for idx in 0..DELEG_BUCKET_COUNT {
                if (nonempty & (1u64 << idx)) == 0 {
                    continue;
                }
                let has_matching_ob = staged.state.buckets[idx]
                    .obligations
                    .values()
                    .any(|records| records.iter().any(|r| r.task_id == task_id && !r.closed));
                if has_matching_ob {
                    for records in staged.bucket_mut(idx).obligations.values_mut() {
                        for record in records.iter_mut() {
                            if record.task_id == task_id {
                                record.closed = true;
                            }
                        }
                    }
                }
            }
            let task_bucket = deleg_bucket_idx(task_id);
            if let Some(task) = staged.bucket_mut(task_bucket).tasks.get_mut(task_id) {
                task.open = false;
                task.closed_ns = Some(now_ns);
            }
            true
        } else {
            false
        };

        if has_ttl_to_clear {
            let core = staged.core_mut();
            for agent in clear_ttl_quarantined {
                core.task_ttl_quarantined_agents.remove(agent);
            }
        }
        staged.prune_expired_temp_state(now_ns, self.retention_ns, self.config.risk_window_ns);

        let commit = self.finalize_staged(staged, &tracker)?;
        Ok((had_task, Some(commit)))
    }

    /// Closes `task_id` if present, revoking its root nonce, closing all associated obligations,
    /// pruning expired temporary state, and persisting atomically.
    pub(crate) fn close_task_if_exists(
        &self,
        task_id: &str,
        now_ns: i64,
    ) -> Result<Option<CloseTaskResponse>, ApiError> {
        let Some((resp, mut staged)) = self.stage_close_task(task_id, now_ns)? else {
            return Ok(None);
        };
        let entries = staged.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(staged);
        Ok(Some(resp))
    }

    /// Closes `task_id`, revokes its root nonce, closes all associated obligations, and persists.
    #[allow(dead_code)]
    pub(crate) fn close_task(
        &self,
        task_id: &str,
        now_ns: i64,
    ) -> Result<CloseTaskResponse, ApiError> {
        self.close_task_if_exists(task_id, now_ns)?.ok_or_else(|| {
            ApiError::new(
                error_code::DELEGATION_INVALID,
                format!("unknown delegation task '{task_id}'"),
            )
        })
    }

    /// Returns `true` when `task_id` is an active, open, unrevoked, unexpired delegation task.
    pub(crate) fn is_task_open(&self, task_id: &str, now_ns: i64) -> bool {
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        state.get_task(task_id).is_some_and(|task| {
            task.open
                && now_ns <= task.expires_at_ns
                && !state.core.revoked_nonces.contains(&task.nonce)
        })
    }

    /// Returns `true` when `task_id` exists in delegation state and is closed, revoked, or expired.
    pub(crate) fn is_task_closed_or_revoked(&self, task_id: &str, now_ns: i64) -> bool {
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        state.get_task(task_id).is_some_and(|task| {
            !task.open
                || state.core.revoked_nonces.contains(&task.nonce)
                || now_ns > task.expires_at_ns
        })
    }

    /// Rejects closed, expired, or revoked delegation tasks and revoked token root nonces on
    /// `/v1/record` regardless of whether IFC taint tracking is enabled.
    pub(crate) fn ensure_tasks_not_closed_or_revoked(
        &self,
        task_ids: &[String],
        raw_token: Option<&str>,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        if let Some(raw) = raw_token {
            let token = DelegationToken::decode(raw)
                .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))?;
            if state.core.revoked_nonces.contains(&token.nonce) {
                return Err(ApiError::new(
                    error_code::DELEGATION_REVOKED,
                    "delegation token nonce has been revoked",
                ));
            }
            let Some(task) = state.get_task(&token.task_id) else {
                return Err(ApiError::new(
                    error_code::DELEGATION_REVOKED,
                    format!("delegation task '{}' is not active", token.task_id),
                ));
            };
            if !task.open || task.nonce != token.nonce {
                return Err(ApiError::new(
                    error_code::DELEGATION_REVOKED,
                    format!("delegation task '{}' is closed or revoked", token.task_id),
                ));
            }
            if now_ns > task.expires_at_ns {
                return Err(ApiError::new(
                    error_code::DELEGATION_REVOKED,
                    format!("delegation task '{}' has expired", token.task_id),
                ));
            }
        }
        for tid in task_ids {
            if tid == "default" {
                continue;
            }
            if let Some(task) = state.get_task(tid) {
                if !task.open || state.core.revoked_nonces.contains(&task.nonce) {
                    return Err(ApiError::new(
                        error_code::DELEGATION_REVOKED,
                        format!("delegation task '{tid}' is closed or revoked"),
                    ));
                }
                if now_ns > task.expires_at_ns {
                    return Err(ApiError::new(
                        error_code::DELEGATION_REVOKED,
                        format!("delegation task '{tid}' has expired"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when `agent_id` currently has at least one active delegation obligation.
    pub(crate) fn has_active_obligations(&self, agent_id: &str, now_ns: i64) -> bool {
        if self.bench_options.disable_obligations {
            return false;
        }
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        state.get_obligations(agent_id).is_some_and(|records| {
            records
                .iter()
                .any(|ob| is_obligation_active(state, ob, now_ns))
        })
    }

    /// Returns distinct active obligation task IDs currently bound to `agent_id` in encounter order.
    pub(crate) fn active_obligation_task_ids(&self, agent_id: &str, now_ns: i64) -> Vec<String> {
        if self.bench_options.disable_obligations {
            return Vec::new();
        }
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        if let Some(records) = state.get_obligations(agent_id) {
            for ob in records {
                if is_obligation_active(state, ob, now_ns) && seen.insert(ob.task_id.clone()) {
                    out.push(ob.task_id.clone());
                }
            }
        }
        out
    }

    /// Cryptographically verifies `encoded_token` (HMAC chain, monotonicity, acyclicity, expiry).
    pub(crate) fn verify_envelope_token(
        &self,
        encoded_token: &str,
        now_ns: i64,
    ) -> Result<VerifiedDelegation, ApiError> {
        let token = DelegationToken::decode(encoded_token)
            .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))?;
        token
            .verify_chain(|kid| self.config.keys.get(kid), now_ns)
            .map_err(|err| ApiError::new(error_code::DELEGATION_INVALID, err))
    }

    /// Verifies `encoded_token` on `/v1/record`, ensuring real HMAC verification and caller binding
    /// (tail match for normal actions, or parent/origin match for `agent:handoff` child tokens).
    pub(crate) fn verify_envelope_token_for_record(
        &self,
        encoded_token: &str,
        caller_agent: &str,
        caller_group: &str,
        action: &str,
        now_ns: i64,
    ) -> Result<VerifiedDelegation, ApiError> {
        let verified = self.verify_envelope_token(encoded_token, now_ns)?;
        let matches_tail =
            verified.tail_agent == caller_agent && verified.tail_group == caller_group;
        let matches_handoff_sender = action == ACTION_AGENT_HANDOFF
            && if verified.chain.len() >= 2 {
                let p = verified.chain.len() - 2;
                verified.chain[p] == caller_agent && verified.chain_groups[p] == caller_group
            } else {
                verified.origin == caller_agent
                    && verified
                        .origin_group
                        .as_deref()
                        .is_none_or(|og| og == caller_group)
            };
        if !matches_tail && !matches_handoff_sender {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!(
                    "delegation token on record is not bound to caller ({caller_agent}, {caller_group})"
                ),
            ));
        }
        Ok(verified)
    }

    /// Stages incrementing `agent_id`'s sliding-window risk score by `delta` without writing to
    /// disk or mutating in-memory state ( single-txn commit).
    pub(crate) fn stage_record_risk_hit(
        &self,
        agent_id: &str,
        delta: u32,
        now_ns: i64,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        if delta == 0 {
            return Ok(None);
        }
        let locked = read_lock(&self.locked);
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);

        let base = staged
            .state
            .core
            .risk_scores
            .get(agent_id)
            .filter(|entry| !is_risk_expired(entry, now_ns, self.config.risk_window_ns))
            .map_or(0, |entry| entry.score);
        let updated = RiskEntry {
            score: base.saturating_add(delta),
            last_hit_ns: Some(now_ns),
        };
        let core = staged.core_mut();
        core.risk_scores
            .retain(|_, entry| !is_risk_expired(entry, now_ns, self.config.risk_window_ns));
        core.risk_scores.insert(agent_id.to_string(), updated);
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Increments `agent_id`'s sliding-window risk score by `delta` and persists durably.
    #[cfg(test)]
    pub(crate) fn record_risk_hit(
        &self,
        agent_id: &str,
        delta: u32,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        let Some(mut staged) = self.stage_record_risk_hit(agent_id, delta, now_ns)? else {
            return Ok(());
        };
        let entries = staged.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(staged);
        Ok(())
    }

    /// Stages clearing `agent_id`'s accumulated `@risk` score and quarantine mark without writing
    /// to disk or mutating in-memory state. Returns `Ok(None)` when neither entry exists.
    pub(crate) fn stage_reset_agent_risk(
        &self,
        agent_id: &str,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let locked = read_lock(&self.locked);
        let has_risk = locked.state.core.risk_scores.contains_key(agent_id);
        let has_quarantine = locked.state.core.quarantined_agents.contains(agent_id);
        let has_ttl_quarantine = locked
            .state
            .core
            .task_ttl_quarantined_agents
            .contains(agent_id);
        if !has_risk && !has_quarantine && !has_ttl_quarantine {
            return Ok(None);
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);

        let core = staged.core_mut();
        core.risk_scores.remove(agent_id);
        core.quarantined_agents.remove(agent_id);
        core.task_ttl_quarantined_agents.remove(agent_id);
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Stages resetting ONLY `agent_id`'s accumulated delegation risk score without lifting
    /// manual quarantine. Returns `(previous_risk, Option<StagedDelegCommit>)`.
    pub(crate) fn stage_reset_risk_score_only(
        &self,
        agent_id: &str,
        now_ns: i64,
    ) -> Result<(u32, Option<StagedDelegCommit>), ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let locked = read_lock(&self.locked);
        let prev = locked
            .state
            .core
            .risk_scores
            .get(agent_id)
            .filter(|e| !is_risk_expired(e, now_ns, self.config.risk_window_ns))
            .map_or(0, |e| e.score);
        if !locked.state.core.risk_scores.contains_key(agent_id) {
            return Ok((prev, None));
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);
        staged.core_mut().risk_scores.remove(agent_id);
        Ok((prev, Some(self.finalize_staged(staged, &tracker)?)))
    }

    /// Stages lifting ONLY `agent_id`'s quarantine flag in delegation state without erasing
    /// its accumulated risk score.
    pub(crate) fn stage_unquarantine_agent(
        &self,
        agent_id: &str,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let locked = read_lock(&self.locked);
        if !locked.state.core.quarantined_agents.contains(agent_id) {
            return Ok(None);
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);
        staged.core_mut().quarantined_agents.remove(agent_id);
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Returns `(active_risk_score, risk_window_expires_at_ns)` when `agent_id` has an active
    /// non-zero delegation risk score at `now_ns`.
    pub(crate) fn risk_restriction_info(
        &self,
        agent_id: &str,
        now_ns: i64,
    ) -> Option<(u32, Option<i64>)> {
        let locked = read_lock(&self.locked);
        let entry = locked.state.core.risk_scores.get(agent_id)?;
        if entry.score == 0 || is_risk_expired(entry, now_ns, self.config.risk_window_ns) {
            return None;
        }
        let expires = (self.config.risk_window_ns > 0)
            .then(|| {
                entry
                    .last_hit_ns
                    .map(|hit| hit.saturating_add(self.config.risk_window_ns))
            })
            .flatten();
        Some((entry.score, expires))
    }

    /// Returns `true` if `agent_id` is currently recorded under mirrored task-TTL quarantine.
    pub(crate) fn is_task_ttl_quarantined(&self, agent_id: &str) -> bool {
        read_lock(&self.locked)
            .state
            .core
            .task_ttl_quarantined_agents
            .contains(agent_id)
    }

    /// Returns all agents currently recorded under mirrored task-TTL quarantine.
    pub(crate) fn task_ttl_quarantined_agents(&self) -> Vec<String> {
        read_lock(&self.locked)
            .state
            .core
            .task_ttl_quarantined_agents
            .iter()
            .cloned()
            .collect()
    }

    /// Resets `agent_id`'s accumulated `@risk` score and quarantine state and persists durably.
    /// Returns `Ok(true)` if an entry existed and was cleared, or `Ok(false)` when already clean.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reset_agent_risk(&self, agent_id: &str) -> Result<bool, ApiError> {
        let Some(mut commit) = self.stage_reset_agent_risk(agent_id)? else {
            return Ok(false);
        };
        let entries = commit.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(commit);
        Ok(true)
    }

    /// Returns `(effective_risk, is_quarantined)` for `agent_id` at `now_ns`.
    pub(crate) fn agent_risk_and_quarantine(&self, agent_id: &str, now_ns: i64) -> (u32, bool) {
        let locked = read_lock(&self.locked);
        let raw_risk = locked
            .state
            .core
            .risk_scores
            .get(agent_id)
            .filter(|entry| !is_risk_expired(entry, now_ns, self.config.risk_window_ns))
            .map_or(0, |entry| entry.score);
        let manual_q = locked.state.core.quarantined_agents.contains(agent_id);
        let ttl_q = locked
            .state
            .core
            .task_ttl_quarantined_agents
            .contains(agent_id);
        let risk_q = raw_risk >= self.config.risk_threshold;
        let risk = if manual_q || ttl_q {
            raw_risk.max(QUARANTINED_RISK)
        } else {
            raw_risk
        };
        (risk, manual_q || ttl_q || risk_q)
    }

    /// Stages marking all unquarantined agents in `agents` as manually quarantined (`risk = 100`)
    /// without writing to disk or mutating in-memory state. Returns `Ok(None)` when no changes are needed.
    pub(crate) fn stage_quarantine_agents(
        &self,
        agents: &[String],
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        if agents.is_empty() {
            return Ok(None);
        }
        let locked = read_lock(&self.locked);
        if agents
            .iter()
            .all(|a| locked.state.core.quarantined_agents.contains(a))
        {
            return Ok(None);
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);
        let core = staged.core_mut();
        for agent in agents {
            core.quarantined_agents.insert(agent.clone());
        }
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Stages marking all agents in `agents` as task-TTL quarantined (`risk = 100`) separately
    /// from manual admin quarantine so `DELETE /v1/agent/{id}/quarantine` never clears TTL quarantine.
    pub(crate) fn stage_task_ttl_quarantine_agents(
        &self,
        agents: &[String],
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        if agents.is_empty() {
            return Ok(None);
        }
        let locked = read_lock(&self.locked);
        if agents
            .iter()
            .all(|a| locked.state.core.task_ttl_quarantined_agents.contains(a))
        {
            return Ok(None);
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);
        let core = staged.core_mut();
        for agent in agents {
            core.task_ttl_quarantined_agents.insert(agent.clone());
        }
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Synchronizes manual admin quarantine entries from `QuarantineStore` into delegation state
    /// at startup so upstream `Cedar_nt` checks and risk queries stay consistent even after
    /// enabling or toggling `--delegation-key`.
    pub(crate) fn sync_quarantined_agents(
        &self,
        active_quarantined: &BTreeSet<String>,
    ) -> Result<bool, ApiError> {
        let locked = read_lock(&self.locked);
        if locked.state.core.quarantined_agents == *active_quarantined {
            return Ok(false);
        }
        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(&locked.state);
        drop(locked);
        staged.core_mut().quarantined_agents = active_quarantined.clone();
        let mut commit = self.finalize_staged(staged, &tracker)?;
        let meta_entries = commit.take_meta_entries();
        self.log
            .set_meta_batch(meta_entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(commit);
        Ok(true)
    }

    /// Marks `agent_id` as quarantined (`risk = 100`) and persists durably.
    #[cfg(test)]
    pub(crate) fn quarantine_agent(&self, agent_id: &str) -> Result<(), ApiError> {
        let Some(mut staged) = self.stage_quarantine_agents(&[agent_id.to_string()])? else {
            return Ok(());
        };
        let entries = staged.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(staged);
        Ok(())
    }

    /// Stages registering an active handoff obligation for `(callee_agent, callee_group)` without
    /// writing to disk or mutating in-memory state.
    #[cfg(test)]
    pub(crate) fn stage_register_handoff_obligation(
        &self,
        callee_agent: &str,
        callee_group: &str,
        encoded_token: &str,
        now_ns: i64,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        self.stage_post_allow_commit(
            &PendingFanout::default(),
            Some((callee_agent, callee_group, encoded_token)),
            None,
            now_ns,
        )
    }

    /// Verifies `encoded_token` for `(callee_agent, callee_group)` and durably records an
    /// active handoff obligation to defeat A-T1 delegation truncation.
    #[cfg(test)]
    pub(crate) fn register_handoff_obligation(
        &self,
        callee_agent: &str,
        callee_group: &str,
        encoded_token: &str,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        let Some(mut staged) = self.stage_register_handoff_obligation(
            callee_agent,
            callee_group,
            encoded_token,
            now_ns,
        )?
        else {
            return Ok(());
        };
        let entries = staged.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(staged);
        Ok(())
    }

    /// Stages propagating active delegation obligations from `caller_agent` to `target_agent`
    /// without writing to disk or mutating in-memory state.
    #[cfg(test)]
    pub(crate) fn stage_propagate_obligations_to_peer(
        &self,
        caller_agent: &str,
        target_agent: &str,
        active_token: Option<&str>,
        now_ns: i64,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        self.stage_post_allow_commit(
            &PendingFanout::default(),
            None,
            Some((caller_agent, target_agent, active_token)),
            now_ns,
        )
    }

    /// Combines newly validated fanout edges with optional handoff obligation registration or
    /// cross-edge peer obligation propagation into a single [`StagedDelegCommit`] for atomic
    /// persistence inside `BatchLog::append_bytes_with_meta` / `set_meta_batch`.
    pub(crate) fn stage_post_allow_commit(
        &self,
        pending_fanout: &PendingFanout,
        handoff_obligation: Option<(&str, &str, &str)>,
        peer_propagation: Option<(&str, &str, Option<&str>)>,
        now_ns: i64,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        self.stage_post_allow_commit_scoped(
            pending_fanout,
            handoff_obligation,
            peer_propagation,
            None,
            &[],
            now_ns,
        )
    }

    /// Task-scoped variant of [`Self::stage_post_allow_commit`], isolating peer obligation
    /// propagation to `scoped_task_id` (and `source_task_ids`) when specified and blocking
    /// reverse propagation of narrower downstream obligations back onto upstream chain ancestors.
    pub(crate) fn stage_post_allow_commit_scoped(
        &self,
        pending_fanout: &PendingFanout,
        handoff_obligation: Option<(&str, &str, &str)>,
        peer_propagation: Option<(&str, &str, Option<&str>)>,
        scoped_task_id: Option<&str>,
        source_task_ids: &[&str],
        now_ns: i64,
    ) -> Result<Option<StagedDelegCommit>, ApiError> {
        let effective_handoff = (!self.bench_options.disable_obligations)
            .then_some(handoff_obligation)
            .flatten();
        let effective_peer = (!self.bench_options.disable_obligations)
            .then_some(peer_propagation)
            .flatten()
            .filter(|(caller, target, _)| *caller != *target && !target.trim().is_empty());

        if pending_fanout.is_empty() && effective_handoff.is_none() && effective_peer.is_none() {
            return Ok(None);
        }

        let verified_handoff = match effective_handoff {
            Some((callee_agent, callee_group, encoded_token)) => Some((
                callee_agent,
                encoded_token,
                self.verify_token_for_caller(encoded_token, callee_agent, callee_group, now_ns)?,
            )),
            None => None,
        };
        let verified_peer = match effective_peer {
            Some((caller_agent, target_agent, active_token)) => {
                let verified_active = match active_token {
                    Some(raw) => Some((raw.to_string(), self.verify_envelope_token(raw, now_ns)?)),
                    None => None,
                };
                Some((caller_agent, target_agent, verified_active))
            }
            None => None,
        };

        let locked = read_lock(&self.locked);
        let state = &locked.state;
        if let Some((_, _, ref verified)) = verified_handoff {
            check_task_alive(state, verified, now_ns)?;
        }

        let needs_fanout = pending_fanout.edges_by_task.iter().any(|(task_id, edges)| {
            state.get_task(task_id).is_some_and(|task| {
                edges.iter().any(|(p, c)| {
                    !task
                        .fanout_children
                        .get(p)
                        .is_some_and(|children| children.contains(c))
                })
            })
        });

        let needs_handoff = verified_handoff
            .as_ref()
            .is_some_and(|(callee_agent, _, verified)| {
                !state.get_obligations(callee_agent).is_some_and(|records| {
                    records.iter().any(|ob| {
                        !ob.closed
                            && ob.task_id == verified.task_id
                            && ob.tail_sig_hex == verified.tail_sig_hex
                    })
                })
            });

        let peer_to_propagate = if let Some((caller_agent, target_agent, verified_active)) =
            verified_peer
        {
            let effective_scope = scoped_task_id.or_else(|| {
                verified_active
                    .as_ref()
                    .map(|(_, v)| v.task_id.as_str())
                    .filter(|tid| {
                        state
                            .get_task(tid)
                            .and_then(|t| t.parent_task_id.as_ref())
                            .is_some()
                    })
            });
            let mut items: Vec<(String, String, String, Option<i64>)> = state
                .get_obligations(caller_agent)
                .map(|records| {
                    records
                        .iter()
                        .filter(|ob| {
                            is_obligation_active(state, ob, now_ns)
                                && obligation_applies_to_scope(
                                    state,
                                    &ob.task_id,
                                    effective_scope,
                                    source_task_ids,
                                )
                                && !is_upstream_ancestor_of_token(&ob.encoded_token, target_agent)
                        })
                        .map(|ob| {
                            (
                                ob.task_id.clone(),
                                ob.encoded_token.clone(),
                                ob.tail_sig_hex.clone(),
                                ob.last_caveat_expires_at_ns,
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some((raw, verified)) = verified_active
                && check_task_alive(state, &verified, now_ns).is_ok()
                && !is_upstream_ancestor_of_token(&raw, target_agent)
            {
                let last_exp = extract_last_caveat_expires_at_ns(&raw);
                items.push((verified.task_id, raw, verified.tail_sig_hex, last_exp));
            }
            let target_existing = state.get_obligations(target_agent);
            let has_new = items.iter().any(|(task_id, _, tail_sig_hex, _)| {
                target_existing.is_none_or(|records| {
                    !records.iter().any(|ob| {
                        !ob.closed && ob.task_id == *task_id && ob.tail_sig_hex == *tail_sig_hex
                    })
                })
            });
            has_new.then_some((target_agent, items))
        } else {
            None
        };

        if !needs_fanout && !needs_handoff && peer_to_propagate.is_none() {
            return Ok(None);
        }

        let tracker = locked.tracker.clone();
        let mut staged = StagedDelegMut::from_state(state);
        drop(locked);

        let mut changed = false;
        if needs_fanout {
            changed |= apply_pending_fanout(&mut staged, pending_fanout)?;
        }
        if needs_handoff || peer_to_propagate.is_some() {
            staged.prune_expired_temp_state(now_ns, self.retention_ns, self.config.risk_window_ns);
        }
        if let Some((callee_agent, encoded_token, verified)) = verified_handoff {
            let callee_bucket = deleg_bucket_idx(callee_agent);
            let already_open = staged
                .state
                .get_obligations(callee_agent)
                .is_some_and(|recs| {
                    recs.iter().any(|ob| {
                        !ob.closed
                            && ob.task_id == verified.task_id
                            && ob.tail_sig_hex == verified.tail_sig_hex
                    })
                });
            if !already_open {
                let last_exp = extract_last_caveat_expires_at_ns(encoded_token);
                staged
                    .bucket_mut(callee_bucket)
                    .obligations
                    .entry(callee_agent.to_string())
                    .or_default()
                    .push(ObligationRecord {
                        task_id: verified.task_id,
                        encoded_token: encoded_token.to_string(),
                        tail_sig_hex: verified.tail_sig_hex,
                        opened_ns: now_ns,
                        closed: false,
                        propagated: false,
                        last_caveat_expires_at_ns: last_exp,
                    });
                changed = true;
            }
        }
        if let Some((target_agent, items)) = peer_to_propagate {
            let target_bucket = deleg_bucket_idx(target_agent);
            let target_records = staged
                .bucket_mut(target_bucket)
                .obligations
                .entry(target_agent.to_string())
                .or_default();
            for (task_id, encoded_token, tail_sig_hex, last_caveat_expires_at_ns) in items {
                let exists = target_records.iter().any(|ob| {
                    !ob.closed && ob.task_id == task_id && ob.tail_sig_hex == tail_sig_hex
                });
                if !exists {
                    target_records.push(ObligationRecord {
                        task_id,
                        encoded_token,
                        tail_sig_hex,
                        opened_ns: now_ns,
                        closed: false,
                        propagated: true,
                        last_caveat_expires_at_ns,
                    });
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(None);
        }
        Ok(Some(self.finalize_staged(staged, &tracker)?))
    }

    /// Propagates all active delegation obligations (plus an optional explicitly presented token)
    /// from `caller_agent` to `target_agent` on `agent:message` or `peers` HTTP Allow to defeat
    /// ambient-peer A-T1 truncation bypasses.
    #[cfg(test)]
    pub(crate) fn propagate_obligations_to_peer(
        &self,
        caller_agent: &str,
        target_agent: &str,
        active_token: Option<&str>,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        let Some(mut staged) = self.stage_propagate_obligations_to_peer(
            caller_agent,
            target_agent,
            active_token,
            now_ns,
        )?
        else {
            return Ok(());
        };
        let entries = staged.take_meta_entries();
        self.log
            .set_meta_batch(entries)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        self.commit_staged_deleg(staged);
        Ok(())
    }

    /// Returns `true` when `agent_id` is configured as non-ambient (`ambient = false`).
    pub(crate) fn is_non_ambient(&self, agent_id: &str) -> bool {
        self.config.non_ambient_agents.contains(agent_id)
    }

    /// Validates a child delegation token carried on an `agent:handoff` request whose tail
    /// binds `(callee_agent, callee_group)` instead of the caller `(caller_agent, caller_group)`,
    /// staging any new fanout edges for atomic post-`Allow` commit without issuing a standalone
    /// disk write.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_handoff_child_token_staged(
        &self,
        caller_agent: &str,
        caller_group: &str,
        callee_agent: &str,
        callee_group: &str,
        event: &Event,
        encoded_token: &str,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        self.evaluate_handoff_child_token_staged_with_roles(
            caller_agent,
            caller_group,
            callee_agent,
            callee_group,
            event,
            encoded_token,
            agent_has_integ_defect,
            build_upstream_dbox,
            &|ev, _, _| ev,
            now_ns,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_handoff_child_token_staged_with_roles(
        &self,
        caller_agent: &str,
        caller_group: &str,
        callee_agent: &str,
        callee_group: &str,
        event: &Event,
        encoded_token: &str,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        self.evaluate_handoff_child_token_staged_with_scope(
            caller_agent,
            caller_group,
            callee_agent,
            callee_group,
            event,
            encoded_token,
            None,
            &[],
            agent_has_integ_defect,
            build_upstream_dbox,
            attach_upstream_roles,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_handoff_child_token_staged_with_scope(
        &self,
        caller_agent: &str,
        caller_group: &str,
        callee_agent: &str,
        callee_group: &str,
        event: &Event,
        encoded_token: &str,
        scoped_task_id: Option<&str>,
        source_task_ids: &[&str],
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        let verified =
            self.verify_token_for_caller(encoded_token, callee_agent, callee_group, now_ns)?;
        self.validate_handoff_sender_and_obligations(
            caller_agent,
            caller_group,
            &verified,
            scoped_task_id,
            source_task_ids,
            now_ns,
        )?;

        // Enforce task liveness and per-parent / per-task fanout across all hops
        // read-only, staging any unseen edges into `pending_fanout` for post-Allow commit.
        let mut pending_fanout = PendingFanout::default();
        let snapshot = self.check_state_and_stage_fanout(
            &verified,
            caller_agent,
            now_ns,
            &mut pending_fanout,
        )?;
        let callee_risk = {
            let locked = read_lock(&self.locked);
            persisted_subject_risk(
                &locked.state,
                callee_agent,
                now_ns,
                self.config.risk_window_ns,
            )
        };

        let mut risk = snapshot.base_risk.max(callee_risk);
        for subject in chain_subjects(&verified, caller_agent) {
            if agent_has_integ_defect(subject) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
        }

        let task_id = verified.task_id.clone();
        let delegation_ctx = DboxDelegationCtx {
            origin: verified.origin.clone(),
            chain: verified.chain.clone(),
            hop_count: i64::from(verified.hop_count),
            scopes: verified.effective_scopes.clone(),
            clearance: snapshot.clearance.clone(),
            task_id: task_id.clone(),
            in_scope: true,
        };

        let (chain_policies_ok, denied_upstream) = self.evaluate_cedar_nt(
            &verified,
            callee_agent,
            callee_group,
            event,
            &delegation_ctx,
            false,
            false,
            agent_has_integ_defect,
            build_upstream_dbox,
            attach_upstream_roles,
            now_ns,
        );

        let mut reasons = Vec::new();
        if !chain_policies_ok {
            if let Some((up_agent, up_group)) = denied_upstream {
                reasons.push(format!(
                    "upstream delegator '{up_agent}' in group '{up_group}' denied by non-temporal policy"
                ));
            } else {
                reasons.push("upstream delegator denied by non-temporal policy".to_string());
            }
        }
        if risk >= self.config.risk_threshold {
            reasons.push(format!(
                "delegation chain risk {risk} meets or exceeds threshold {}",
                self.config.risk_threshold
            ));
        }
        let deny_reason = (!reasons.is_empty()).then(|| reasons.join("; "));

        let task_ids = merge_task_ids(
            task_id.clone(),
            self.active_obligation_task_ids(caller_agent, now_ns),
        );

        Ok(DelegationEvalOutcome {
            delegation_ctx: Some(delegation_ctx),
            risk,
            task_id: Some(task_id),
            task_ids,
            in_scope: true,
            chain_policies_ok,
            clearance_ok: true,
            deny_reason,
            pending_fanout,
        })
    }

    /// Evaluates a handoff child token and commits staged fanout immediately (unit tests).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_handoff_child_token(
        &self,
        caller_agent: &str,
        caller_group: &str,
        callee_agent: &str,
        callee_group: &str,
        event: &Event,
        encoded_token: &str,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        let mut outcome = self.evaluate_handoff_child_token_staged(
            caller_agent,
            caller_group,
            callee_agent,
            callee_group,
            event,
            encoded_token,
            agent_has_integ_defect,
            build_upstream_dbox,
            now_ns,
        )?;
        self.commit_pending_fanout_for_test(&outcome.pending_fanout, now_ns)?;
        outcome.pending_fanout = PendingFanout::default();
        Ok(outcome)
    }

    fn validate_handoff_sender_and_obligations(
        &self,
        caller_agent: &str,
        caller_group: &str,
        verified: &VerifiedDelegation,
        scoped_task_id: Option<&str>,
        source_task_ids: &[&str],
        now_ns: i64,
    ) -> Result<(), ApiError> {
        if verified.chain.len() == 1 {
            if verified.origin != caller_agent {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "single-hop handoff root token origin '{}' does not match caller '{caller_agent}'",
                        verified.origin
                    ),
                ));
            }
            if let Some(ref og) = verified.origin_group
                && og != caller_group
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "single-hop handoff root token origin_group '{og}' does not match caller group '{caller_group}'"
                    ),
                ));
            }
        } else {
            let parent_idx = verified.chain.len() - 2;
            let parent_agent = &verified.chain[parent_idx];
            let parent_group = &verified.chain_groups[parent_idx];
            if parent_agent != caller_agent || parent_group != caller_group {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "handoff child token parent ({parent_agent}, {parent_group}) does not match caller ({caller_agent}, {caller_group})"
                    ),
                ));
            }
        }
        self.ensure_no_conflicting_caller_obligations(
            caller_agent,
            verified,
            scoped_task_id,
            source_task_ids,
            now_ns,
        )
    }

    fn ensure_no_conflicting_caller_obligations(
        &self,
        caller_agent: &str,
        candidate: &VerifiedDelegation,
        scoped_task_id: Option<&str>,
        source_task_ids: &[&str],
        now_ns: i64,
    ) -> Result<(), ApiError> {
        if self.bench_options.disable_obligations {
            return Ok(());
        }
        let active_tokens: Vec<String> = {
            let locked = read_lock(&self.locked);
            let state = &locked.state;
            let candidate_has_parent = state
                .get_task(&candidate.task_id)
                .and_then(|t| t.parent_task_id.as_ref())
                .is_some();
            let effective_scope = scoped_task_id
                .or_else(|| candidate_has_parent.then_some(candidate.task_id.as_str()));
            state
                .get_obligations(caller_agent)
                .map(|records| {
                    records
                        .iter()
                        .filter(|ob| {
                            if ob.task_id == candidate.task_id
                                || !is_obligation_active(state, ob, now_ns)
                            {
                                return false;
                            }
                            let ob_has_parent = state
                                .get_task(&ob.task_id)
                                .and_then(|t| t.parent_task_id.as_ref())
                                .is_some();
                            let scope = effective_scope
                                .or_else(|| ob_has_parent.then_some(candidate.task_id.as_str()));
                            obligation_applies_to_scope(state, &ob.task_id, scope, source_task_ids)
                        })
                        .map(|ob| ob.encoded_token.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        for encoded in active_tokens {
            let ob_verified = self.verify_envelope_token(&encoded, now_ns)?;
            if !ob_verified.redelegate
                || !raw_scopes_subset_of(&candidate.effective_scopes, &ob_verified.effective_scopes)
                || !clearance_covered_by(&candidate.clearance, &ob_verified.clearance)
            {
                return Err(ApiError::new(
                    error_code::DELEGATION_INVALID,
                    format!(
                        "handoff conflicts with stricter active delegation obligation '{}' on caller '{caller_agent}'",
                        ob_verified.task_id
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Evaluates delegation, obligation, fanout, scope intersection, real-time risk,
    /// stateless `Cedar_nt` upstream policy checks, and origin clearance for one request without
    /// writing fanout edges to disk (returned inside `outcome.pending_fanout` for atomic
    /// post-`Allow` commit in `set_meta_batch`, ).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_request_staged(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        delegation_token: Option<&str>,
        res_conf: Option<&BTreeSet<String>>,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        self.evaluate_request_staged_with_roles(
            agent_id,
            group_id,
            action,
            event,
            delegation_token,
            res_conf,
            agent_has_integ_defect,
            build_upstream_dbox,
            &|ev, _, _| ev,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_request_staged_with_roles(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        delegation_token: Option<&str>,
        res_conf: Option<&BTreeSet<String>>,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        self.evaluate_request_staged_with_scope(
            agent_id,
            group_id,
            action,
            event,
            delegation_token,
            None,
            &[],
            res_conf,
            agent_has_integ_defect,
            build_upstream_dbox,
            attach_upstream_roles,
            now_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_request_staged_with_scope(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        delegation_token: Option<&str>,
        scoped_task_id: Option<&str>,
        source_task_ids: &[&str],
        res_conf: Option<&BTreeSet<String>>,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        let mut pending_fanout = PendingFanout::default();
        if let Some(raw_token) = delegation_token {
            let single = self.evaluate_single_token(
                agent_id,
                group_id,
                action,
                event,
                raw_token,
                false,
                res_conf,
                agent_has_integ_defect,
                build_upstream_dbox,
                attach_upstream_roles,
                now_ns,
                &mut pending_fanout,
            )?;
            let primary_task_id = single.task_id.clone();
            let mut evals = vec![single];
            if !self.bench_options.disable_obligations {
                let other_obligations: Vec<(String, bool)> = {
                    let locked = read_lock(&self.locked);
                    let state = &locked.state;
                    let primary_has_parent = state
                        .get_task(&primary_task_id)
                        .and_then(|t| t.parent_task_id.as_ref())
                        .is_some();
                    let effective_scope = scoped_task_id
                        .or_else(|| primary_has_parent.then_some(primary_task_id.as_str()));
                    state
                        .get_obligations(agent_id)
                        .map(|records| {
                            records
                                .iter()
                                .filter(|ob| {
                                    if ob.encoded_token == raw_token
                                        || !is_obligation_active(state, ob, now_ns)
                                    {
                                        return false;
                                    }
                                    let ob_has_parent = state
                                        .get_task(&ob.task_id)
                                        .and_then(|t| t.parent_task_id.as_ref())
                                        .is_some();
                                    let scope = effective_scope.or_else(|| {
                                        ob_has_parent.then_some(primary_task_id.as_str())
                                    });
                                    obligation_applies_to_scope(
                                        state,
                                        &ob.task_id,
                                        scope,
                                        source_task_ids,
                                    )
                                })
                                .map(|ob| (ob.encoded_token.clone(), ob.propagated))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                for (ob_token, ob_propagated) in &other_obligations {
                    evals.push(self.evaluate_single_token(
                        agent_id,
                        group_id,
                        action,
                        event,
                        ob_token,
                        *ob_propagated,
                        res_conf,
                        agent_has_integ_defect,
                        build_upstream_dbox,
                        attach_upstream_roles,
                        now_ns,
                        &mut pending_fanout,
                    )?);
                }
            }
            return Ok(merge_obligation_evals(evals, pending_fanout));
        }

        if self.is_non_ambient(agent_id) {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                "non-ambient agent must present a valid delegation token",
            ));
        }

        if self.bench_options.disable_obligations {
            let direct_base_risk = {
                let locked = read_lock(&self.locked);
                persisted_subject_risk(&locked.state, agent_id, now_ns, self.config.risk_window_ns)
            };
            let mut risk = direct_base_risk;
            if agent_has_integ_defect(agent_id) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
            return Ok(DelegationEvalOutcome::direct(risk));
        }

        // Unauthenticated / ambient requests without a delegation permit MUST intersect ALL
        // active obligations held by `agent_id`, never pruning by client-supplied task scope.
        let (active_obligations, direct_base_risk) = {
            let locked = read_lock(&self.locked);
            let state = &locked.state;
            let active: Vec<(String, bool)> = state
                .get_obligations(agent_id)
                .map(|records| {
                    records
                        .iter()
                        .filter(|ob| is_obligation_active(state, ob, now_ns))
                        .map(|ob| (ob.encoded_token.clone(), ob.propagated))
                        .collect()
                })
                .unwrap_or_default();
            let base_risk =
                persisted_subject_risk(state, agent_id, now_ns, self.config.risk_window_ns);
            (active, base_risk)
        };

        if active_obligations.is_empty() {
            let mut risk = direct_base_risk;
            if agent_has_integ_defect(agent_id) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
            return Ok(DelegationEvalOutcome::direct(risk));
        }

        let mut evals = Vec::with_capacity(active_obligations.len());
        for (encoded_token, propagated) in &active_obligations {
            evals.push(self.evaluate_single_token(
                agent_id,
                group_id,
                action,
                event,
                encoded_token,
                *propagated,
                res_conf,
                agent_has_integ_defect,
                build_upstream_dbox,
                attach_upstream_roles,
                now_ns,
                &mut pending_fanout,
            )?);
        }
        Ok(merge_obligation_evals(evals, pending_fanout))
    }

    /// Evaluates delegation and commits staged fanout immediately (unit tests).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_request(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        delegation_token: Option<&str>,
        res_conf: Option<&BTreeSet<String>>,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        now_ns: i64,
    ) -> Result<DelegationEvalOutcome, ApiError> {
        let mut outcome = self.evaluate_request_staged(
            agent_id,
            group_id,
            action,
            event,
            delegation_token,
            res_conf,
            agent_has_integ_defect,
            build_upstream_dbox,
            now_ns,
        )?;
        self.commit_pending_fanout_for_test(&outcome.pending_fanout, now_ns)?;
        outcome.pending_fanout = PendingFanout::default();
        Ok(outcome)
    }

    #[cfg(test)]
    fn commit_pending_fanout_for_test(
        &self,
        pending: &PendingFanout,
        now_ns: i64,
    ) -> Result<(), ApiError> {
        if let Some(mut staged) = self.stage_post_allow_commit(pending, None, None, now_ns)? {
            let entries = staged.take_meta_entries();
            self.log
                .set_meta_batch(entries)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            self.commit_staged_deleg(staged);
        }
        Ok(())
    }

    fn verify_token_for_caller(
        &self,
        encoded_token: &str,
        expected_agent: &str,
        expected_group: &str,
        now_ns: i64,
    ) -> Result<VerifiedDelegation, ApiError> {
        let verified = self.verify_envelope_token(encoded_token, now_ns)?;
        if verified.tail_agent != expected_agent || verified.tail_group != expected_group {
            return Err(ApiError::new(
                error_code::DELEGATION_INVALID,
                format!(
                    "delegation tail ({}, {}) does not match caller ({expected_agent}, {expected_group})",
                    verified.tail_agent, verified.tail_group
                ),
            ));
        }
        Ok(verified)
    }

    fn check_state_and_stage_fanout(
        &self,
        verified: &VerifiedDelegation,
        agent_id: &str,
        now_ns: i64,
        pending: &mut PendingFanout,
    ) -> Result<TokenSnapshot, ApiError> {
        let locked = read_lock(&self.locked);
        let state = &locked.state;
        let task = check_task_alive(state, verified, now_ns)?;
        let already_pending = pending.edges_by_task.get(&verified.task_id);

        let mut new_edges = Vec::new();
        let mut seen_edges = BTreeSet::new();
        for pair in verified.hop_sigs_hex.windows(2) {
            let parent_sig = &pair[0];
            let child_sig = &pair[1];
            let tracked = task
                .fanout_children
                .get(parent_sig)
                .is_some_and(|children| children.contains(child_sig));
            let staged = already_pending
                .is_some_and(|edges| edges.iter().any(|(p, c)| p == parent_sig && c == child_sig));
            if !tracked && !staged && seen_edges.insert((parent_sig.as_str(), child_sig.as_str())) {
                new_edges.push((parent_sig.clone(), child_sig.clone()));
            }
        }

        if !new_edges.is_empty() {
            let mut add_per_parent: BTreeMap<&str, usize> = BTreeMap::new();
            if let Some(prev_edges) = already_pending {
                for (parent_sig, _) in prev_edges {
                    *add_per_parent.entry(parent_sig.as_str()).or_insert(0) += 1;
                }
            }
            for (parent_sig, _) in &new_edges {
                *add_per_parent.entry(parent_sig.as_str()).or_insert(0) += 1;
            }
            let max_fanout_usize = usize::try_from(task.max_fanout).unwrap_or(usize::MAX);
            for (parent_sig, add_count) in &add_per_parent {
                let current = task
                    .fanout_children
                    .get(*parent_sig)
                    .map_or(0, BTreeSet::len);
                if current.saturating_add(*add_count) > max_fanout_usize {
                    return Err(ApiError::new(
                        error_code::DELEGATION_FANOUT_EXCEEDED,
                        format!(
                            "delegation per-parent fanout limit ({}) exceeded for task '{}'",
                            task.max_fanout, verified.task_id
                        ),
                    ));
                }
            }
            let existing_pending = already_pending.map_or(0, Vec::len);
            let total_new =
                u32::try_from(existing_pending.saturating_add(new_edges.len())).unwrap_or(u32::MAX);
            if task.total_derived.saturating_add(total_new) > task.max_total {
                return Err(ApiError::new(
                    error_code::DELEGATION_FANOUT_EXCEEDED,
                    format!(
                        "delegation total derived token limit ({}) exceeded for task '{}'",
                        task.max_total, verified.task_id
                    ),
                ));
            }
            pending
                .edges_by_task
                .entry(verified.task_id.clone())
                .or_default()
                .extend(new_edges);
        }

        Ok(TokenSnapshot {
            clearance: task.clearance.clone(),
            base_risk: max_persisted_chain_risk(
                state,
                verified,
                agent_id,
                now_ns,
                self.config.risk_window_ns,
            ),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_cedar_nt(
        &self,
        verified: &VerifiedDelegation,
        caller_agent: &str,
        caller_group: &str,
        event: &Event,
        delegation_ctx: &DboxDelegationCtx,
        propagated: bool,
        allow_workflow_role_delegation: bool,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
    ) -> (bool, Option<(String, String)>) {
        if self.bench_options.disable_cedar_nt {
            return (true, None);
        }
        // Each upstream entry pairs `(up_agent, up_group)` with its explicit next-hop target
        // `(next_agent, next_group)` when evaluating non-propagated workflow role delegation.
        type NextHop<'a> = (&'a str, &'a str);
        type UpstreamSubject<'a> = (&'a str, &'a str, Option<NextHop<'a>>);
        let mut upstream_subjects: Vec<UpstreamSubject<'_>> = Vec::new();
        let origin_group = verified
            .origin_group
            .as_deref()
            .or_else(|| verified.chain_groups.first().map(String::as_str))
            .unwrap_or(caller_group);
        let origin_duplicates_chain_head = !propagated
            && verified.chain.len() > 1
            && verified.chain.first().map(String::as_str) == Some(verified.origin.as_str())
            && verified.chain_groups.first().map(String::as_str) == Some(origin_group);
        if !origin_duplicates_chain_head
            && (verified.origin != caller_agent || origin_group != caller_group)
        {
            let origin_next = (!propagated)
                .then(|| {
                    verified
                        .chain
                        .first()
                        .zip(verified.chain_groups.first())
                        .map(|(a, g)| (a.as_str(), g.as_str()))
                })
                .flatten();
            upstream_subjects.push((verified.origin.as_str(), origin_group, origin_next));
        }
        if propagated {
            for (up_agent, up_group) in verified.chain.iter().zip(&verified.chain_groups) {
                if (up_agent != caller_agent || up_group != caller_group)
                    && !upstream_subjects
                        .iter()
                        .any(|(a, g, _)| *a == up_agent.as_str() && *g == up_group.as_str())
                {
                    upstream_subjects.push((up_agent.as_str(), up_group.as_str(), None));
                }
            }
        } else if verified.chain.len() > 1 {
            for idx in 0..(verified.chain.len() - 1) {
                let up_agent = verified.chain[idx].as_str();
                let up_group = verified.chain_groups[idx].as_str();
                let next_hop = Some((
                    verified.chain[idx + 1].as_str(),
                    verified.chain_groups[idx + 1].as_str(),
                ));
                if !upstream_subjects
                    .iter()
                    .any(|(a, g, n)| *a == up_agent && *g == up_group && *n == next_hop)
                {
                    upstream_subjects.push((up_agent, up_group, next_hop));
                }
            }
        }

        if upstream_subjects.is_empty() {
            return (true, None);
        }

        // Precompute persisted upstream risk and build each upstream event (plus optional
        // synthesized `agent:handoff` check event) BEFORE locking `cedar_nt`.
        let persisted_risks: Vec<u32> = {
            let locked = read_lock(&self.locked);
            let state = &locked.state;
            upstream_subjects
                .iter()
                .map(|(up_agent, _, _)| {
                    persisted_subject_risk(state, up_agent, now_ns, self.config.risk_window_ns)
                })
                .collect()
        };

        let upstream_events: Vec<(String, String, Event, Option<Event>)> = upstream_subjects
            .into_iter()
            .zip(persisted_risks)
            .map(|((up_agent, up_group, next_hop), base_risk)| {
                let mut up_risk = base_risk;
                if agent_has_integ_defect(up_agent) {
                    up_risk = up_risk.max(INTEG_DEFECT_MIN_RISK);
                }
                let dbox_val = build_upstream_dbox(up_agent, up_group, delegation_ctx, up_risk);
                let up_ev = event
                    .clone()
                    .into_builder()
                    .principal_for(PRINCIPAL_TYPE, up_agent)
                    .resource_for(RESOURCE_TYPE, up_group)
                    .request_context_field("dbox", dbox_val.clone())
                    .build();
                let up_ev = attach_upstream_roles(up_ev, up_agent, up_group);

                // Synthesize explicit `agent:handoff` verification event ONLY for non-self hops
                // (`up_agent != next_agent`) under eligible workflow role delegation.
                let handoff_ev = if allow_workflow_role_delegation
                    && let Some((next_agent, next_group)) = next_hop
                    && up_agent != next_agent
                {
                    let synthetic = build_event(
                        &NodeIdentity::new(up_agent, up_group),
                        ACTION_AGENT_HANDOFF,
                        KIND_REQUEST,
                        &format!("wf-handoff-{}-{up_agent}-{next_agent}", verified.task_id),
                        &[
                            ("from_agent", Value::String(up_agent.to_string())),
                            ("to_agent", Value::String(next_agent.to_string())),
                            ("to_group", Value::String(next_group.to_string())),
                            ("task_id", Value::String(verified.task_id.clone())),
                        ],
                        None,
                    )
                    .into_builder()
                    .request_context_field("dbox", dbox_val)
                    .build();
                    Some(attach_upstream_roles(synthetic, up_agent, up_group))
                } else {
                    None
                };

                (
                    up_agent.to_string(),
                    up_group.to_string(),
                    up_ev,
                    handoff_ev,
                )
            })
            .collect();

        let mut nt_guard = self.cedar_nt.lock().unwrap_or_else(|err| err.into_inner());
        if nt_guard.fail_closed_empty {
            let first = upstream_events
                .into_iter()
                .next()
                .map(|(a, g, _, _)| (a, g));
            return (false, first);
        }
        if let Some(auth) = nt_guard.authorizer.as_mut() {
            for (up_agent, up_group, upstream_event, handoff_event) in upstream_events {
                let allowed = match auth.submit(&upstream_event) {
                    Ok(Some(resp))
                        if resp.decision() == Decision::Allow
                            && resp.diagnostics().errors().next().is_none() =>
                    {
                        true
                    }
                    Ok(Some(resp))
                        if allow_workflow_role_delegation
                            && resp.diagnostics().determining().next().is_none()
                            && resp.diagnostics().errors().next().is_none() =>
                    {
                        match handoff_event {
                            Some(ref h_ev) => matches!(
                                auth.submit(h_ev),
                                Ok(Some(h_resp))
                                    if h_resp.decision() == Decision::Allow
                                        && h_resp.diagnostics().errors().next().is_none()
                            ),
                            None => false,
                        }
                    }
                    _ => false,
                };
                if !allowed {
                    return (false, Some((up_agent, up_group)));
                }
            }
        }
        (true, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_single_token(
        &self,
        agent_id: &str,
        group_id: &str,
        action: &str,
        event: &Event,
        encoded_token: &str,
        propagated: bool,
        res_conf: Option<&BTreeSet<String>>,
        agent_has_integ_defect: &dyn Fn(&str) -> bool,
        build_upstream_dbox: &dyn Fn(&str, &str, &DboxDelegationCtx, u32) -> Value,
        attach_upstream_roles: &dyn Fn(Event, &str, &str) -> Event,
        now_ns: i64,
        pending_fanout: &mut PendingFanout,
    ) -> Result<SingleEval, ApiError> {
        let verified = if propagated {
            self.verify_envelope_token(encoded_token, now_ns)?
        } else {
            self.verify_token_for_caller(encoded_token, agent_id, group_id, now_ns)?
        };
        let snapshot =
            self.check_state_and_stage_fanout(&verified, agent_id, now_ns, pending_fanout)?;

        let mcp_ns_map = read_lock(&self.schemas).mcp_namespace_to_server.clone();
        let in_scope = verified.matches_request_with_mcp_servers(action, event, Some(&mcp_ns_map));

        let mut risk = snapshot.base_risk;
        for subject in chain_subjects(&verified, agent_id) {
            if agent_has_integ_defect(subject) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
        }

        let mut ctx_chain = verified.chain.clone();
        let ctx_hop_count = if propagated {
            if !ctx_chain.iter().any(|m| m == agent_id) {
                ctx_chain.push(agent_id.to_string());
            }
            i64::try_from(ctx_chain.len()).unwrap_or(i64::MAX)
        } else {
            i64::from(verified.hop_count)
        };
        let task_id = verified.task_id.clone();
        let delegation_ctx = DboxDelegationCtx {
            origin: verified.origin.clone(),
            chain: ctx_chain,
            hop_count: ctx_hop_count,
            scopes: verified.effective_scopes.clone(),
            clearance: snapshot.clearance.clone(),
            task_id: task_id.clone(),
            in_scope,
        };

        let allow_workflow_role_delegation = !propagated
            && verified.hop_count >= 2
            && in_scope
            && verified.has_explicit_attenuated_scopes();
        let (chain_policies_ok, denied_upstream) = self.evaluate_cedar_nt(
            &verified,
            agent_id,
            group_id,
            event,
            &delegation_ctx,
            propagated,
            allow_workflow_role_delegation,
            agent_has_integ_defect,
            build_upstream_dbox,
            attach_upstream_roles,
            now_ns,
        );

        let clearance_ok = match res_conf {
            Some(tags) if !tags.is_empty() => tags.iter().all(|tag| {
                snapshot
                    .clearance
                    .iter()
                    .any(|pattern| tag_matches(pattern, tag))
            }),
            _ => true,
        };

        let mut reasons = Vec::new();
        if !in_scope {
            reasons.push(format!(
                "action '{action}' is outside delegation scope intersection"
            ));
        }
        if !chain_policies_ok {
            if let Some((up_agent, up_group)) = denied_upstream {
                reasons.push(format!(
                    "upstream delegator '{up_agent}' in group '{up_group}' denied by non-temporal policy"
                ));
            } else {
                reasons.push("upstream delegator denied by non-temporal policy".to_string());
            }
        }
        if !clearance_ok {
            reasons
                .push("resource confidentiality exceeds delegation origin clearance".to_string());
        }
        if risk >= self.config.risk_threshold {
            reasons.push(format!(
                "delegation chain risk {risk} meets or exceeds threshold {}",
                self.config.risk_threshold
            ));
        }
        let deny_reason = (!reasons.is_empty()).then(|| reasons.join("; "));

        Ok(SingleEval {
            delegation_ctx,
            task_id,
            risk,
            in_scope,
            chain_policies_ok,
            clearance_ok,
            deny_reason,
        })
    }
}

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

/// Returns `true` when `candidate_agent` is already an upstream ancestor (`origin` or a
/// non-tail caveat issuer) of `encoded_token`'s delegation chain.
fn is_upstream_ancestor_of_token(encoded_token: &str, candidate_agent: &str) -> bool {
    let Ok(tok) = DelegationToken::decode(encoded_token) else {
        return false;
    };
    if tok.origin == candidate_agent {
        return true;
    }
    tok.caveats
        .iter()
        .rev()
        .skip(1)
        .any(|c| c.to_agent == candidate_agent)
}

fn collect_task_lineage(
    state: &DelegState,
    task_id: &str,
    extra_source_task_ids: &[&str],
) -> BTreeSet<String> {
    let mut lineage = BTreeSet::new();
    let mut stack: Vec<String> = Vec::with_capacity(1 + extra_source_task_ids.len());
    stack.push(task_id.to_string());
    for &src in extra_source_task_ids {
        if !src.is_empty() {
            stack.push(src.to_string());
        }
    }
    while let Some(cur) = stack.pop() {
        if !lineage.insert(cur.clone()) {
            continue;
        }
        if let Some(parent) = state.get_task(&cur).and_then(|t| t.parent_task_id.as_ref()) {
            stack.push(parent.clone());
        }
    }
    lineage
}

fn obligation_applies_to_scope(
    state: &DelegState,
    ob_task_id: &str,
    scoped_task_id: Option<&str>,
    source_task_ids: &[&str],
) -> bool {
    let Some(req_tid) = scoped_task_id else {
        return true;
    };
    let lineage = collect_task_lineage(state, req_tid, source_task_ids);
    if lineage.contains(ob_task_id) {
        return true;
    }
    let ob_is_subtask = state
        .get_task(ob_task_id)
        .is_some_and(|t| t.parent_task_id.is_some());
    let scope_is_subtask = lineage.iter().any(|tid| {
        state
            .get_task(tid)
            .is_some_and(|t| t.parent_task_id.is_some())
    });
    // Isolate structured subtasks (`parent_task_id.is_some()`) from unrelated sibling/parallel
    // subtasks and child-to-parent scope bleed, while preserving full intersection across
    // unparented root obligations for anti-token-swap and truncation defense.
    !(ob_is_subtask || scope_is_subtask)
}

fn extract_last_caveat_expires_at_ns(encoded_token: &str) -> Option<i64> {
    DelegationToken::decode(encoded_token)
        .ok()
        .and_then(|t| t.caveats.last().map(|c| c.expires_at_ns))
}

fn validate_or_backfill_obligation_expiry(ob: &mut ObligationRecord) -> Result<(), String> {
    let computed_exp = extract_last_caveat_expires_at_ns(&ob.encoded_token).ok_or_else(|| {
        "corrupt persisted delegation state: obligation token cannot be decoded or has no caveats"
            .to_string()
    })?;
    match ob.last_caveat_expires_at_ns {
        None => ob.last_caveat_expires_at_ns = Some(computed_exp),
        Some(cached) if cached != computed_exp => {
            return Err(
                "corrupt persisted delegation state: obligation expiry cache mismatch".to_string(),
            );
        }
        Some(_) => {}
    }
    Ok(())
}

fn serialize_deleg_core(core: &DelegCoreState) -> Result<Vec<u8>, String> {
    serde_json::to_vec(core)
        .map_err(|err| format!("failed to serialize delegation core state: {err}"))
}

fn serialize_deleg_bucket(bucket: &DelegBucketState) -> Result<Vec<u8>, String> {
    serde_json::to_vec(bucket)
        .map_err(|err| format!("failed to serialize delegation bucket state: {err}"))
}

fn deserialize_deleg_bucket(bytes: &[u8], expected_idx: usize) -> Result<DelegBucketState, String> {
    if bytes.is_empty() {
        return Err(format!(
            "corrupt persisted delegation state: empty bucket {expected_idx:02} payload"
        ));
    }
    let bucket: DelegBucketState = serde_json::from_slice(bytes).map_err(|err| {
        format!("corrupt persisted delegation state: bucket {expected_idx:02}: {err}")
    })?;
    for tid in bucket.tasks.keys() {
        if deleg_bucket_idx(tid) != expected_idx {
            return Err(format!(
                "corrupt persisted delegation state: misplaced task '{tid}' in bucket {expected_idx:02}"
            ));
        }
    }
    for agent_id in bucket.obligations.keys() {
        if deleg_bucket_idx(agent_id) != expected_idx {
            return Err(format!(
                "corrupt persisted delegation state: misplaced obligation '{agent_id}' in bucket {expected_idx:02}"
            ));
        }
    }
    Ok(bucket)
}

fn apply_pending_fanout(
    staged: &mut StagedDelegMut,
    pending: &PendingFanout,
) -> Result<bool, ApiError> {
    let mut changed = false;
    for (task_id, edges) in &pending.edges_by_task {
        let task_bucket = deleg_bucket_idx(task_id);
        let Some(existing_task) = staged.state.get_task(task_id) else {
            return Err(ApiError::new(
                error_code::DELEGATION_REVOKED,
                format!("delegation task '{task_id}' is not active"),
            ));
        };
        let mut new_edges = Vec::new();
        for (parent_sig, child_sig) in edges {
            let already = existing_task
                .fanout_children
                .get(parent_sig)
                .is_some_and(|children| children.contains(child_sig));
            if !already {
                new_edges.push((parent_sig, child_sig));
            }
        }
        if new_edges.is_empty() {
            continue;
        }
        let mut add_per_parent: BTreeMap<&str, usize> = BTreeMap::new();
        for (parent_sig, _) in &new_edges {
            *add_per_parent.entry(parent_sig.as_str()).or_insert(0) += 1;
        }
        let max_fanout_usize = usize::try_from(existing_task.max_fanout).unwrap_or(usize::MAX);
        for (parent_sig, add_count) in &add_per_parent {
            let current = existing_task
                .fanout_children
                .get(*parent_sig)
                .map_or(0, BTreeSet::len);
            if current.saturating_add(*add_count) > max_fanout_usize {
                return Err(ApiError::new(
                    error_code::DELEGATION_FANOUT_EXCEEDED,
                    format!(
                        "delegation per-parent fanout limit ({}) exceeded for task '{task_id}'",
                        existing_task.max_fanout
                    ),
                ));
            }
        }
        let total_new = u32::try_from(new_edges.len()).unwrap_or(u32::MAX);
        if existing_task.total_derived.saturating_add(total_new) > existing_task.max_total {
            return Err(ApiError::new(
                error_code::DELEGATION_FANOUT_EXCEEDED,
                format!(
                    "delegation total derived token limit ({}) exceeded for task '{task_id}'",
                    existing_task.max_total
                ),
            ));
        }
        let task = staged
            .bucket_mut(task_bucket)
            .tasks
            .get_mut(task_id)
            .expect("checked above");
        for (parent_sig, child_sig) in new_edges {
            task.fanout_children
                .entry(parent_sig.clone())
                .or_default()
                .insert(child_sig.clone());
        }
        task.total_derived = task.total_derived.saturating_add(total_new);
        changed = true;
    }
    Ok(changed)
}

fn check_task_alive<'a>(
    state: &'a DelegState,
    verified: &VerifiedDelegation,
    now_ns: i64,
) -> Result<&'a TaskRecord, ApiError> {
    if state.core.revoked_nonces.contains(&verified.nonce) {
        return Err(ApiError::new(
            error_code::DELEGATION_REVOKED,
            "delegation token nonce has been revoked",
        ));
    }
    let Some(task) = state.get_task(&verified.task_id) else {
        return Err(ApiError::new(
            error_code::DELEGATION_REVOKED,
            format!("delegation task '{}' is not active", verified.task_id),
        ));
    };
    if !task.open || task.nonce != verified.nonce {
        return Err(ApiError::new(
            error_code::DELEGATION_REVOKED,
            format!(
                "delegation task '{}' is closed or revoked",
                verified.task_id
            ),
        ));
    }
    if now_ns > task.expires_at_ns {
        return Err(ApiError::new(
            error_code::DELEGATION_REVOKED,
            format!("delegation task '{}' has expired", verified.task_id),
        ));
    }
    Ok(task)
}

fn is_obligation_active(state: &DelegState, ob: &ObligationRecord, now_ns: i64) -> bool {
    if ob.closed {
        return false;
    }
    let Some(task) = state.get_task(&ob.task_id) else {
        return false;
    };
    if !task.open || now_ns > task.expires_at_ns || state.core.revoked_nonces.contains(&task.nonce)
    {
        return false;
    }
    if ob
        .last_caveat_expires_at_ns
        .is_some_and(|exp| exp <= now_ns)
    {
        return false;
    }
    true
}

fn persisted_subject_risk(
    state: &DelegState,
    subject: &str,
    now_ns: i64,
    risk_window_ns: i64,
) -> u32 {
    let mut risk = state
        .core
        .risk_scores
        .get(subject)
        .filter(|entry| !is_risk_expired(entry, now_ns, risk_window_ns))
        .map_or(0, |entry| entry.score);
    if state.core.quarantined_agents.contains(subject)
        || state.core.task_ttl_quarantined_agents.contains(subject)
    {
        risk = risk.max(QUARANTINED_RISK);
    }
    risk
}

fn chain_subjects<'a>(
    verified: &'a VerifiedDelegation,
    agent_id: &'a str,
) -> impl Iterator<Item = &'a str> {
    std::iter::once(verified.origin.as_str())
        .chain(verified.chain.iter().map(String::as_str))
        .chain(std::iter::once(agent_id))
}

fn max_persisted_chain_risk(
    state: &DelegState,
    verified: &VerifiedDelegation,
    agent_id: &str,
    now_ns: i64,
    risk_window_ns: i64,
) -> u32 {
    chain_subjects(verified, agent_id)
        .map(|subject| persisted_subject_risk(state, subject, now_ns, risk_window_ns))
        .max()
        .unwrap_or(0)
}

fn raw_scopes_subset_of(child: &[String], parent: &[String]) -> bool {
    let Ok(child_parsed) = child
        .iter()
        .map(|s| DelegationScope::parse(s))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Ok(parent_parsed) = parent
        .iter()
        .map(|s| DelegationScope::parse(s))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    child_parsed
        .iter()
        .all(|c| parent_parsed.iter().any(|p| c.is_subset_of(p)))
}

fn clearance_covered_by(child_clearance: &[String], parent_clearance: &[String]) -> bool {
    child_clearance
        .iter()
        .all(|c| parent_clearance.iter().any(|p| tag_matches(p, c)))
}

fn merge_task_ids(primary: String, extra: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(1 + extra.len());
    if seen.insert(primary.clone()) {
        out.push(primary);
    }
    for tid in extra {
        if seen.insert(tid.clone()) {
            out.push(tid);
        }
    }
    out
}

fn merge_obligation_evals(
    mut evals: Vec<SingleEval>,
    pending_fanout: PendingFanout,
) -> DelegationEvalOutcome {
    if evals.len() == 1 {
        let single = evals.pop().expect("single obligation present");
        let task_id = single.task_id;
        return DelegationEvalOutcome {
            delegation_ctx: Some(single.delegation_ctx),
            risk: single.risk,
            task_id: Some(task_id.clone()),
            task_ids: vec![task_id],
            in_scope: single.in_scope,
            chain_policies_ok: single.chain_policies_ok,
            clearance_ok: single.clearance_ok,
            deny_reason: single.deny_reason,
            pending_fanout,
        };
    }

    let in_scope = evals.iter().all(|e| e.in_scope);
    let chain_policies_ok = evals.iter().all(|e| e.chain_policies_ok);
    let clearance_ok = evals.iter().all(|e| e.clearance_ok);
    let risk = evals.iter().map(|e| e.risk).max().unwrap_or(0);

    let reasons: Vec<String> = evals.iter().filter_map(|e| e.deny_reason.clone()).collect();
    let deny_reason = (!reasons.is_empty()).then(|| reasons.join("; "));

    let mut seen_tasks = BTreeSet::new();
    let mut task_ids = Vec::with_capacity(evals.len());
    for eval in &evals {
        if seen_tasks.insert(eval.task_id.clone()) {
            task_ids.push(eval.task_id.clone());
        }
    }

    let mut seen_chain = BTreeSet::new();
    let mut merged_chain = Vec::new();
    for eval in &evals {
        for member in &eval.delegation_ctx.chain {
            if seen_chain.insert(member.clone()) {
                merged_chain.push(member.clone());
            }
        }
    }

    let mut common_scopes: BTreeSet<String> =
        evals[0].delegation_ctx.scopes.iter().cloned().collect();
    for eval in &evals[1..] {
        let next: BTreeSet<String> = eval.delegation_ctx.scopes.iter().cloned().collect();
        common_scopes.retain(|scope| next.contains(scope));
    }

    let mut common_clearance: BTreeSet<String> =
        evals[0].delegation_ctx.clearance.iter().cloned().collect();
    for eval in &evals[1..] {
        let next: BTreeSet<String> = eval.delegation_ctx.clearance.iter().cloned().collect();
        common_clearance.retain(|tag| next.contains(tag));
    }

    let hop_count = evals
        .iter()
        .map(|e| e.delegation_ctx.hop_count)
        .max()
        .unwrap_or(0);
    let first = &evals[0];
    let delegation_ctx = DboxDelegationCtx {
        origin: first.delegation_ctx.origin.clone(),
        chain: merged_chain,
        hop_count,
        scopes: common_scopes.into_iter().collect(),
        clearance: common_clearance.into_iter().collect(),
        task_id: first.task_id.clone(),
        in_scope,
    };

    DelegationEvalOutcome {
        delegation_ctx: Some(delegation_ctx),
        risk,
        task_id: Some(first.task_id.clone()),
        task_ids,
        in_scope,
        chain_policies_ok,
        clearance_ok,
        deny_reason,
        pending_fanout,
    }
}

fn build_non_temporal_authorizer(
    policy_source: &str,
    schemas: &BoxSchemas,
) -> Result<CedarNtState, String> {
    if policy_source.trim().is_empty() {
        return Ok(CedarNtState {
            authorizer: None,
            fail_closed_empty: false,
        });
    }
    let parsed = ParsedPolicySet::parse(policy_source, &schemas.service)
        .map_err(|err| format!("failed to parse policy for non-temporal subset: {err}"))?;
    let non_temporal_sources: Vec<String> = parsed
        .policies()
        .filter(|policy| !policy.uses_temporal())
        .map(|policy| policy.expanded_source())
        .collect();
    if non_temporal_sources.is_empty() {
        // Non-empty policy containing only temporal rules must fail closed (0-rule Deny),
        // never fail open to `None`.
        let empty_parsed = ParsedPolicySet::parse("", &schemas.service)
            .map_err(|err| format!("failed to parse empty non-temporal policy subset: {err}"))?;
        let lowered = empty_parsed
            .lower(&schemas.policy)
            .map_err(|err| format!("failed to lower empty non-temporal policy subset: {err}"))?;
        let authorizer = Authorizer::builder(lowered)
            .temporal_engine(NoopTemporalEngine)
            .mirror_rule(MirrorRule::Strict)
            .build()
            .map_err(|err| format!("failed to build empty non-temporal authorizer: {err}"))?;
        return Ok(CedarNtState {
            authorizer: Some(authorizer),
            fail_closed_empty: true,
        });
    }
    let nt_source = non_temporal_sources.join("\n\n");
    let nt_parsed = ParsedPolicySet::parse(&nt_source, &schemas.service)
        .map_err(|err| format!("failed to re-parse non-temporal policy subset: {err}"))?;
    let nt_parsed = match nt_parsed.with_ids(IdSource::Annotation) {
        Ok(with_ids) => with_ids,
        Err(DogwoodError::PolicyId(id_err)) if id_err.kind() == PolicyIdErrorKind::Missing => {
            ParsedPolicySet::parse(&nt_source, &schemas.service)
                .map_err(|err| format!("failed to re-parse non-temporal policy subset: {err}"))?
        }
        Err(err) => {
            return Err(format!("non-temporal policy id assignment failed: {err}"));
        }
    };
    let lowered = nt_parsed
        .lower(&schemas.policy)
        .map_err(|err| format!("failed to lower non-temporal policy subset: {err}"))?;
    let validation = Validator::new().validate(&lowered);
    if !validation.validation_passed() {
        let errs: Vec<String> = validation
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(format!(
            "non-temporal policy validation failed: {}",
            errs.join("; ")
        ));
    }
    let authorizer = Authorizer::builder(lowered)
        .temporal_engine(NoopTemporalEngine)
        .mirror_rule(MirrorRule::Strict)
        .build()
        .map_err(|err| format!("failed to build non-temporal authorizer: {err}"))?;
    Ok(CedarNtState {
        authorizer: Some(authorizer),
        fail_closed_empty: false,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use dbox_proto::{
        ACTION_FS_READ, ACTION_HTTP_REQUEST, ACTION_SHELL_EXEC, FS_READ_OPERATION_TYPE,
        KIND_REQUEST, NodeIdentity, Value, build_event, entity_value,
    };
    use dogwood_local_engine::DurableLog;
    use ring::hmac::{HMAC_SHA256, Key, sign};

    use super::*;
    use crate::engine::{RetentionConfig, recover_from_log};
    use crate::schema::{DboxContextInput, build_dbox_context_value, load_box_schemas};

    fn default_upstream_dbox(
        _agent: &str,
        _group: &str,
        deleg: &DboxDelegationCtx,
        risk: u32,
    ) -> Value {
        let empty = BTreeSet::new();
        build_dbox_context_value(&DboxContextInput {
            delegation: Some(deleg),
            direct_roles: &empty,
            conf: &empty,
            integ: &empty,
            payload_conf: &empty,
            payload_integ: &empty,
            res_conf: None,
            res_integ: None,
            res_tags: None,
            scoped_targets: None,
            scoped_channels: None,
            scoped_pair_matched: false,
            transition: None,
            risk: i64::from(risk),
        })
    }

    const KEY_V1: &[u8] = b"test-delegation-key-v1-0123456789ab";
    const KEY_V2: &[u8] = b"test-delegation-key-v2-fedcba987654";
    const BASE_NOW_NS: i64 = 1_000_000_000_000;

    const DEFAULT_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("forbid_group_g_http")
forbid (principal, action == Box::Action::"http:request", resource == Box::Resource::"group-g");

@id("temporal_block_after_env")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#;

    fn make_batch_log(log: Arc<DurableLog>) -> Arc<BatchLog> {
        let recovered = recover_from_log(&log, BASE_NOW_NS, RetentionConfig::default())
            .expect("recover empty log");
        Arc::new(BatchLog::start(log, &recovered, 64).expect("start batch log"))
    }

    fn make_manager(
        config: DelegationConfig,
        policy: &str,
    ) -> (DelegationManager, Arc<BatchLog>, Arc<DurableLog>) {
        let log = Arc::new(DurableLog::ephemeral().expect("ephemeral log"));
        let batch_log = make_batch_log(log.clone());
        let schemas = load_box_schemas().expect("load box schemas");
        let mgr = DelegationManager::open(config, None, batch_log.clone(), schemas, policy)
            .expect("open delegation manager");
        (mgr, batch_log, log)
    }

    fn root_request(
        task_id: &str,
        to_agent: &str,
        to_group: &str,
        scopes: Vec<&str>,
    ) -> IssueDelegationRequest {
        IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: task_id.to_string(),
            parent_task_id: None,
            to_agent: to_agent.to_string(),
            to_group: to_group.to_string(),
            scopes: scopes.into_iter().map(str::to_string).collect(),
            max_hops: 3,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:internal:*".to_string()],
        }
    }

    fn fs_read_ev(agent: &str, group: &str, path: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-fs",
            &[
                ("path", Value::String(path.to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
    }

    fn shell_exec_ev(agent: &str, group: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_SHELL_EXEC,
            KIND_REQUEST,
            "req-shell",
            &[
                ("command", Value::String("echo hi".to_string())),
                ("program", Value::String("echo".to_string())),
                ("arg_count", Value::Int(1)),
                ("cwd", Value::String("/workspace".to_string())),
            ],
            None,
        )
    }

    fn http_req_ev(agent: &str, group: &str, host: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-http",
            &[
                ("host", Value::String(host.to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/v1/send".to_string())),
                ("body_bytes", Value::Int(32)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        )
    }

    /// Forges an offline caveat hop with a cryptographically valid chained HMAC, bypassing
    /// client-side `DelegationToken::attenuate` validation to test server-side enforcement.
    fn forge_chain_append(token: &DelegationToken, caveat: DelegationCaveat) -> DelegationToken {
        let prev_sig = hex::decode(&token.signature).expect("valid hex sig");
        let mut msg = Vec::new();
        let put_str = |buf: &mut Vec<u8>, s: &str| {
            let len = u32::try_from(s.len()).expect("len fits u32");
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        put_str(&mut msg, &caveat.to_agent);
        put_str(&mut msg, &caveat.to_group);
        let count = u32::try_from(caveat.scopes.len()).expect("count fits u32");
        msg.extend_from_slice(&count.to_be_bytes());
        for s in &caveat.scopes {
            put_str(&mut msg, s);
        }
        msg.extend_from_slice(&caveat.expires_at_ns.to_be_bytes());
        msg.push(u8::from(caveat.redelegate));
        msg.push(u8::from(caveat.cross_group_allowed));

        let tag = sign(&Key::new(HMAC_SHA256, &prev_sig), &msg);
        let mut forged = token.clone();
        forged.caveats.push(caveat);
        forged.signature = hex::encode(tag.as_ref());
        forged
    }

    #[test]
    fn d1_d2_d3_scope_intersection_max_hops_and_tamper_checks() {
        let (mgr, _, _) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );
        let mut req = root_request(
            "task-d1",
            "agent-a",
            "group-g",
            vec!["fs:read:path=/workspace/**"],
        );
        req.max_hops = 2;
        let issued = mgr.issue_root(req, BASE_NOW_NS).expect("issue root");
        let root_tok = DelegationToken::decode(&issued.token).expect("decode root");
        let hop2_tok = root_tok
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/**".to_string()],
                expires_at_ns: issued.expires_at_ns - 1_000,
                redelegate: true,
                cross_group_allowed: true,
            })
            .expect("attenuate hop2");
        let hop2_encoded = hop2_tok.encode().expect("encode hop2");

        // D1: in-scope read allowed, out-of-scope shell or path denied via in_scope=false.
        let ok_ev = fs_read_ev("agent-b", "group-h", "/workspace/sub/doc.txt");
        let ok = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &ok_ev,
                Some(&hop2_encoded),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 10,
            )
            .expect("evaluate in-scope");
        assert!(ok.in_scope);
        assert!(ok.chain_policies_ok);
        assert!(ok.clearance_ok);
        assert!(ok.deny_reason.is_none());
        let ctx = ok.delegation_ctx.expect("delegation ctx present");
        assert_eq!(ctx.hop_count, 2);
        assert!(ctx.in_scope);

        let shell_ev = shell_exec_ev("agent-b", "group-h");
        let oos = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_SHELL_EXEC,
                &shell_ev,
                Some(&hop2_encoded),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 20,
            )
            .expect("evaluate out-of-scope");
        assert!(!oos.in_scope);
        assert!(!oos.delegation_ctx.expect("ctx").in_scope);
        assert!(oos.deny_reason.is_some());

        // D2: forged 3rd hop exceeding max_hops=2 rejected with DELEGATION_INVALID.
        let hop3_forged = forge_chain_append(
            &hop2_tok,
            DelegationCaveat {
                to_agent: "agent-c".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/a.txt".to_string()],
                expires_at_ns: issued.expires_at_ns - 2_000,
                redelegate: false,
                cross_group_allowed: false,
            },
        )
        .encode()
        .expect("encode forged hop3");
        let err = mgr
            .evaluate_request(
                "agent-c",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-c", "group-h", "/workspace/sub/a.txt"),
                Some(&hop3_forged),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 30,
            )
            .expect_err("hop > max_hops must fail");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);

        // D3: tampered origin and mismatched tail binding rejected with DELEGATION_INVALID.
        let mut tampered = hop2_tok.clone();
        tampered.origin = "admin-root".to_string();
        let tampered_enc = tampered.encode().expect("encode tampered");
        let err = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &ok_ev,
                Some(&tampered_enc),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 40,
            )
            .expect_err("tampered origin must fail");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);

        let err = mgr
            .evaluate_request(
                "agent-other",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-other", "group-h", "/workspace/sub/doc.txt"),
                Some(&hop2_encoded),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 50,
            )
            .expect_err("wrong caller identity must fail tail binding");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);
    }

    #[test]
    fn d4_d5_truncation_defense_obligations_intersection_and_non_ambient() {
        let config =
            DelegationConfig::with_key("k1", KEY_V1.to_vec()).with_non_ambient("svc-privileged");
        let (mgr, _, _) = make_manager(config, DEFAULT_POLICY);

        // D5: non-ambient service agent without token is rejected with 403 DELEGATION_INVALID.
        let svc_ev = shell_exec_ev("svc-privileged", "group-h");
        let err = mgr
            .evaluate_request(
                "svc-privileged",
                "group-h",
                ACTION_SHELL_EXEC,
                &svc_ev,
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS,
            )
            .expect_err("non-ambient agent without token must be denied");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);
        assert_eq!(err.status_code(), 403);

        // D4: ambient agent with two open obligations must satisfy intersection of BOTH.
        let t1 = mgr
            .issue_root(
                root_request(
                    "task-ob-1",
                    "agent-a",
                    "group-g",
                    vec!["fs:read:path=/workspace/**"],
                ),
                BASE_NOW_NS,
            )
            .expect("issue t1");
        let tok_b1 = DelegationToken::decode(&t1.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                expires_at_ns: t1.expires_at_ns - 100,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        mgr.register_handoff_obligation("agent-b", "group-h", &tok_b1, BASE_NOW_NS + 10)
            .expect("register obligation 1");

        // Dropping the token cannot escalate to shell:exec.
        let dropped_shell = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_SHELL_EXEC,
                &shell_exec_ev("agent-b", "group-h"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 20,
            )
            .expect("obligation evaluation succeeds with in_scope=false");
        assert!(!dropped_shell.in_scope);
        assert!(dropped_shell.delegation_ctx.is_some());
        assert!(dropped_shell.deny_reason.is_some());

        // Add a narrower second obligation; top-level read fails intersection, sub-path passes.
        let t2 = mgr
            .issue_root(
                root_request(
                    "task-ob-2",
                    "agent-x",
                    "group-g",
                    vec!["fs:read:path=/workspace/sub/**"],
                ),
                BASE_NOW_NS,
            )
            .expect("issue t2");
        let tok_b2 = DelegationToken::decode(&t2.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/**".to_string()],
                expires_at_ns: t2.expires_at_ns - 100,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        mgr.register_handoff_obligation("agent-b", "group-h", &tok_b2, BASE_NOW_NS + 30)
            .expect("register obligation 2");

        let top_read = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/top.txt"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 40,
            )
            .expect("intersection eval");
        assert!(!top_read.in_scope);
        assert!(top_read.deny_reason.is_some());

        let sub_read = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/sub/file.txt"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 50,
            )
            .expect("intersection eval");
        assert!(sub_read.in_scope);
        assert!(sub_read.deny_reason.is_none());

        // Closing both tasks releases agent-b back to direct mode.
        mgr.close_task("task-ob-1", BASE_NOW_NS + 60)
            .expect("close t1");
        mgr.close_task("task-ob-2", BASE_NOW_NS + 70)
            .expect("close t2");
        let direct = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_SHELL_EXEC,
                &shell_exec_ev("agent-b", "group-h"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 80,
            )
            .expect("direct mode");
        assert!(direct.delegation_ctx.is_none());
        assert!(direct.in_scope);
        assert!(direct.deny_reason.is_none());
    }

    #[test]
    fn d6_d7_d8_d9_revocation_cycle_fanout_and_offline_widening() {
        let (mgr, _, _) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );
        let mut req = root_request(
            "task-limits",
            "agent-a",
            "group-g",
            vec!["fs:read:path=/workspace/**"],
        );
        req.max_hops = 4;
        req.max_fanout = 2;
        req.max_total = 3;
        let issued = mgr.issue_root(req, BASE_NOW_NS).expect("issue root");
        let root_tok = DelegationToken::decode(&issued.token).unwrap();

        // D7: forged cycle A -> B -> A rejected.
        let hop_b = root_tok
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/**".to_string()],
                expires_at_ns: issued.expires_at_ns - 100,
                redelegate: true,
                cross_group_allowed: true,
            })
            .unwrap();
        let cycle_tok = forge_chain_append(
            &hop_b,
            DelegationCaveat {
                to_agent: "agent-a".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/x.txt".to_string()],
                expires_at_ns: issued.expires_at_ns - 200,
                redelegate: false,
                cross_group_allowed: false,
            },
        )
        .encode()
        .unwrap();
        let err = mgr
            .evaluate_request(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-a", "group-g", "/workspace/sub/x.txt"),
                Some(&cycle_tok),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 10,
            )
            .expect_err("cycle must fail");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);

        // D9: forged offline scope widening rejected.
        let widened_tok = forge_chain_append(
            &root_tok,
            DelegationCaveat {
                to_agent: "agent-w".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/**".to_string()],
                expires_at_ns: issued.expires_at_ns - 100,
                redelegate: false,
                cross_group_allowed: false,
            },
        )
        .encode()
        .unwrap();
        let err = mgr
            .evaluate_request(
                "agent-w",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-w", "group-h", "/etc/passwd"),
                Some(&widened_tok),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 20,
            )
            .expect_err("offline widening must fail");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);

        // D8: per-parent fanout limit (max_fanout=2) blocks 3rd distinct child with 429.
        let child = |name: &str, redelegate: bool| {
            root_tok
                .attenuate(DelegationCaveat {
                    to_agent: name.to_string(),
                    to_group: "group-h".to_string(),
                    scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                    expires_at_ns: issued.expires_at_ns - 100,
                    redelegate,
                    cross_group_allowed: false,
                })
                .unwrap()
        };
        let c1_tok = child("agent-c1", true);
        let c1 = c1_tok.encode().unwrap();
        let c2 = child("agent-c2", false).encode().unwrap();
        let c3 = child("agent-c3", false).encode().unwrap();

        // Reusing c1 twice counts once.
        for _ in 0..2 {
            mgr.evaluate_request(
                "agent-c1",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-c1", "group-h", "/workspace/a.txt"),
                Some(&c1),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 30,
            )
            .expect("c1 allowed");
        }
        mgr.evaluate_request(
            "agent-c2",
            "group-h",
            ACTION_FS_READ,
            &fs_read_ev("agent-c2", "group-h", "/workspace/a.txt"),
            Some(&c2),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 40,
        )
        .expect("c2 allowed");
        let fanout_err = mgr
            .evaluate_request(
                "agent-c3",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-c3", "group-h", "/workspace/a.txt"),
                Some(&c3),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 50,
            )
            .expect_err("3rd sibling exceeds max_fanout=2");
        assert_eq!(
            fanout_err.error.code,
            error_code::DELEGATION_FANOUT_EXCEEDED
        );
        assert_eq!(fanout_err.status_code(), 429);

        // Grandchild 1 reaches total_derived=3 (max_total=3); grandchild 2 is blocked by max_total.
        let gc1 = c1_tok
            .attenuate(DelegationCaveat {
                to_agent: "agent-gc1".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                expires_at_ns: issued.expires_at_ns - 200,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let gc2 = c1_tok
            .attenuate(DelegationCaveat {
                to_agent: "agent-gc2".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                expires_at_ns: issued.expires_at_ns - 200,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        mgr.evaluate_request(
            "agent-gc1",
            "group-h",
            ACTION_FS_READ,
            &fs_read_ev("agent-gc1", "group-h", "/workspace/a.txt"),
            Some(&gc1),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 55,
        )
        .expect("gc1 fits within max_total=3");
        let total_err = mgr
            .evaluate_request(
                "agent-gc2",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-gc2", "group-h", "/workspace/a.txt"),
                Some(&gc2),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 58,
            )
            .expect_err("gc2 exceeds max_total=3");
        assert_eq!(total_err.error.code, error_code::DELEGATION_FANOUT_EXCEEDED);
        assert_eq!(total_err.status_code(), 429);

        // D6: closing task revokes all tokens immediately (403 DELEGATION_REVOKED).
        let closed = mgr
            .close_task("task-limits", BASE_NOW_NS + 60)
            .expect("close task");
        assert!(closed.closed);
        let rev_err = mgr
            .evaluate_request(
                "agent-c1",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-c1", "group-h", "/workspace/a.txt"),
                Some(&c1),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 70,
            )
            .expect_err("closed task token must be revoked");
        assert_eq!(rev_err.error.code, error_code::DELEGATION_REVOKED);
        assert_eq!(rev_err.status_code(), 403);
    }

    #[test]
    fn d10_d11_d12_risk_propagation_cross_group_cedar_nt_and_clearance() {
        let (mgr, _, _) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );
        let issued = mgr
            .issue_root(
                root_request(
                    "task-policy",
                    "agent-a",
                    "group-g",
                    vec![
                        "http:request:host=api.example.com",
                        "fs:read:path=/workspace/**",
                    ],
                ),
                BASE_NOW_NS,
            )
            .expect("issue root");
        let tok_b = DelegationToken::decode(&issued.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec![
                    "http:request:host=api.example.com".to_string(),
                    "fs:read:path=/workspace/**".to_string(),
                ],
                expires_at_ns: issued.expires_at_ns - 100,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();

        // D11: group-g forbids http:request while group-h allows it -> Cedar_nt denies upstream A.
        let http_ev = http_req_ev("agent-b", "group-h", "api.example.com");
        let cross_group = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 10,
            )
            .expect("evaluate cross-group");
        assert!(cross_group.in_scope);
        assert!(!cross_group.chain_policies_ok);
        assert!(cross_group.deny_reason.is_some());

        // D10: upstream agent-a integrity defect lifts chain risk to 2 (projected to context.dbox.risk),
        // without hard-blocking under the default risk_threshold = 3; an explicit risk_threshold = 2
        // override (or chain risk >= 3) still hard-blocks delegation.
        let fs_ev = fs_read_ev("agent-b", "group-h", "/workspace/report.txt");
        let tainted = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                None,
                &|agent| agent == "agent-a",
                &default_upstream_dbox,
                BASE_NOW_NS + 20,
            )
            .expect("evaluate tainted chain");
        assert!(tainted.in_scope);
        assert!(tainted.chain_policies_ok);
        assert_eq!(tainted.risk, 2);
        assert!(
            tainted.deny_reason.is_none(),
            "risk=2 should not hard-block under default risk_threshold=3"
        );

        let mut strict_cfg = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        strict_cfg.risk_threshold = 2;
        let (strict_mgr, _strict_batch, _strict_log) = make_manager(strict_cfg, DEFAULT_POLICY);
        let strict_root = strict_mgr
            .issue_root(
                root_request(
                    "task-d10-strict",
                    "agent-a",
                    "group-g",
                    vec!["fs:read:path=/workspace/**"],
                ),
                BASE_NOW_NS,
            )
            .expect("issue strict root");
        let strict_tok_b = DelegationToken::decode(&strict_root.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                expires_at_ns: strict_root.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: true,
            })
            .unwrap()
            .encode()
            .unwrap();
        let strict_tainted = strict_mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&strict_tok_b),
                None,
                &|agent| agent == "agent-a",
                &default_upstream_dbox,
                BASE_NOW_NS + 20,
            )
            .expect("evaluate tainted chain with risk_threshold=2");
        assert_eq!(strict_tainted.risk, 2);
        assert!(
            strict_tainted.deny_reason.is_some(),
            "explicit risk_threshold=2 override must hard-block at risk=2"
        );

        // D12: resource confidentiality outside origin clearance ("secret:internal:*") is denied.
        let pii = BTreeSet::from(["secret:pii".to_string()]);
        let denied_clear = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                Some(&pii),
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 30,
            )
            .expect("evaluate clearance violation");
        assert!(!denied_clear.clearance_ok);
        assert!(denied_clear.deny_reason.is_some());

        let internal = BTreeSet::from(["secret:internal:spec".to_string()]);
        let allowed_clear = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                Some(&internal),
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 40,
            )
            .expect("evaluate matching clearance");
        assert!(allowed_clear.clearance_ok);
        assert!(allowed_clear.deny_reason.is_none());

        // Risk hit and quarantine persist and propagate to downstream callers.
        mgr.record_risk_hit("agent-a", 2, BASE_NOW_NS + 45)
            .expect("record risk hit");
        let risk_below = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 50,
            )
            .expect("evaluate after risk=2 hit");
        assert_eq!(risk_below.risk, 2);
        assert!(
            risk_below.deny_reason.is_none(),
            "risk=2 remains below default risk_threshold=3"
        );

        mgr.record_risk_hit("agent-a", 1, BASE_NOW_NS + 52)
            .expect("record third risk hit");
        let risk_out = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 55,
            )
            .expect("evaluate after risk=3 hit");
        assert_eq!(risk_out.risk, 3);
        assert!(risk_out.deny_reason.is_some());

        mgr.quarantine_agent("user-alice")
            .expect("quarantine origin");
        let quar_out = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 60,
            )
            .expect("evaluate quarantined origin");
        assert_eq!(quar_out.risk, QUARANTINED_RISK);
        assert!(quar_out.deny_reason.is_some());

        // Policy update rebuilds cedar_nt (and empty non-temporal subset falls back to None).
        mgr.update_policy(r#"@id("allow_http") permit (principal, action == Box::Action::"http:request", resource);"#)
            .expect("update policy");
        let after_update = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 70,
            )
            .expect("evaluate after policy update");
        assert!(after_update.chain_policies_ok);

        mgr.update_policy(
            r#"
@id("only_temporal")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#,
        )
        .expect("temporal-only policy builds 0-rule fail-closed Cedar_nt");
        let nt_temporal_only = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 80,
            )
            .expect("evaluate when policy has only temporal rules");
        assert!(!nt_temporal_only.chain_policies_ok);
        assert!(nt_temporal_only.deny_reason.is_some());

        // Truly empty policy yields None (no non-temporal constraints).
        mgr.update_policy("").expect("empty policy sets None");
        let nt_empty = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&tok_b),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 85,
            )
            .expect("evaluate when policy is truly empty");
        assert!(nt_empty.chain_policies_ok);
    }

    #[test]
    fn d13_persistence_restart_key_rotation_corrupt_meta_and_fail_next_meta_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("deleg.redb");

        let (root_token, hop2_token) = {
            let log = Arc::new(DurableLog::open(&db_path).expect("open durable log"));
            let batch_log = make_batch_log(log.clone());
            let schemas = load_box_schemas().expect("load schemas");
            let mgr = DelegationManager::open(
                DelegationConfig::with_key("k1", KEY_V1.to_vec()),
                None,
                batch_log.clone(),
                schemas,
                DEFAULT_POLICY,
            )
            .expect("open mgr");

            // fail_next_meta rolls back issue_root without leaving ghost task in memory.
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let err = mgr
                .issue_root(
                    root_request(
                        "task-persist",
                        "agent-a",
                        "group-g",
                        vec!["fs:read:path=/workspace/**"],
                    ),
                    BASE_NOW_NS,
                )
                .expect_err("injected meta failure must return 503");
            assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);
            assert_eq!(err.status_code(), 503);

            // Retrying with the same task_id succeeds after rollback.
            let issued = mgr
                .issue_root(
                    root_request(
                        "task-persist",
                        "agent-a",
                        "group-g",
                        vec!["fs:read:path=/workspace/**"],
                    ),
                    BASE_NOW_NS,
                )
                .expect("retry issue_root succeeds");
            let hop2 = DelegationToken::decode(&issued.token)
                .unwrap()
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_string(),
                    to_group: "group-h".to_string(),
                    scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                    expires_at_ns: issued.expires_at_ns - 100,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .unwrap()
                .encode()
                .unwrap();

            // fail_next_meta rolls back register_handoff_obligation cleanly.
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let ob_err = mgr
                .register_handoff_obligation("agent-b", "group-h", &hop2, BASE_NOW_NS + 5)
                .expect_err("injected meta failure on obligation");
            assert_eq!(ob_err.error.code, error_code::STORAGE_UNAVAILABLE);
            let direct = mgr
                .evaluate_request(
                    "agent-b",
                    "group-h",
                    ACTION_SHELL_EXEC,
                    &shell_exec_ev("agent-b", "group-h"),
                    None,
                    None,
                    &|_| false,
                    &default_upstream_dbox,
                    BASE_NOW_NS + 6,
                )
                .expect("rolled-back obligation must not linger");
            assert!(direct.delegation_ctx.is_none());

            // fail_next_meta rolls back fanout recording cleanly.
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let fan_err = mgr
                .evaluate_request(
                    "agent-b",
                    "group-h",
                    ACTION_FS_READ,
                    &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                    Some(&hop2),
                    None,
                    &|_| false,
                    &default_upstream_dbox,
                    BASE_NOW_NS + 10,
                )
                .expect_err("injected meta failure on fanout write");
            assert_eq!(fan_err.error.code, error_code::STORAGE_UNAVAILABLE);

            // Retry succeeds and persists fanout.
            let ok = mgr
                .evaluate_request(
                    "agent-b",
                    "group-h",
                    ACTION_FS_READ,
                    &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                    Some(&hop2),
                    None,
                    &|_| false,
                    &default_upstream_dbox,
                    BASE_NOW_NS + 15,
                )
                .expect("retry after fanout rollback succeeds");
            assert!(ok.in_scope);

            // fail_next_meta rolls back record_risk_hit and quarantine_agent cleanly.
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            assert_eq!(
                mgr.record_risk_hit("agent-a", 5, BASE_NOW_NS + 16)
                    .expect_err("risk write failure")
                    .error
                    .code,
                error_code::STORAGE_UNAVAILABLE
            );
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            assert_eq!(
                mgr.quarantine_agent("agent-a")
                    .expect_err("quarantine write failure")
                    .error
                    .code,
                error_code::STORAGE_UNAVAILABLE
            );
            let clean = mgr
                .evaluate_request(
                    "agent-b",
                    "group-h",
                    ACTION_FS_READ,
                    &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                    Some(&hop2),
                    None,
                    &|_| false,
                    &default_upstream_dbox,
                    BASE_NOW_NS + 18,
                )
                .expect("rolled-back risk/quarantine leaves risk at 0");
            assert_eq!(clean.risk, 0);

            // fail_next_meta rolls back close_task cleanly.
            batch_log.fail_next_meta.store(true, Ordering::Relaxed);
            let close_err = mgr
                .close_task("task-persist", BASE_NOW_NS + 20)
                .expect_err("injected meta failure on close_task");
            assert_eq!(close_err.error.code, error_code::STORAGE_UNAVAILABLE);
            mgr.evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                Some(&hop2),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 25,
            )
            .expect("task remains open after rolled-back close");

            // Close task durably before restart.
            mgr.close_task("task-persist", BASE_NOW_NS + 30)
                .expect("close task");
            (issued.token, hop2)
        };

        // Reopen with dual-key rotation (k2 active, k1 verify-only) and verify revocation survives.
        let log = Arc::new(DurableLog::open(&db_path).expect("reopen durable log"));
        let recovered = crate::engine::recover_from_log_at(
            &log,
            Some(&db_path),
            BASE_NOW_NS + 40,
            RetentionConfig::default(),
        )
        .expect("recover sharded deleg meta");
        assert!(recovered.delegation_state.core_or_legacy.is_some());
        let batch_log = make_batch_log(log.clone());
        let schemas = load_box_schemas().expect("load schemas");
        let rotated_cfg =
            DelegationConfig::with_key("k2", KEY_V2.to_vec()).add_verify_key("k1", KEY_V1.to_vec());
        let mgr = DelegationManager::open_recovered(
            rotated_cfg,
            recovered.delegation_state,
            batch_log.clone(),
            Arc::new(schemas.clone()),
            DEFAULT_POLICY,
            RetentionConfig::default().retention_ns,
            SecurityBenchOptions::default(),
        )
        .expect("reopen mgr from persisted meta");

        let err = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                Some(&hop2_token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 40,
            )
            .expect_err("revoked token must remain rejected after restart");
        assert_eq!(err.error.code, error_code::DELEGATION_REVOKED);
        let root_err = mgr
            .evaluate_request(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-a", "group-g", "/workspace/a.txt"),
                Some(&root_token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 45,
            )
            .expect_err("revoked root token must remain rejected after restart");
        assert_eq!(root_err.error.code, error_code::DELEGATION_REVOKED);

        // New root tokens are signed with rotated active key k2.
        let new_issued = mgr
            .issue_root(
                root_request(
                    "task-k2",
                    "agent-a",
                    "group-g",
                    vec!["fs:read:path=/workspace/**"],
                ),
                BASE_NOW_NS + 50,
            )
            .expect("issue under k2");
        assert_eq!(
            DelegationToken::decode(&new_issued.token).unwrap().kid,
            "k2"
        );

        // Corrupt persisted bytes must fail closed on startup.
        let corrupt = DelegationManager::open(
            DelegationConfig::with_key("k2", KEY_V2.to_vec()),
            Some(b"{corrupt-json".to_vec()),
            batch_log,
            schemas,
            DEFAULT_POLICY,
        );
        assert!(corrupt.is_err());
    }

    #[test]
    fn issue_root_persists_obligation_and_handoff_enforces_origin_cedar_and_peer_propagation() {
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);
@id("allow_handoff")
permit (principal, action == Box::Action::"agent:handoff", resource);
@id("forbid_a_handoff_when_tainted")
forbid (principal == Box::Agent::"agent-a", action == Box::Action::"agent:handoff", resource)
when {
    context has dbox && context.dbox.conf.contains("secret:env")
};
@id("forbid_a_http")
forbid (principal == Box::Agent::"agent-a", action == Box::Action::"http:request", resource);
"#;
        let (mgr, _batch, _log) =
            make_manager(DelegationConfig::with_key("k1", KEY_V1.to_vec()), policy);

        // 1. issue_root atomically installs an active obligation on req.to_agent ("agent-a"),
        // so dropping the root token CANNOT escape scope limits.
        let root = mgr
            .issue_root(
                root_request(
                    "task-f05",
                    "agent-a",
                    "group-g",
                    vec!["fs:read:path=/workspace/a.txt"],
                ),
                BASE_NOW_NS,
            )
            .expect("issue root");
        assert!(mgr.has_active_obligations("agent-a", BASE_NOW_NS + 1));
        let drop_attempt = mgr
            .evaluate_request(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-a", "group-g", "/workspace/other.txt"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 2,
            )
            .expect("eval without token uses initial root obligation");
        assert!(!drop_attempt.in_scope);
        assert_eq!(drop_attempt.task_ids, vec!["task-f05".to_string()]);

        // 2. Single-hop handoff (chain.len() == 1) with origin != caller_agent -> 403.
        let single_for_b = mgr
            .issue_root(
                root_request("task-single", "agent-b", "group-h", vec!["fs:read"]),
                BASE_NOW_NS + 3,
            )
            .expect("issue single root");
        let ho_ev = build_event(
            &NodeIdentity::new("agent-a", "group-g"),
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "ho-1",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("group-h".to_string())),
                ("task_id", Value::String("task-single".to_string())),
            ],
            None,
        );
        let err_origin = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &single_for_b.token,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 4,
            )
            .expect_err("single-hop handoff origin mismatch must fail");
        assert_eq!(err_origin.error.code, error_code::DELEGATION_INVALID);

        // 3. Single-hop handoff with origin == caller_agent still fails if caller holds a stricter
        // active obligation.
        let mut self_origin_req =
            root_request("task-broader", "agent-c", "group-h", vec!["http:request"]);
        self_origin_req.origin = "agent-a".to_string();
        let broader_root = mgr.issue_root(self_origin_req, BASE_NOW_NS + 5).unwrap();
        let err_conflict = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-c",
                "group-h",
                &ho_ev,
                &broader_root.token,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 6,
            )
            .expect_err("single-hop handoff conflicting with caller obligation must fail");
        assert_eq!(err_conflict.error.code, error_code::DELEGATION_INVALID);

        // 4. Multi-hop handoff evaluates Cedar_nt with upstream dbox context.
        let child_for_b = DelegationToken::decode(&root.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                expires_at_ns: root.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let tainted_dbox = |_up_a: &str, _up_g: &str, ctx: &DboxDelegationCtx, up_risk: u32| {
            let conf: BTreeSet<String> = ["secret:env".to_string()].into_iter().collect();
            let empty = BTreeSet::new();
            build_dbox_context_value(&DboxContextInput {
                delegation: Some(ctx),
                direct_roles: &empty,
                conf: &conf,
                integ: &empty,
                payload_conf: &conf,
                payload_integ: &empty,
                res_conf: None,
                res_integ: None,
                res_tags: None,
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: i64::from(up_risk),
            })
        };
        let ho_denied = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &child_for_b,
                &|_| false,
                &tainted_dbox,
                BASE_NOW_NS + 7,
            )
            .expect("multi-hop handoff evaluates cedar_nt");
        assert!(!ho_denied.chain_policies_ok);

        // 5. Obligation propagation to ambient peer + transitive propagation A -> D -> E.
        mgr.propagate_obligations_to_peer("agent-a", "agent-d", Some(&root.token), BASE_NOW_NS + 8)
            .expect("propagate to D");
        mgr.propagate_obligations_to_peer("agent-d", "agent-e", None, BASE_NOW_NS + 9)
            .expect("propagate transitively to E");
        let e_out_of_scope = mgr
            .evaluate_request(
                "agent-e",
                "group-h",
                ACTION_HTTP_REQUEST,
                &http_req_ev("agent-e", "group-h", "evil.example"),
                None,
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 10,
            )
            .expect("eval E with propagated obligation");
        assert!(!e_out_of_scope.in_scope);
        assert!(!e_out_of_scope.chain_policies_ok);
    }

    #[test]
    fn cedar_nt_temporal_only_denies_origin_group_and_upstream_dbox_injected() {
        // 1. Temporal-only non-empty policy MUST build a 0-rule Deny Cedar_nt (not fail-open None).
        let temporal_only = r#"
@id("temporal_only_forbid")
forbid (principal, action == Box::Action::"fs:read", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#;
        let (mgr1, _batch1, _log1) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            temporal_only,
        );
        let root1 = mgr1
            .issue_root(
                root_request("task-temp", "agent-a", "group-g", vec!["fs:read"]),
                BASE_NOW_NS,
            )
            .unwrap();
        let child1 = DelegationToken::decode(&root1.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: root1.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let out1 = mgr1
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                Some(&child1),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 1,
            )
            .unwrap();
        assert!(
            !out1.chain_policies_ok,
            "temporal-only policy must fail closed in Cedar_nt"
        );

        // 2. origin_group re-evaluation AND upstream context.dbox injection in Cedar_nt.
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
@id("forbid_blocked_origin")
forbid (principal == Box::Agent::"user-blocked", action == Box::Action::"fs:read", resource == Box::Resource::"grp-origin");
@id("forbid_upstream_tainted")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context has dbox && context.dbox.conf.contains("secret:top")
};
"#;
        let (mgr2, _batch2, _log2) =
            make_manager(DelegationConfig::with_key("k1", KEY_V1.to_vec()), policy);

        let mut blocked_origin_req =
            root_request("task-orig", "agent-a", "group-g", vec!["fs:read"]);
        blocked_origin_req.origin = "user-blocked".to_string();
        blocked_origin_req.origin_group = Some("grp-origin".to_string());
        let orig_root = mgr2.issue_root(blocked_origin_req, BASE_NOW_NS).unwrap();
        let out_orig = mgr2
            .evaluate_request(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-a", "group-g", "/workspace/a.txt"),
                Some(&orig_root.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 2,
            )
            .unwrap();
        assert!(
            !out_orig.chain_policies_ok,
            "origin in origin_group must be checked by Cedar_nt"
        );
        assert!(
            out_orig
                .deny_reason
                .as_deref()
                .is_some_and(|r| r.contains("user-blocked"))
        );

        let mut ok_origin_req = root_request("task-dbox", "agent-a", "group-g", vec!["fs:read"]);
        ok_origin_req.origin_group = Some("grp-ok".to_string());
        let ok_root = mgr2.issue_root(ok_origin_req, BASE_NOW_NS).unwrap();
        let ok_child = DelegationToken::decode(&ok_root.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: ok_root.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let up_tainted = |up_agent: &str, _up_g: &str, ctx: &DboxDelegationCtx, up_risk: u32| {
            let mut conf = BTreeSet::new();
            if up_agent == "agent-a" {
                conf.insert("secret:top".to_string());
            }
            let empty = BTreeSet::new();
            build_dbox_context_value(&DboxContextInput {
                delegation: Some(ctx),
                direct_roles: &empty,
                conf: &conf,
                integ: &empty,
                payload_conf: &conf,
                payload_integ: &empty,
                res_conf: None,
                res_integ: None,
                res_tags: None,
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: i64::from(up_risk),
            })
        };
        let out_dbox = mgr2
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
                Some(&ok_child),
                None,
                &|_| false,
                &up_tainted,
                BASE_NOW_NS + 3,
            )
            .unwrap();
        assert!(
            !out_dbox.chain_policies_ok,
            "upstream tainted context.dbox must trigger Cedar_nt forbid"
        );
    }

    #[test]
    fn intermediate_hop_fanout_enforced_atomically_for_unseen_parents() {
        let (mgr, _batch, _log) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );
        let mut req = root_request("task-f08", "agent-a", "group-g", vec!["fs:read"]);
        req.max_hops = 3;
        req.max_fanout = 2;
        req.max_total = 10;
        let issued = mgr.issue_root(req, BASE_NOW_NS).unwrap();
        let root_tok = DelegationToken::decode(&issued.token).unwrap();

        let make_grandchild = |mid: &str, leaf: &str| {
            let mid_tok = root_tok
                .attenuate(DelegationCaveat {
                    to_agent: mid.to_string(),
                    to_group: "group-h".to_string(),
                    scopes: vec!["fs:read".to_string()],
                    expires_at_ns: issued.expires_at_ns - 10,
                    redelegate: true,
                    cross_group_allowed: true,
                })
                .unwrap();
            mid_tok
                .attenuate(DelegationCaveat {
                    to_agent: leaf.to_string(),
                    to_group: "group-i".to_string(),
                    scopes: vec!["fs:read".to_string()],
                    expires_at_ns: issued.expires_at_ns - 20,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .unwrap()
                .encode()
                .unwrap()
        };

        // B1/B2/B3 NEVER call PDP directly; only leaf C1/C2/C3 do!
        let c1 = make_grandchild("agent-b1", "agent-c1");
        let c2 = make_grandchild("agent-b2", "agent-c2");
        let c3 = make_grandchild("agent-b3", "agent-c3");

        mgr.evaluate_request(
            "agent-c1",
            "group-i",
            ACTION_FS_READ,
            &fs_read_ev("agent-c1", "group-i", "/workspace/a.txt"),
            Some(&c1),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 1,
        )
        .expect("C1 registers A->B1 and B1->C1");
        mgr.evaluate_request(
            "agent-c2",
            "group-i",
            ACTION_FS_READ,
            &fs_read_ev("agent-c2", "group-i", "/workspace/a.txt"),
            Some(&c2),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 2,
        )
        .expect("C2 registers A->B2 and B2->C2");

        // C3 attempts 3rd intermediate child A->B3 > max_fanout=2 -> 429 atomically!
        let err = mgr
            .evaluate_request(
                "agent-c3",
                "group-i",
                ACTION_FS_READ,
                &fs_read_ev("agent-c3", "group-i", "/workspace/a.txt"),
                Some(&c3),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 3,
            )
            .expect_err("3rd unseen intermediate child A->B3 must trip max_fanout=2");
        assert_eq!(err.error.code, error_code::DELEGATION_FANOUT_EXCEEDED);
        assert_eq!(err.status_code(), 429);

        // Verify atomicity: failed C3 must NOT have mutated total_derived (still 4: B1, C1, B2, C2).
        let locked = read_lock(&mgr.locked);
        assert_eq!(locked.state.get_task("task-f08").unwrap().total_derived, 4);
    }

    #[test]
    fn prunes_closed_expired_temp_state_while_preserving_revoked_nonces() {
        let (mgr, _batch, _log) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );
        let mut req = root_request("task-old", "agent-a", "group-g", vec!["fs:read"]);
        req.ttl_secs = 10;
        let issued = mgr.issue_root(req, BASE_NOW_NS).unwrap();
        let child = DelegationToken::decode(&issued.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: issued.expires_at_ns,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        mgr.register_handoff_obligation("agent-b", "group-h", &child, BASE_NOW_NS + 1)
            .unwrap();
        mgr.evaluate_request(
            "agent-b",
            "group-h",
            ACTION_FS_READ,
            &fs_read_ev("agent-b", "group-h", "/workspace/a.txt"),
            Some(&child),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 2,
        )
        .unwrap();

        mgr.close_task("task-old", BASE_NOW_NS + 3).unwrap();

        // After expiry, opening a new task triggers pruning of expired closed obligations and fanout.
        let after_exp = BASE_NOW_NS + 20 * NANOS_PER_SEC;
        let _new = mgr
            .issue_root(
                root_request("task-new", "agent-c", "group-g", vec!["fs:read"]),
                after_exp,
            )
            .unwrap();
        let locked = read_lock(&mgr.locked);
        let state = &locked.state;
        assert!(
            state
                .get_task("task-old")
                .unwrap()
                .fanout_children
                .is_empty(),
            "expired closed task fanout_children should be pruned"
        );
        assert!(
            state.get_obligations("agent-b").is_none(),
            "closed expired obligations should be pruned"
        );
        assert!(
            !state.core.revoked_nonces.is_empty(),
            "revoked nonces must be preserved"
        );
    }

    #[test]
    fn unified_single_and_multi_hop_handoff_obligation_and_origin_group_checks() {
        let policy = r#"
@id("allow_handoff")
permit (principal, action == Box::Action::"agent:handoff", resource);
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let (mgr, _batch, _log) =
            make_manager(DelegationConfig::with_key("k1", KEY_V1.to_vec()), policy);

        // Caller `agent-a` in `group-g` holds two obligations:
        // 1) `task-broad`: allows redelegating `fs:read:path=/workspace/**` with `secret:internal:*`.
        // 2) `task-strict`: allows ONLY `fs:read:path=/workspace/public/*` (or forbids redelegate).
        let broad = mgr
            .issue_root(
                root_request(
                    "task-broad",
                    "agent-a",
                    "group-g",
                    vec!["fs:read:path=/workspace/**"],
                ),
                BASE_NOW_NS,
            )
            .expect("issue broad root");
        let mut strict_req = root_request(
            "task-strict",
            "agent-a",
            "group-g",
            vec!["fs:read:path=/workspace/public/*"],
        );
        strict_req.clearance = vec!["public".to_string()];
        let _strict = mgr
            .issue_root(strict_req, BASE_NOW_NS + 1)
            .expect("issue strict root");

        let ho_ev = build_event(
            &NodeIdentity::new("agent-a", "group-g"),
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "ho-a08",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("group-h".to_string())),
                ("task_id", Value::String("task-broad".to_string())),
            ],
            None,
        );

        // 1. Multi-hop handoff (chain.len() == 2) from `task-broad` exceeding `task-strict`'s
        // scope & clearance MUST be rejected identically to single-hop!
        let child_too_broad = DelegationToken::decode(&broad.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/secret.txt".to_string()],
                expires_at_ns: broad.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let err_multi = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &child_too_broad,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 2,
            )
            .expect_err("multi-hop handoff conflicting with stricter obligation must fail");
        assert_eq!(err_multi.error.code, error_code::DELEGATION_INVALID);

        // Also test multi-hop rejection when another active obligation sets `redelegate = false`.
        mgr.close_task("task-strict", BASE_NOW_NS + 3).unwrap();
        let mut no_redeg_req = root_request(
            "task-no-redeg",
            "agent-a",
            "group-g",
            vec!["fs:read:path=/workspace/**"],
        );
        no_redeg_req.redelegate = false;
        let _no_redeg = mgr
            .issue_root(no_redeg_req, BASE_NOW_NS + 4)
            .expect("issue non-redelegatable obligation");
        let err_no_redeg = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &child_too_broad,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5,
            )
            .expect_err("multi-hop handoff must fail when another obligation forbids redelegate");
        assert_eq!(err_no_redeg.error.code, error_code::DELEGATION_INVALID);

        // Closing the conflicting obligation allows the multi-hop handoff to succeed cleanly.
        mgr.close_task("task-no-redeg", BASE_NOW_NS + 6).unwrap();
        let ok_multi = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &child_too_broad,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 7,
            )
            .expect("multi-hop handoff succeeds once conflicting obligation is closed");
        assert!(ok_multi.in_scope);

        // 2. Single-hop handoff (chain.len() == 1) with `origin_group: Some("group-other")` MUST
        // reject caller in `"group-g"` on both decide and record verification!
        let mut og_req = root_request(
            "task-og",
            "agent-b",
            "group-h",
            vec!["fs:read:path=/workspace/a.txt"],
        );
        og_req.origin = "agent-a".to_string();
        og_req.origin_group = Some("group-other".to_string());
        let og_root = mgr.issue_root(og_req, BASE_NOW_NS + 8).unwrap();

        let err_og_decide = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &og_root.token,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 9,
            )
            .expect_err("single-hop handoff with mismatched origin_group must fail");
        assert_eq!(err_og_decide.error.code, error_code::DELEGATION_INVALID);

        let err_og_record = mgr
            .verify_envelope_token_for_record(
                &og_root.token,
                "agent-a",
                "group-g",
                ACTION_AGENT_HANDOFF,
                BASE_NOW_NS + 9,
            )
            .expect_err("single-hop record with mismatched origin_group must fail");
        assert_eq!(err_og_record.error.code, error_code::DELEGATION_INVALID);

        // Matching `(caller_agent, caller_group) == ("agent-a", "group-other")` succeeds.
        mgr.close_task("task-broad", BASE_NOW_NS + 10).unwrap();
        let ok_og = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-other",
                "agent-b",
                "group-h",
                &ho_ev,
                &og_root.token,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 11,
            )
            .expect("single-hop handoff with matching origin_group succeeds");
        assert_eq!(ok_og.task_id.as_deref(), Some("task-og"));
    }

    #[test]
    fn explicit_token_unifies_all_active_obligation_task_ids() {
        let policy = r#"
@id("allow_handoff")
permit (principal, action == Box::Action::"agent:handoff", resource);
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        let (mgr, _batch, _log) =
            make_manager(DelegationConfig::with_key("k1", KEY_V1.to_vec()), policy);

        let t1 = mgr
            .issue_root(
                root_request("task-r3-1", "agent-a", "group-g", vec!["fs:read"]),
                BASE_NOW_NS,
            )
            .expect("issue t1");
        let _t2 = mgr
            .issue_root(
                root_request("task-r3-2", "agent-a", "group-g", vec!["fs:read"]),
                BASE_NOW_NS + 1,
            )
            .expect("issue t2");
        let _t_closed = mgr
            .issue_root(
                root_request("task-r3-closed", "agent-a", "group-g", vec!["fs:read"]),
                BASE_NOW_NS + 2,
            )
            .expect("issue t_closed");
        mgr.close_task("task-r3-closed", BASE_NOW_NS + 3).unwrap();

        // Explicit token for `task-r3-1` must keep primary task_id == "task-r3-1" while
        // unifying all active (open, unexpired) obligations into `task_ids`.
        let out = mgr
            .evaluate_request(
                "agent-a",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-a", "group-g", "/workspace/secret.txt"),
                Some(&t1.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 4,
            )
            .expect("explicit token evaluation succeeds");
        assert_eq!(out.task_id.as_deref(), Some("task-r3-1"));
        assert_eq!(
            out.task_ids,
            vec!["task-r3-1".to_string(), "task-r3-2".to_string()],
            "explicit token branch must unify primary task_id with all active obligations"
        );

        // Compatible multi-hop handoff child token also carries all active caller obligations.
        let child = DelegationToken::decode(&t1.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: t1.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let ho_ev = build_event(
            &NodeIdentity::new("agent-a", "group-g"),
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "ho-multi-ob",
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("group-h".to_string())),
                ("task_id", Value::String("task-r3-1".to_string())),
            ],
            None,
        );
        let ho_out = mgr
            .evaluate_handoff_child_token(
                "agent-a",
                "group-g",
                "agent-b",
                "group-h",
                &ho_ev,
                &child,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5,
            )
            .expect("compatible handoff succeeds");
        assert_eq!(ho_out.task_id.as_deref(), Some("task-r3-1"));
        assert_eq!(
            ho_out.task_ids,
            vec!["task-r3-1".to_string(), "task-r3-2".to_string()]
        );
    }

    #[test]
    fn prune_reclaims_stale_closed_tasks_and_expired_revoked_nonces() {
        let (mgr, _batch, _log) = make_manager(
            DelegationConfig::with_key("k1", KEY_V1.to_vec()),
            DEFAULT_POLICY,
        );

        let mut stale_req = root_request("task-stale", "agent-a", "group-g", vec!["fs:read"]);
        stale_req.ttl_secs = 10;
        let stale_root = mgr.issue_root(stale_req, BASE_NOW_NS).expect("issue stale");

        let mut fresh_req = root_request("task-fresh", "agent-a", "group-g", vec!["fs:read"]);
        fresh_req.ttl_secs = 120;
        let _fresh_root = mgr.issue_root(fresh_req, BASE_NOW_NS).expect("issue fresh");

        // Derive and evaluate a child token on `task-stale` so `fanout_children` is populated.
        let stale_child = DelegationToken::decode(&stale_root.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read".to_string()],
                expires_at_ns: stale_root.expires_at_ns - 1,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        mgr.evaluate_request(
            "agent-b",
            "group-h",
            ACTION_FS_READ,
            &fs_read_ev("agent-b", "group-h", "/work/a.txt"),
            Some(&stale_child),
            None,
            &|_| false,
            &default_upstream_dbox,
            BASE_NOW_NS + 1_000_000_000,
        )
        .expect("evaluate stale child");

        mgr.close_task("task-stale", BASE_NOW_NS + 2_000_000_000)
            .unwrap();
        mgr.close_task("task-fresh", BASE_NOW_NS + 2_000_000_000)
            .unwrap();

        let retention_ns = 30 * 1_000_000_000_i64;
        let (stale_nonce, fresh_nonce) = {
            let locked = read_lock(&mgr.locked);
            assert!(
                !locked
                    .state
                    .get_task("task-stale")
                    .unwrap()
                    .fanout_children
                    .is_empty()
            );
            (
                locked.state.get_task("task-stale").unwrap().nonce.clone(),
                locked.state.get_task("task-fresh").unwrap().nonce.clone(),
            )
        };

        // 1. Inside retention buffer (expires_at + 5s): fanout_children cleared, task + nonce kept.
        {
            let mut locked = write_lock(&mgr.locked);
            let mut staged = StagedDelegMut::from_state(&locked.state);
            staged.prune_expired_temp_state(
                stale_root.expires_at_ns + 5_000_000_000,
                retention_ns,
                mgr.config.risk_window_ns,
            );
            locked.state = staged.state;
            assert!(locked.state.contains_task("task-stale"));
            assert!(
                locked
                    .state
                    .get_task("task-stale")
                    .unwrap()
                    .fanout_children
                    .is_empty()
            );
            assert!(locked.state.core.revoked_nonces.contains(&stale_nonce));
            assert!(locked.state.contains_task("task-fresh"));
            assert!(locked.state.core.revoked_nonces.contains(&fresh_nonce));
        }

        // 2. Past expires_at + retention_ns: stale closed task + its revoked nonce reclaimed,
        // while unexpired closed task-fresh and its revocation remain intact.
        let after_retention = stale_root.expires_at_ns + retention_ns + 1_000_000_000;
        {
            let mut locked = write_lock(&mgr.locked);
            let mut staged = StagedDelegMut::from_state(&locked.state);
            staged.prune_expired_temp_state(
                after_retention,
                retention_ns,
                mgr.config.risk_window_ns,
            );
            locked.state = staged.state;
            assert!(!locked.state.contains_task("task-stale"));
            assert!(!locked.state.core.revoked_nonces.contains(&stale_nonce));
            assert!(locked.state.contains_task("task-fresh"));
            assert!(locked.state.core.revoked_nonces.contains(&fresh_nonce));
        }

        // 3. Re-presenting the reclaimed expired token still fails closed at stateless expiry check.
        let err = mgr
            .evaluate_request(
                "agent-b",
                "group-h",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-h", "/work/a.txt"),
                Some(&stale_child),
                None,
                &|_| false,
                &default_upstream_dbox,
                after_retention,
            )
            .expect_err("expired reclaimed token must fail closed");
        assert_eq!(err.error.code, error_code::DELEGATION_INVALID);
        assert!(err.error.message.contains("expired"), "err={err:?}");
    }

    #[test]
    fn explicit_token_cannot_bypass_other_active_obligations() {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);
@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);
@id("forbid_origin_http")
forbid (principal == Box::Agent::"user-restricted", action == Box::Action::"http:request", resource);
"#;
        let (mgr, _batch, _log) =
            make_manager(DelegationConfig::with_key("k1", KEY_V1.to_vec()), policy);

        // Task T1 binds agent-b to a narrow fs:read scope, narrow clearance, and restricted origin.
        let mut req_t1 = root_request(
            "task-f03-narrow",
            "agent-b",
            "group-g",
            vec!["fs:read:path=/proj/**"],
        );
        req_t1.origin = "user-restricted".to_string();
        req_t1.origin_group = Some("group-origin".to_string());
        req_t1.clearance = vec!["public".to_string()];
        let _t1 = mgr.issue_root(req_t1, BASE_NOW_NS).expect("issue t1");

        // Task T2 gives agent-b a wide token (allows http:request + fs:read everywhere + secret:* clearance).
        let mut req_t2 = root_request(
            "task-f03-wide",
            "agent-b",
            "group-g",
            vec!["fs:read:path=/**", "http:request"],
        );
        req_t2.origin = "user-wide".to_string();
        req_t2.clearance = vec!["secret:*".to_string()];
        let t2 = mgr.issue_root(req_t2, BASE_NOW_NS + 1).expect("issue t2");

        // Presenting T2's explicit token must STILL enforce T1's narrower scope, clearance, and Cedar_nt.
        let http_ev = build_event(
            &NodeIdentity::new("agent-b", "group-g"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "f03-http",
            &[
                ("host", Value::String("evil.example".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/leak".to_string())),
                ("body_bytes", Value::Int(16)),
            ],
            None,
        );
        let http_out = mgr
            .evaluate_request(
                "agent-b",
                "group-g",
                ACTION_HTTP_REQUEST,
                &http_ev,
                Some(&t2.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 2,
            )
            .expect("eval http with explicit wide token");
        assert!(
            !http_out.in_scope,
            "explicit wide token must NOT bypass narrow obligation scope"
        );
        assert!(
            !http_out.chain_policies_ok,
            "explicit wide token must NOT bypass restricted obligation Cedar_nt"
        );
        assert!(http_out.deny_reason.is_some());

        // Clearance intersection: reading a secret resource inside /proj/** passes T1 scope
        // and T2 clearance, but fails T1 clearance ("public" does not cover "secret:env").
        let secret_tags: BTreeSet<String> = ["secret:env".to_string()].into_iter().collect();
        let fs_out = mgr
            .evaluate_request(
                "agent-b",
                "group-g",
                ACTION_FS_READ,
                &fs_read_ev("agent-b", "group-g", "/proj/secret.env"),
                Some(&t2.token),
                Some(&secret_tags),
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 3,
            )
            .expect("eval fs with explicit wide token");
        assert!(
            !fs_out.clearance_ok,
            "explicit wide token must NOT bypass narrow obligation clearance"
        );
        assert!(fs_out.deny_reason.is_some());
    }

    #[test]
    fn open_expired_task_reclamation_and_64_bucket_cow_sharding() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sharded_deleg.redb");
        let log = Arc::new(DurableLog::open(&db).unwrap());
        let rec = recover_from_log(&log, BASE_NOW_NS, RetentionConfig::default()).unwrap();
        let batch = Arc::new(BatchLog::start(Arc::clone(&log), &rec, 16).unwrap());
        let retention_ns = 30 * NANOS_PER_SEC;
        let cfg = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let mgr = DelegationManager::open_recovered(
            cfg.clone(),
            rec.delegation_state,
            Arc::clone(&batch),
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .unwrap();

        // 1. Issue an open task (never closed!) with 10s TTL, plus 20 longer-lived tasks.
        let mut short_req = root_request("task-open-exp", "agent-exp", "group-g", vec!["fs:read"]);
        short_req.ttl_secs = 10;
        mgr.issue_root(short_req, BASE_NOW_NS).unwrap();
        for i in 0..20 {
            let mut req = root_request(
                &format!("task-bulk-{i:02}"),
                &format!("agent-bulk-{i:02}"),
                "group-g",
                vec!["fs:read"],
            );
            req.ttl_secs = 3_600;
            mgr.issue_root(req, BASE_NOW_NS + 1).unwrap();
        }

        // Verify 64-bucket persistence: closing one task only writes core (revoked_nonces) +
        // the task's bucket + the agent's obligation bucket (at most 3 keys, never all 20 buckets).
        let (_, mut staged) = mgr
            .stage_close_task("task-bulk-00", BASE_NOW_NS + 2)
            .unwrap()
            .expect("stage close");
        let entries = staged.take_meta_entries();
        assert!(
            entries.len() <= 3,
            "closing 1 task must only dirty core + task/obligation buckets, got {} keys",
            entries.len()
        );
        assert!(
            entries
                .iter()
                .any(|(k, _)| k.starts_with(META_DELEGATION_BUCKET_PREFIX)),
            "must persist dirty dbox.deleg.bucket.* key"
        );

        // 2. Advance past `expires_at_ns + retention_ns` (10s + 30s = 40s) and trigger a write:
        // the unclosed expired task AND its obligation MUST be reclaimed!
        let past_reclaim = BASE_NOW_NS + 60 * NANOS_PER_SEC;
        mgr.issue_root(
            root_request("task-trigger", "agent-trig", "group-g", vec!["fs:read"]),
            past_reclaim,
        )
        .unwrap();
        {
            let locked = read_lock(&mgr.locked);
            assert!(
                locked.state.get_task("task-open-exp").is_none(),
                "expired open task past retention buffer must be reclaimed"
            );
            assert!(
                !locked
                    .state
                    .get_obligations("agent-exp")
                    .is_some_and(|obs| obs.iter().any(|ob| ob.task_id == "task-open-exp")),
                "obligation of reclaimed expired task must be removed"
            );
            assert!(
                locked.state.get_task("task-bulk-01").is_some(),
                "unexpired tasks must remain intact"
            );
        }

        // 3. Restart recovery restores 64-bucket state and fails closed on missing/corrupt bucket.
        drop(mgr);
        drop(batch);
        let rec2 = crate::engine::recover_from_log_at(
            &log,
            Some(&db),
            past_reclaim,
            RetentionConfig::default(),
        )
        .unwrap();
        assert!(!rec2.delegation_state.buckets.is_empty());
        let batch2 = Arc::new(BatchLog::start(Arc::clone(&log), &rec2, 16).unwrap());
        let reopened = DelegationManager::open_recovered(
            cfg.clone(),
            rec2.delegation_state.clone(),
            Arc::clone(&batch2),
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .unwrap();
        assert!(
            read_lock(&reopened.locked)
                .state
                .get_task("task-bulk-01")
                .is_some()
        );

        // Missing non-empty delegation bucket fails closed.
        let mut missing_bucket = rec2.delegation_state.clone();
        missing_bucket.buckets.pop();
        assert!(
            DelegationManager::open_recovered(
                cfg.clone(),
                missing_bucket,
                Arc::clone(&batch2),
                Arc::new(load_box_schemas().unwrap()),
                DEFAULT_POLICY,
                retention_ns,
                SecurityBenchOptions::default(),
            )
            .is_err(),
            "missing non-empty delegation bucket must fail closed"
        );

        // Legacy v1 single-blob `dbox.deleg.state` transparently upgrades on open.
        let v1_json = serde_json::json!({
            "version": 1,
            "tasks": {
                "task-v1": {
                    "origin": "user-v1",
                    "nonce": "nonce-v1",
                    "open": true,
                    "opened_ns": BASE_NOW_NS,
                    "expires_at_ns": BASE_NOW_NS + 600 * NANOS_PER_SEC,
                    "max_fanout": 2,
                    "max_total": 4,
                    "clearance": [],
                    "total_derived": 0,
                    "fanout_children": {}
                }
            },
            "revoked_nonces": [],
            "obligations": {},
            "risk_scores": { "agent-legacy": 7 },
            "quarantined_agents": []
        });
        let legacy_rec = RecoveredDelegationState {
            core_or_legacy: Some(serde_json::to_vec(&v1_json).unwrap()),
            buckets: Vec::new(),
        };
        let upgraded = DelegationManager::open_recovered(
            cfg,
            legacy_rec,
            batch2,
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .expect("legacy v1 single-blob with integer risk_scores must migrate cleanly");
        assert!(
            read_lock(&upgraded.locked)
                .state
                .get_task("task-v1")
                .is_some()
        );
        assert_eq!(
            read_lock(&upgraded.locked)
                .state
                .core
                .risk_scores
                .get("agent-legacy")
                .map(|r| r.score),
            Some(7)
        );
    }

    #[test]
    fn risk_sliding_window_decay_legacy_json_and_reset() {
        let cfg = DelegationConfig::with_key("k1", KEY_V1.to_vec())
            .with_risk_window_ns(10 * NANOS_PER_SEC);
        let (mgr, _batch, _log) = make_manager(cfg, DEFAULT_POLICY);
        let root = mgr
            .issue_root(
                root_request("task-risk", "agent-r", "group-g", vec!["fs:read"]),
                BASE_NOW_NS,
            )
            .unwrap();

        mgr.record_risk_hit("agent-r", 3, BASE_NOW_NS + NANOS_PER_SEC)
            .unwrap();
        let ev = fs_read_ev("agent-r", "group-g", "/workspace/a.txt");
        let within = mgr
            .evaluate_request(
                "agent-r",
                "group-g",
                ACTION_FS_READ,
                &ev,
                Some(&root.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5 * NANOS_PER_SEC,
            )
            .unwrap();
        assert_eq!(within.risk, 3, "risk score active within window");

        // After sliding window expires (> 10s since last_hit_ns), effective risk decays to 0!
        let decayed = mgr
            .evaluate_request(
                "agent-r",
                "group-g",
                ACTION_FS_READ,
                &ev,
                Some(&root.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 15 * NANOS_PER_SEC,
            )
            .unwrap();
        assert_eq!(
            decayed.risk, 0,
            "risk score must decay to 0 after risk_window_ns elapses"
        );

        // New hit after window starts fresh at 1 (not 3 + 1 = 4).
        mgr.record_risk_hit("agent-r", 1, BASE_NOW_NS + 16 * NANOS_PER_SEC)
            .unwrap();
        let fresh = mgr
            .evaluate_request(
                "agent-r",
                "group-g",
                ACTION_FS_READ,
                &ev,
                Some(&root.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 17 * NANOS_PER_SEC,
            )
            .unwrap();
        assert_eq!(fresh.risk, 1);

        // Admin reset clears risk score durably and returns true, second reset returns false.
        assert!(mgr.reset_agent_risk("agent-r").unwrap());
        assert!(!mgr.reset_agent_risk("agent-r").unwrap());
        let after_reset = mgr
            .evaluate_request(
                "agent-r",
                "group-g",
                ACTION_FS_READ,
                &ev,
                Some(&root.token),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 18 * NANOS_PER_SEC,
            )
            .unwrap();
        assert_eq!(after_reset.risk, 0, "reset_agent_risk must clear score");
    }

    #[test]
    fn open_recovered_rejects_tampered_obligation_expiry_cache() {
        let cfg = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let (mgr, batch, log) = make_manager(cfg.clone(), DEFAULT_POLICY);
        let root = mgr
            .issue_root(
                root_request("task-exp", "agent-e", "group-g", vec!["fs:read"]),
                BASE_NOW_NS,
            )
            .unwrap();
        let retention_ns = RetentionConfig::default().retention_ns;

        // 1. Sharded v2 recovery: tampering `last_caveat_expires_at_ns` fails closed.
        let rec =
            crate::engine::recover_from_log(&log, BASE_NOW_NS, RetentionConfig::default()).unwrap();
        let ob_bucket_idx = deleg_bucket_idx("agent-e");
        let mut tampered_v2 = rec.delegation_state.clone();
        let (_, bucket_bytes) = tampered_v2
            .buckets
            .iter_mut()
            .find(|(idx, _)| *idx == ob_bucket_idx)
            .expect("agent-e obligation bucket exists");
        let mut bucket_val: serde_json::Value = serde_json::from_slice(bucket_bytes).unwrap();
        bucket_val["obligations"]["agent-e"][0]["last_caveat_expires_at_ns"] =
            serde_json::json!(root.expires_at_ns + 999_999);
        *bucket_bytes = serde_json::to_vec(&bucket_val).unwrap();
        let err_v2 = DelegationManager::open_recovered(
            cfg.clone(),
            tampered_v2,
            Arc::clone(&batch),
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("tampered sharded obligation expiry cache must fail closed");
        assert!(
            err_v2.contains("obligation expiry cache mismatch"),
            "unexpected v2 error: {err_v2}"
        );

        // 2. Legacy v1 recovery: missing cache backfills cleanly, tampered cache fails closed.
        let make_v1 = |cached_exp: serde_json::Value| {
            let v1 = serde_json::json!({
                "version": 1,
                "tasks": {
                    "task-exp": {
                        "origin": "user-1",
                        "nonce": root.nonce,
                        "open": true,
                        "opened_ns": BASE_NOW_NS,
                        "expires_at_ns": root.expires_at_ns,
                        "max_fanout": 2,
                        "max_total": 4,
                        "clearance": [],
                        "total_derived": 0,
                        "fanout_children": {}
                    }
                },
                "obligations": {
                    "agent-e": [{
                        "task_id": "task-exp",
                        "encoded_token": root.token,
                        "tail_sig_hex": "deadbeef",
                        "opened_ns": BASE_NOW_NS,
                        "closed": false,
                        "propagated": false,
                        "last_caveat_expires_at_ns": cached_exp
                    }]
                },
                "revoked_nonces": [],
                "risk_scores": {},
                "quarantined_agents": []
            });
            RecoveredDelegationState {
                core_or_legacy: Some(serde_json::to_vec(&v1).unwrap()),
                buckets: Vec::new(),
            }
        };

        let backfilled = DelegationManager::open_recovered(
            cfg.clone(),
            make_v1(serde_json::Value::Null),
            Arc::clone(&batch),
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .expect("missing legacy expiry cache should backfill from token");
        let ob_exp = read_lock(&backfilled.locked)
            .state
            .get_obligations("agent-e")
            .unwrap()[0]
            .last_caveat_expires_at_ns;
        assert_eq!(ob_exp, Some(root.expires_at_ns));

        let err_v1 = DelegationManager::open_recovered(
            cfg,
            make_v1(serde_json::json!(root.expires_at_ns - 1)),
            batch,
            Arc::new(load_box_schemas().unwrap()),
            DEFAULT_POLICY,
            retention_ns,
            SecurityBenchOptions::default(),
        )
        .err()
        .expect("tampered legacy obligation expiry cache must fail closed");
        assert!(
            err_v1.contains("obligation expiry cache mismatch"),
            "unexpected v1 error: {err_v1}"
        );
    }

    fn mcp_call_ev(agent: &str, group: &str, server: &str, tool: &str) -> Event {
        let id = NodeIdentity::new(agent, group);
        build_event(
            &id,
            dbox_proto::ACTION_MCP_CALL,
            KIND_REQUEST,
            "req-mcp",
            &[
                ("server", Value::String(server.to_string())),
                ("method", Value::String("tools/call".to_string())),
                ("tool", Value::String(tool.to_string())),
            ],
            None,
        )
    }

    #[test]
    fn self_issued_two_hop_coordinator_workflow_delegation_allows_explicit_handoff() {
        let policy = r#"
@id("allow_specialist_mcp")
permit (
    principal == Box::Agent::"specialist",
    action == Box::Action::"mcp:call",
    resource
);

@id("allow_coordinator_handoff_to_specialist")
permit (
    principal == Box::Agent::"coordinator",
    action == Box::Action::"agent:handoff",
    resource
)
when {
    context.input.to_agent == "specialist"
};
"#;
        let cfg = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let (mgr, _batch, _log) = make_manager(cfg, policy);

        let scope = "mcp:call:server=orders-mcp,method=tools/call,tool=create_order";
        let mut req = root_request("task-self-coord-ok", "coordinator", "acme", vec![scope]);
        req.origin = "coordinator".to_string();
        req.origin_group = Some("acme".to_string());
        let root = mgr.issue_root(req, BASE_NOW_NS).expect("issue root");

        let child_for_specialist = DelegationToken::decode(&root.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "specialist".to_string(),
                to_group: "acme".to_string(),
                scopes: vec![scope.to_string()],
                expires_at_ns: root.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();

        let ev = mcp_call_ev("specialist", "acme", "orders-mcp", "create_order");
        let outcome = mgr
            .evaluate_request(
                "specialist",
                "acme",
                dbox_proto::ACTION_MCP_CALL,
                &ev,
                Some(&child_for_specialist),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5,
            )
            .expect("evaluate self-issued 2-hop delegation");

        assert!(
            outcome.in_scope,
            "explicit MCP scope must match: {:?}",
            outcome.deny_reason
        );
        assert!(
            outcome.chain_policies_ok,
            "self-issued coordinator->specialist workflow handoff must be allowed: {:?}",
            outcome.deny_reason
        );
        assert!(
            outcome.deny_reason.is_none(),
            "must not hard-deny valid workflow delegation: {:?}",
            outcome.deny_reason
        );
    }

    #[test]
    fn self_issued_two_hop_workflow_delegation_denies_self_loop_missing_handoff_and_forbid() {
        let scope = "mcp:call:server=orders-mcp,method=tools/call,tool=create_order";

        // Case 1: True self-loop (`origin = coordinator`, `chain = ["coordinator", "coordinator"]`)
        // is rejected both by `DelegationToken::attenuate` (cycle check) AND defense-in-depth
        // inside `evaluate_cedar_nt` even if `agent:handoff` is broadly permitted.
        let policy_with_handoff = r#"
@id("allow_specialist_mcp")
permit (
    principal == Box::Agent::"specialist",
    action == Box::Action::"mcp:call",
    resource
);

@id("allow_coordinator_handoff")
permit (
    principal == Box::Agent::"coordinator",
    action == Box::Action::"agent:handoff",
    resource
);
"#;
        let cfg1 = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let (mgr1, _batch1, _log1) = make_manager(cfg1, policy_with_handoff);
        let mut req1 = root_request("task-self-loop", "coordinator", "acme", vec![scope]);
        req1.origin = "coordinator".to_string();
        req1.origin_group = Some("acme".to_string());
        let root1 = mgr1.issue_root(req1, BASE_NOW_NS).expect("issue root1");
        let cycle_err = DelegationToken::decode(&root1.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "coordinator".to_string(),
                to_group: "acme".to_string(),
                scopes: vec![scope.to_string()],
                expires_at_ns: root1.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .expect_err("attenuating coordinator -> coordinator must reject delegation cycle");
        assert!(
            cycle_err.contains("delegation cycle"),
            "unexpected cycle error: {cycle_err}"
        );

        let ev_coord = mcp_call_ev("coordinator", "acme", "orders-mcp", "create_order");
        let mut synthetic_self_loop = mgr1
            .verify_envelope_token(&root1.token, BASE_NOW_NS + 5)
            .expect("verify root1");
        synthetic_self_loop.chain = vec!["coordinator".to_string(), "coordinator".to_string()];
        synthetic_self_loop.chain_groups = vec!["acme".to_string(), "acme".to_string()];
        synthetic_self_loop.hop_count = 2;
        let self_loop_ctx = DboxDelegationCtx {
            origin: "coordinator".to_string(),
            chain: vec!["coordinator".to_string(), "coordinator".to_string()],
            hop_count: 2,
            scopes: vec![scope.to_string()],
            clearance: Vec::new(),
            task_id: "task-self-loop".to_string(),
            in_scope: true,
        };
        let (nt_ok, denied_up) = mgr1.evaluate_cedar_nt(
            &synthetic_self_loop,
            "coordinator",
            "acme",
            &ev_coord,
            &self_loop_ctx,
            false,
            true,
            &|_| false,
            &default_upstream_dbox,
            &|ev, _, _| ev,
            BASE_NOW_NS + 5,
        );
        assert!(
            !nt_ok && denied_up == Some(("coordinator".to_string(), "acme".to_string())),
            "true self-loop chain [coordinator, coordinator] must be denied in evaluate_cedar_nt"
        );

        // Case 2: Coordinator lacks `agent:handoff` permit -> denied.
        let policy_no_handoff = r#"
@id("allow_specialist_mcp")
permit (
    principal == Box::Agent::"specialist",
    action == Box::Action::"mcp:call",
    resource
);
"#;
        let cfg2 = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let (mgr2, _batch2, _log2) = make_manager(cfg2, policy_no_handoff);
        let mut req2 = root_request("task-no-handoff", "coordinator", "acme", vec![scope]);
        req2.origin = "coordinator".to_string();
        req2.origin_group = Some("acme".to_string());
        let root2 = mgr2.issue_root(req2, BASE_NOW_NS).expect("issue root2");
        let child2 = DelegationToken::decode(&root2.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "specialist".to_string(),
                to_group: "acme".to_string(),
                scopes: vec![scope.to_string()],
                expires_at_ns: root2.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let ev_spec = mcp_call_ev("specialist", "acme", "orders-mcp", "create_order");
        let no_handoff_out = mgr2
            .evaluate_request(
                "specialist",
                "acme",
                dbox_proto::ACTION_MCP_CALL,
                &ev_spec,
                Some(&child2),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5,
            )
            .expect("evaluate missing handoff permit");
        assert!(
            !no_handoff_out.chain_policies_ok && no_handoff_out.deny_reason.is_some(),
            "missing agent:handoff permit on coordinator must be denied"
        );

        // Case 3: Coordinator has `agent:handoff` permit, but explicit `forbid` on `mcp:call` -> denied.
        let policy_with_forbid = r#"
@id("allow_specialist_mcp")
permit (
    principal == Box::Agent::"specialist",
    action == Box::Action::"mcp:call",
    resource
);

@id("allow_coordinator_handoff_to_specialist")
permit (
    principal == Box::Agent::"coordinator",
    action == Box::Action::"agent:handoff",
    resource
)
when {
    context.input.to_agent == "specialist"
};

@id("forbid_coordinator_mcp")
forbid (
    principal == Box::Agent::"coordinator",
    action == Box::Action::"mcp:call",
    resource
);
"#;
        let cfg3 = DelegationConfig::with_key("k1", KEY_V1.to_vec());
        let (mgr3, _batch3, _log3) = make_manager(cfg3, policy_with_forbid);
        let mut req3 = root_request("task-forbid-coord", "coordinator", "acme", vec![scope]);
        req3.origin = "coordinator".to_string();
        req3.origin_group = Some("acme".to_string());
        let root3 = mgr3.issue_root(req3, BASE_NOW_NS).expect("issue root3");
        let child3 = DelegationToken::decode(&root3.token)
            .unwrap()
            .attenuate(DelegationCaveat {
                to_agent: "specialist".to_string(),
                to_group: "acme".to_string(),
                scopes: vec![scope.to_string()],
                expires_at_ns: root3.expires_at_ns - 10,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap()
            .encode()
            .unwrap();
        let forbid_out = mgr3
            .evaluate_request(
                "specialist",
                "acme",
                dbox_proto::ACTION_MCP_CALL,
                &ev_spec,
                Some(&child3),
                None,
                &|_| false,
                &default_upstream_dbox,
                BASE_NOW_NS + 5,
            )
            .expect("evaluate explicit forbid on coordinator");
        assert!(
            !forbid_out.chain_policies_ok && forbid_out.deny_reason.is_some(),
            "explicit forbid on upstream coordinator must override workflow handoff"
        );
    }
}
