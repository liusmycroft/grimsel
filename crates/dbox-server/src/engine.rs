use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use dbox_proto::{
    ApiError, AuditDecisionsQuery, AuditDecisionsResponse, DecisionAuditRecord, DecisionKind,
    EventRecordItem, EventsQuery, EventsResponse, KIND_ERROR, KIND_RESPONSE, error_code,
    event_from_json, event_to_json, extract_entity_id, extract_request_id,
};
use dogwood_language::cedar::Schema;
use dogwood_language::{
    Error, Event, EventSignature, PartitionKey, Rejection, TemporalBindings, TemporalEngine,
    TemporalField, Value,
};
use dogwood_local_engine::{DurableLog, LocalTemporalEngine, TickRate, Write};
use redb::{
    Database as RedbDatabase, Durability as RedbDurability, ReadableDatabase as _,
    ReadableTable as _, ReadableTableMetadata as _, TableDefinition as RedbTableDefinition,
    TableHandle as _,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::NANOS_PER_SEC;
use crate::layered::{META_POLICY_DOCUMENTS, META_RESOURCE_GROUPS, META_ROLES};

const META_POLICY_SOURCE: &str = "dbox.policy.source";
/// Durable log metadata key storing the active policy generation (big-endian `u64`).
pub(crate) const META_POLICY_GENERATION: &str = "dbox.policy.generation";
const META_LAST_TS_NS: &str = "dbox.last_ts_ns";
/// Durable log metadata key storing serialized policy version history snapshots.
pub(crate) const META_POLICY_HISTORY: &str = "dbox.policy.history";
/// Durable log metadata key storing serialized dynamic scoped tokens (hashed).
pub(crate) const META_DYNAMIC_TOKENS: &str = "dbox.tokens.v1";
/// Durable log metadata key storing explicitly quarantined agent entries.
pub(crate) const META_QUARANTINED_AGENTS: &str = "dbox.quarantined.agents";
/// Durable log metadata key storing serialized pending `fs:delete` admission permits.
pub(crate) const META_ADMITTED_DELETES: &str = "dbox.admitted.deletes";
/// Durable log metadata key storing the unified two-block World Registry (`registry.toml` state).
pub(crate) const META_REGISTRY: &str = "dbox.registry.v1";
/// Durable log metadata key storing persisted file completion records and cursor.
pub(crate) const META_COMPLETIONS: &str = "dbox.completions.v1";
/// Durable log metadata key storing registered per-tool MCP server Cedar schema fragments.
pub(crate) const META_MCP_SCHEMAS: &str = "dbox.mcp.schemas.v1";
/// Durable log metadata key storing per-group scoped allowlist rules.
pub(crate) const META_SCOPED_SETS: &str = "dbox.scoped_sets.v1";
/// Durable log metadata key storing non-secret Exclusive Private Plane latch/fence state.
pub(crate) const META_PRIVATE_PLANE_STATE: &str = "dbox.private_plane.v1";

const DEFAULT_AUDIT_LIMIT: usize = 50;
const MAX_AUDIT_LIMIT: usize = 500;
#[cfg(test)]
const AUDIT_MAX_COMMIT_BATCH: usize = 256;
const AUDIT_PRUNE_BATCH: usize = 512;
const AUDIT_ONLINE_PRUNE_INTERVAL: u64 = 64;
/// Minimum interval between throttled background audit prunes triggered from `health_fast()`.
pub(crate) const AUDIT_HEALTH_PRUNE_INTERVAL_NS: i64 = 60 * NANOS_PER_SEC;
const AUDIT_RECORDS_TABLE: RedbTableDefinition<u64, &[u8]> =
    RedbTableDefinition::new("dbox_audit_records");
const AUDIT_TS_INDEX_TABLE: RedbTableDefinition<(i64, u64), ()> =
    RedbTableDefinition::new("dbox_audit_ts_index");
const AUDIT_META_TABLE: RedbTableDefinition<&str, &[u8]> =
    RedbTableDefinition::new("dbox_audit_meta");
const LEGACY_AUDIT_LOG_TABLE: RedbTableDefinition<u64, &[u8]> =
    RedbTableDefinition::new("dogwood_log");
const LEGACY_AUDIT_META_TABLE: RedbTableDefinition<&str, &[u8]> =
    RedbTableDefinition::new("dogwood_meta");
const LEGACY_NEXT_OFFSET_KEY: &str = "next_offset";
const AUDIT_META_NEXT_ID: &str = "next_audit_id";
const AUDIT_META_PRUNE_WATERMARK: &str = "prune_watermark";
const AUDIT_META_LAST_TS_NS: &str = "last_persisted_ts_ns";

const RECORD_VERSION: u8 = 1;
const COMPACT_THRESHOLD: u64 = 64;
const DEFAULT_EVENTS_LIMIT: usize = 100;
const MAX_EVENTS_LIMIT: usize = 1000;
/// Default per-group retained serialized byte admission limit (`--max-retained-bytes`).
pub const DEFAULT_MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
/// Default per-group retained event admission limit (`--max-retained-events`).
pub const DEFAULT_MAX_RETAINED_EVENTS: usize = 100_000;
/// Percentage of a per-group retention limit at which a capacity warning is emitted once.
pub(crate) const CAPACITY_WARN_PCT: u128 = 80;
/// Percentage below which a fired capacity warning re-arms for the next crossing.
pub(crate) const CAPACITY_REARM_PCT: u128 = 70;

/// Bounds for in-memory event retention and durable log compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionConfig {
    /// Maximum age of retained events, in nanoseconds.
    pub retention_ns: i64,
    /// Per-group event admission limit. Live records are never evicted to admit new ones.
    pub max_retained_events: usize,
    /// Per-group admission limit on serialized bytes.
    pub max_retained_bytes: usize,
    /// Maximum number of records deleted per `DurableLog::prune_below` transaction.
    pub prune_batch: usize,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            retention_ns: 3_600 * NANOS_PER_SEC,
            max_retained_events: DEFAULT_MAX_RETAINED_EVENTS,
            max_retained_bytes: DEFAULT_MAX_RETAINED_BYTES,
            prune_batch: 256,
        }
    }
}

/// One retained log record.
#[derive(Debug, Clone)]
pub(crate) struct RetainedEntry {
    /// Global log offset.
    pub(crate) offset: u64,
    /// Assigned timestamp.
    pub(crate) ts_ns: i64,
    approx_bytes: usize,
    /// Immutable event shared by replay and queries.
    pub(crate) event: Arc<Event>,
}

/// Alias for a committed event record returned by [`BatchLog::append_with_meta`].
pub(crate) type LogEntry = RetainedEntry;

#[derive(Debug, Serialize, Deserialize)]
struct PersistedEventRecord {
    v: u8,
    ts_ns: i64,
    payload: serde_json::Value,
}

/// One allowed HTTP request awaiting a response or error.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PersistedReservation {
    /// Agent that owns this reservation within the group.
    pub(crate) agent_id: String,
    /// Request identifier scoped to the agent.
    pub(crate) request_id: String,
    /// Server timestamp assigned to the request.
    pub(crate) ts_ns: i64,
    /// Reserved bytes including the configured header overhead.
    pub(crate) bytes: u64,
    /// Effective task IDs associated with the request at reservation time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) task_ids: Vec<String>,
}

/// Returns the durable metadata key for a group's outstanding reservations.
pub(crate) fn reservation_key(group_id: &str) -> String {
    format!("dbox.egress.in_flight.{group_id}")
}

/// Outcome of committing a Security Model Bundle with an optional generation CAS precondition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BundleCommitError {
    /// Persisted generation in `META_POLICY_GENERATION` did not match `expected`.
    GenerationConflict { expected: u64, actual: u64 },
    /// Underlying durable storage error.
    Storage(String),
}

type Reply<T> = mpsc::Sender<Result<T, String>>;
type BundleReply = mpsc::Sender<Result<(), BundleCommitError>>;

enum LogCmd {
    Append(i64, Vec<u8>, Reply<u64>),
    AppendWithMeta(i64, Vec<u8>, Vec<(String, Vec<u8>)>, Reply<u64>),
    AppendManyWithMeta(Vec<(i64, Vec<u8>)>, Vec<(String, Vec<u8>)>, Reply<Vec<u64>>),
    Meta(String, Vec<u8>, Reply<()>),
    MetaBatch(Vec<(String, Vec<u8>)>, Reply<()>),
    Policy(
        String,
        u64,
        Option<u64>,
        i64,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        BundleReply,
    ),
    Prune(i64, i64, usize, bool, Reply<usize>),
}

struct LogMetrics {
    commit_txns: AtomicU64,
    committed_events: AtomicU64,
    max_batch_size: AtomicU64,
    meta_commit_txns: AtomicU64,
    storage_ok: AtomicBool,
    cached_base_offset: AtomicU64,
    cached_next_offset: AtomicU64,
}

impl Default for LogMetrics {
    fn default() -> Self {
        Self {
            commit_txns: AtomicU64::new(0),
            committed_events: AtomicU64::new(0),
            max_batch_size: AtomicU64::new(0),
            meta_commit_txns: AtomicU64::new(0),
            storage_ok: AtomicBool::new(true),
            cached_base_offset: AtomicU64::new(0),
            cached_next_offset: AtomicU64::new(0),
        }
    }
}

struct BatchLogInner {
    tx: Mutex<Option<mpsc::Sender<LogCmd>>>,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
    closed: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for BatchLogInner {
    fn drop(&mut self) {
        drop(lock(&self.tx).take());
        if let Some(handle) = lock(&self.writer_handle).take()
            && thread::current().id() != handle.thread().id()
        {
            let _ = handle.join();
        }
        let (mu, cvar) = &*self.closed;
        *lock(mu) = true;
        cvar.notify_all();
    }
}

/// Serializes log mutations and shares a single commit across ready appends.
pub(crate) struct BatchLog {
    /// Read handle for the committed offset boundary.
    /// Declared before `inner` so the last `Arc<DurableLog>` drops inside `dbox-log-writer`
    /// before `BatchLogInner::drop` returns from `join()`.
    pub(crate) log: Arc<DurableLog>,
    /// Simulates a failed metadata write after a successful event append.
    pub(crate) fail_next_meta: AtomicBool,
    /// When `N > 0`, fails specifically the `N`-th subsequent metadata write (1-indexed).
    pub(crate) fail_meta_on_nth: AtomicUsize,
    /// Simulates a failed event append transaction.
    pub(crate) fail_next_append: AtomicBool,
    metrics: Arc<LogMetrics>,
    inner: Arc<BatchLogInner>,
}

impl BatchLog {
    /// Starts the writer with the recovered live prefix boundary and commit batch limit.
    pub(crate) fn start(
        log: Arc<DurableLog>,
        recovered: &RecoveredState,
        max_commit_batch: usize,
    ) -> Result<Self, String> {
        let (sender, receiver) = mpsc::channel();
        let metrics = Arc::new(LogMetrics {
            cached_base_offset: AtomicU64::new(log.base_offset()),
            cached_next_offset: AtomicU64::new(log.next_offset()),
            ..LogMetrics::default()
        });
        let live_offsets = recovered
            .entries
            .iter()
            .map(|e| (e.offset, e.ts_ns))
            .collect();
        let state = LogWriter {
            log: log.clone(),
            live_offsets,
            committed: recovered.committed_last_ts_ns,
            high_water: recovered.max_ts_ns,
            max_commit_batch: max_commit_batch.max(1),
            metrics: metrics.clone(),
        };
        let writer = thread::Builder::new()
            .name("dbox-log-writer".into())
            .spawn(move || {
                state.run(receiver);
            })
            .map_err(|err| err.to_string())?;
        let inner = Arc::new(BatchLogInner {
            tx: Mutex::new(Some(sender)),
            writer_handle: Mutex::new(Some(writer)),
            closed: Arc::new((Mutex::new(false), Condvar::new())),
        });
        Ok(Self {
            log,
            fail_next_meta: AtomicBool::new(false),
            fail_meta_on_nth: AtomicUsize::new(0),
            fail_next_append: AtomicBool::new(false),
            metrics,
            inner,
        })
    }

    /// Returns a detached signal set once `BatchLogInner::drop` has joined `dbox-log-writer`.
    pub(crate) fn closed_signal(&self) -> Arc<(Mutex<bool>, Condvar)> {
        Arc::clone(&self.inner.closed)
    }

    /// Returns `(commit_txns, committed_events, max_batch_size, meta_commit_txns)`.
    pub(crate) fn metrics(&self) -> (u64, u64, u64, u64) {
        (
            self.metrics.commit_txns.load(Ordering::Relaxed),
            self.metrics.committed_events.load(Ordering::Relaxed),
            self.metrics.max_batch_size.load(Ordering::Relaxed),
            self.metrics.meta_commit_txns.load(Ordering::Relaxed),
        )
    }

    /// Returns whether the background log writer observed healthy durable storage on its latest op.
    pub(crate) fn is_storage_ok(&self) -> bool {
        self.metrics.storage_ok.load(Ordering::Acquire)
    }

    /// Lock-free approximate count of live log entries (`next_offset - base_offset`).
    pub(crate) fn approx_live_events(&self) -> usize {
        let base = self.metrics.cached_base_offset.load(Ordering::Acquire);
        let next = self.metrics.cached_next_offset.load(Ordering::Acquire);
        usize::try_from(next.saturating_sub(base)).unwrap_or(usize::MAX)
    }

    fn call<T>(&self, cmd: impl FnOnce(Reply<T>) -> LogCmd) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        {
            let guard = lock(&self.inner.tx);
            guard
                .as_ref()
                .ok_or("log writer stopped")?
                .send(cmd(tx))
                .map_err(|_| "log writer stopped")?;
        }
        rx.recv().map_err(|_| "log writer stopped")?
    }

    fn check_meta_fault(&self) -> Result<(), String> {
        if self.fail_next_meta.load(Ordering::Relaxed)
            && self.fail_next_meta.swap(false, Ordering::Relaxed)
        {
            return Err("injected metadata write failure".into());
        }
        if self.fail_meta_on_nth.load(Ordering::Relaxed) > 0
            && self
                .fail_meta_on_nth
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok_and(|prev| prev == 1)
        {
            return Err("injected Nth metadata write failure".into());
        }
        Ok(())
    }

    fn check_append_fault(&self) -> Result<(), String> {
        if self.fail_next_append.load(Ordering::Relaxed)
            && self.fail_next_append.swap(false, Ordering::Relaxed)
        {
            return Err("injected append write failure".into());
        }
        Ok(())
    }

    fn append(&self, ts_ns: i64, bytes: Vec<u8>) -> Result<u64, String> {
        self.check_append_fault()?;
        self.call(|tx| LogCmd::Append(ts_ns, bytes, tx))
    }

    /// Atomically appends a serialized event record together with all `meta_entries` in a
    /// single `DurableLog::commit` write transaction.
    pub(crate) fn append_bytes_with_meta(
        &self,
        ts_ns: i64,
        bytes: Vec<u8>,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<u64, String> {
        self.check_append_fault()?;
        if !meta_entries.is_empty() {
            self.check_meta_fault()?;
        }
        if meta_entries.is_empty() {
            return self.call(|tx| LogCmd::Append(ts_ns, bytes, tx));
        }
        self.call(|tx| LogCmd::AppendWithMeta(ts_ns, bytes, meta_entries, tx))
    }

    /// Atomically appends multiple serialized event records together with all `meta_entries` in a
    /// single `DurableLog::commit` write transaction.
    pub(crate) fn append_many_bytes_with_meta(
        &self,
        records: Vec<(i64, Vec<u8>)>,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<u64>, String> {
        if !records.is_empty() {
            self.check_append_fault()?;
        }
        if !meta_entries.is_empty() {
            self.check_meta_fault()?;
        }
        if records.is_empty() && meta_entries.is_empty() {
            return Ok(Vec::new());
        }
        self.call(|tx| LogCmd::AppendManyWithMeta(records, meta_entries, tx))
    }

    /// Atomically commits an [`Event`] append together with all `meta_entries` in a single
    /// `DurableLog::commit` write transaction, rolling back the entire transaction on error.
    #[allow(dead_code)]
    pub(crate) fn append_with_meta(
        &self,
        event: Event,
        meta_entries: Vec<(String, Vec<u8>)>,
    ) -> Result<LogEntry, String> {
        let ts_ns = event.timestamp();
        let bytes = serialize_event_record(&event, ts_ns)?;
        let approx_bytes = bytes.len();
        let offset = self.append_bytes_with_meta(ts_ns, bytes, meta_entries)?;
        Ok(RetainedEntry {
            offset,
            ts_ns,
            approx_bytes,
            event: Arc::new(event),
        })
    }

    /// Replaces a metadata value and waits for the writer to commit it.
    pub(crate) fn set_meta(&self, key: String, value: Vec<u8>) -> Result<(), String> {
        self.check_meta_fault()?;
        self.call(|tx| LogCmd::Meta(key, value, tx))
    }

    /// Atomically persists multiple metadata entries in a single `DurableLog::commit` write
    /// transaction, leaving no partial updates if any key or commit fails.
    pub(crate) fn set_meta_batch(&self, entries: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        self.check_meta_fault()?;
        self.call(|tx| LogCmd::MetaBatch(entries, tx))
    }

    /// Atomically persists the policy and timestamp watermark.
    #[cfg(test)]
    pub(crate) fn commit_policy_meta(
        &self,
        source: &str,
        generation: u64,
        last_ts_ns: i64,
    ) -> Result<(), String> {
        self.commit_policy_meta_with_history(source, generation, last_ts_ns, None)
    }

    /// Atomically persists the policy, timestamp watermark, and optional serialized policy history.
    #[cfg(test)]
    pub(crate) fn commit_policy_meta_with_history(
        &self,
        source: &str,
        generation: u64,
        last_ts_ns: i64,
        history_bytes: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.commit_policy_meta_with_history_and_docs(
            source,
            generation,
            last_ts_ns,
            history_bytes,
            None,
        )
    }

    /// Atomically persists the policy, timestamp watermark, optional serialized policy history,
    /// and optional serialized multi-policy documents.
    #[allow(dead_code)]
    pub(crate) fn commit_policy_meta_with_history_and_docs(
        &self,
        source: &str,
        generation: u64,
        last_ts_ns: i64,
        history_bytes: Option<Vec<u8>>,
        documents_bytes: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.set_bundle(
            source,
            generation,
            last_ts_ns,
            history_bytes,
            documents_bytes,
            None,
        )
    }

    /// Atomically persists a unified Security Model Bundle `(source, generation, last_ts_ns,
    /// history, documents, registry)` in a single `redb` transaction.
    pub(crate) fn set_bundle(
        &self,
        source: impl Into<String>,
        generation: u64,
        last_ts_ns: i64,
        history_bytes: Option<Vec<u8>>,
        documents_bytes: Option<Vec<u8>>,
        registry_bytes: Option<Vec<u8>>,
    ) -> Result<(), String> {
        self.set_bundle_cas(
            source,
            generation,
            None,
            last_ts_ns,
            history_bytes,
            documents_bytes,
            registry_bytes,
        )
        .map_err(|err| match err {
            BundleCommitError::GenerationConflict { expected, actual } => {
                format!("generation conflict: expected {expected}, actual {actual}")
            }
            BundleCommitError::Storage(msg) => msg,
        })
    }

    /// Atomically persists a unified Security Model Bundle inside the serialized `LogWriter`
    /// `redb` transaction, enforcing an optional `expected_generation` CAS precondition against
    /// persisted `META_POLICY_GENERATION` before committing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_bundle_cas(
        &self,
        source: impl Into<String>,
        generation: u64,
        expected_generation: Option<u64>,
        last_ts_ns: i64,
        history_bytes: Option<Vec<u8>>,
        documents_bytes: Option<Vec<u8>>,
        registry_bytes: Option<Vec<u8>>,
    ) -> Result<(), BundleCommitError> {
        self.set_bundle_cas_with_schemas(
            source,
            generation,
            expected_generation,
            last_ts_ns,
            history_bytes,
            documents_bytes,
            registry_bytes,
            None,
        )
    }

    /// Atomically persists a unified Security Model Bundle including optional `META_MCP_SCHEMAS`
    /// inside the serialized `LogWriter` `redb` transaction with an optional generation CAS check.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_bundle_cas_with_schemas(
        &self,
        source: impl Into<String>,
        generation: u64,
        expected_generation: Option<u64>,
        last_ts_ns: i64,
        history_bytes: Option<Vec<u8>>,
        documents_bytes: Option<Vec<u8>>,
        registry_bytes: Option<Vec<u8>>,
        mcp_schemas_bytes: Option<Vec<u8>>,
    ) -> Result<(), BundleCommitError> {
        let (tx, rx) = mpsc::channel();
        {
            let guard = lock(&self.inner.tx);
            guard
                .as_ref()
                .ok_or_else(|| BundleCommitError::Storage("log writer stopped".into()))?
                .send(LogCmd::Policy(
                    source.into(),
                    generation,
                    expected_generation,
                    last_ts_ns,
                    history_bytes,
                    documents_bytes,
                    registry_bytes,
                    mcp_schemas_bytes,
                    tx,
                ))
                .map_err(|_| BundleCommitError::Storage("log writer stopped".into()))?;
        }
        rx.recv()
            .map_err(|_| BundleCommitError::Storage("log writer stopped".into()))?
    }

    /// Removes one bounded batch from the expired prefix of the log.
    pub(crate) fn prune_expired(
        &self,
        cutoff_ns: i64,
        high_water_ts_ns: i64,
        batch: usize,
        force: bool,
    ) -> Result<usize, String> {
        self.call(|tx| LogCmd::Prune(cutoff_ns, high_water_ts_ns, batch, force, tx))
    }
}

struct LogWriter {
    log: Arc<DurableLog>,
    live_offsets: VecDeque<(u64, i64)>,
    committed: Option<i64>,
    high_water: i64,
    max_commit_batch: usize,
    metrics: Arc<LogMetrics>,
}

impl LogWriter {
    fn run(mut self, rx: mpsc::Receiver<LogCmd>) -> usize {
        let mut commits = 0;
        let mut pending = None;
        while let Some(cmd) = pending.take().or_else(|| rx.recv().ok()) {
            match cmd {
                LogCmd::Append(ts, bytes, tx) => {
                    let mut batch = vec![(ts, bytes, tx)];
                    while batch.len() < self.max_commit_batch {
                        match rx.try_recv() {
                            Ok(LogCmd::Append(ts, bytes, tx)) => batch.push((ts, bytes, tx)),
                            Ok(other) => {
                                pending = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let writes: Vec<_> = batch
                        .iter()
                        .map(|(_, bytes, _)| Write::Append(bytes))
                        .collect();
                    commits += 1;
                    match self.log.commit(&writes) {
                        Ok(offsets) => {
                            let batch_len = batch.len() as u64;
                            self.metrics.storage_ok.store(true, Ordering::Release);
                            self.metrics.commit_txns.fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .committed_events
                                .fetch_add(batch_len, Ordering::Relaxed);
                            self.metrics
                                .max_batch_size
                                .fetch_max(batch_len, Ordering::Relaxed);
                            if let Some(&last_offset) = offsets.last() {
                                self.metrics
                                    .cached_next_offset
                                    .store(last_offset.saturating_add(1), Ordering::Release);
                            }
                            for ((ts, _, tx), offset) in batch.into_iter().zip(offsets) {
                                self.high_water = self.high_water.max(ts);
                                self.live_offsets.push_back((offset, ts));
                                let _ = tx.send(Ok(offset));
                            }
                        }
                        Err(err) => {
                            self.metrics.storage_ok.store(false, Ordering::Release);
                            for (_, _, tx) in batch {
                                let _ = tx.send(Err(err.to_string()));
                            }
                        }
                    }
                }
                LogCmd::AppendWithMeta(ts, bytes, meta_entries, tx) => {
                    let mut writes = Vec::with_capacity(1 + meta_entries.len());
                    writes.push(Write::Append(&bytes));
                    for (key, value) in &meta_entries {
                        writes.push(Write::Meta {
                            key: key.as_str(),
                            value: value.as_slice(),
                        });
                    }
                    commits += 1;
                    match self.log.commit(&writes) {
                        Ok(offsets) => {
                            let offset = offsets[0];
                            self.metrics.storage_ok.store(true, Ordering::Release);
                            self.metrics.commit_txns.fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .committed_events
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics.max_batch_size.fetch_max(1, Ordering::Relaxed);
                            self.metrics
                                .cached_next_offset
                                .store(offset.saturating_add(1), Ordering::Release);
                            self.high_water = self.high_water.max(ts);
                            self.live_offsets.push_back((offset, ts));
                            let _ = tx.send(Ok(offset));
                        }
                        Err(err) => {
                            self.metrics.storage_ok.store(false, Ordering::Release);
                            let _ = tx.send(Err(err.to_string()));
                        }
                    }
                }
                LogCmd::AppendManyWithMeta(records, meta_entries, tx) => {
                    let mut writes = Vec::with_capacity(records.len() + meta_entries.len());
                    for (_, bytes) in &records {
                        writes.push(Write::Append(bytes));
                    }
                    for (key, value) in &meta_entries {
                        writes.push(Write::Meta {
                            key: key.as_str(),
                            value: value.as_slice(),
                        });
                    }
                    commits += 1;
                    match self.log.commit(&writes) {
                        Ok(offsets) => {
                            let count = records.len() as u64;
                            self.metrics.storage_ok.store(true, Ordering::Release);
                            if count > 0 {
                                self.metrics.commit_txns.fetch_add(1, Ordering::Relaxed);
                                self.metrics
                                    .committed_events
                                    .fetch_add(count, Ordering::Relaxed);
                                self.metrics
                                    .max_batch_size
                                    .fetch_max(count, Ordering::Relaxed);
                            } else if !meta_entries.is_empty() {
                                self.metrics
                                    .meta_commit_txns
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some(&last_offset) = offsets.last() {
                                self.metrics
                                    .cached_next_offset
                                    .store(last_offset.saturating_add(1), Ordering::Release);
                            }
                            for ((ts, _), &offset) in records.iter().zip(&offsets) {
                                self.high_water = self.high_water.max(*ts);
                                self.live_offsets.push_back((offset, *ts));
                            }
                            let _ = tx.send(Ok(offsets));
                        }
                        Err(err) => {
                            self.metrics.storage_ok.store(false, Ordering::Release);
                            let _ = tx.send(Err(err.to_string()));
                        }
                    }
                }
                LogCmd::Meta(key, value, tx) => {
                    let result = self
                        .log
                        .commit(&[Write::Meta {
                            key: &key,
                            value: &value,
                        }])
                        .map(|_| ())
                        .map_err(|err| err.to_string());
                    self.metrics
                        .storage_ok
                        .store(result.is_ok(), Ordering::Release);
                    if result.is_ok() {
                        self.metrics
                            .meta_commit_txns
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = tx.send(result);
                }
                LogCmd::MetaBatch(entries, tx) => {
                    let writes: Vec<_> = entries
                        .iter()
                        .map(|(key, value)| Write::Meta {
                            key: key.as_str(),
                            value: value.as_slice(),
                        })
                        .collect();
                    let result = self
                        .log
                        .commit(&writes)
                        .map(|_| ())
                        .map_err(|err| err.to_string());
                    self.metrics
                        .storage_ok
                        .store(result.is_ok(), Ordering::Release);
                    if result.is_ok() {
                        self.metrics
                            .meta_commit_txns
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = tx.send(result);
                }
                LogCmd::Policy(
                    source,
                    generation,
                    expected_generation,
                    ts,
                    history_bytes,
                    documents_bytes,
                    registry_bytes,
                    mcp_schemas_bytes,
                    tx,
                ) => {
                    let ts = ts.max(self.high_water);
                    let result = persist_policy_meta_cas(
                        &self.log,
                        &source,
                        generation,
                        expected_generation,
                        ts,
                        history_bytes.as_deref(),
                        documents_bytes.as_deref(),
                        registry_bytes.as_deref(),
                        mcp_schemas_bytes.as_deref(),
                    );
                    match &result {
                        Ok(()) => {
                            self.metrics.storage_ok.store(true, Ordering::Release);
                            self.committed = Some(ts);
                            self.high_water = ts;
                        }
                        Err(BundleCommitError::GenerationConflict { .. }) => {
                            // CAS rejection is a caller precondition failure, not a storage fault.
                        }
                        Err(BundleCommitError::Storage(_)) => {
                            self.metrics.storage_ok.store(false, Ordering::Release);
                        }
                    }
                    let _ = tx.send(result);
                }
                LogCmd::Prune(cutoff, ts, batch, force, tx) => {
                    let result = match self.prune(cutoff, ts, batch, force) {
                        PruneOutcome::Noop => Ok(0),
                        PruneOutcome::Executed(res) => {
                            self.metrics
                                .storage_ok
                                .store(res.is_ok(), Ordering::Release);
                            if res.is_ok() {
                                self.metrics
                                    .cached_base_offset
                                    .store(self.log.base_offset(), Ordering::Release);
                            }
                            res
                        }
                    };
                    let _ = tx.send(result);
                }
            }
        }
        commits
    }

    fn prune(&mut self, cutoff: i64, ts: i64, batch: usize, force: bool) -> PruneOutcome {
        // Concurrent groups may append out of timestamp order. Stop at the first live offset.
        while self.live_offsets.front().is_some_and(|&(_, t)| t < cutoff) {
            self.live_offsets.pop_front();
        }
        let below = self
            .live_offsets
            .front()
            .map_or_else(|| self.log.next_offset(), |&(offset, _)| offset);
        let expired = below.saturating_sub(self.log.base_offset());
        if expired == 0 || (!force && expired < COMPACT_THRESHOLD) {
            return PruneOutcome::Noop;
        }
        self.high_water = self.high_water.max(ts);
        if self.committed.is_none_or(|t| t < self.high_water) {
            if let Err(err) = persist_last_ts_ns(&self.log, self.high_water) {
                return PruneOutcome::Executed(Err(err));
            }
            self.committed = Some(self.high_water);
        }
        PruneOutcome::Executed(
            self.log
                .prune_below(below, batch.max(1))
                .map(|result| result.removed)
                .map_err(|err| err.to_string()),
        )
    }
}

enum PruneOutcome {
    Noop,
    Executed(Result<usize, String>),
}

type RecordKey = (String, String, String, String, String);

fn record_key(event: &Event) -> Option<RecordKey> {
    if !matches!(event.kind(), KIND_RESPONSE | KIND_ERROR) {
        return None;
    }
    let request = extract_request_id(event).filter(|id| !id.is_empty())?;
    let phase = if event.action().starts_with("fs:") && event.kind() == KIND_RESPONSE {
        match event.field("output", "result") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Entity { id, .. }) => id.clone(),
            _ => String::new(),
        }
    } else {
        String::new()
    };
    Some((
        extract_entity_id(event, "principal")?,
        event.action().into(),
        request,
        event.kind().into(),
        phase,
    ))
}

/// Dogwood converts decision-event ingestion failures to denials. Keep the API cause too.
pub(crate) enum GroupReject {
    /// The group has no remaining retention capacity.
    CapacityExceeded,
    /// The writer could not persist this event.
    Storage(String),
}

/// Per-group retention dimension tracked by the capacity watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapacityDimension {
    /// Retained live event count against `max_retained_events`.
    Events,
    /// Retained serialized bytes against `max_retained_bytes`.
    Bytes,
}

impl CapacityDimension {
    fn as_str(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Bytes => "bytes",
        }
    }
}

/// One newly crossed 80% per-group retention watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapacityWarning {
    pub(crate) dimension: CapacityDimension,
    pub(crate) current: usize,
    pub(crate) limit: usize,
}

fn at_or_above_pct(current: usize, limit: usize, pct: u128) -> bool {
    (current as u128).saturating_mul(100) >= (limit as u128).saturating_mul(pct)
}

/// History shared by one shard and its temporal engine.
#[derive(Default)]
pub(crate) struct GroupHistory {
    /// Live records in offset order.
    pub(crate) retained: VecDeque<RetainedEntry>,
    retained_bytes: usize,
    /// Last successful append, even if the entry has expired.
    pub(crate) last_offset: Option<u64>,
    record_dedupe: HashMap<RecordKey, VecDeque<(i64, u64)>>,
    /// Cause of a failed observation, consumed after submit.
    pub(crate) last_reject: Option<GroupReject>,
    /// Set once the event-count watermark fired; cleared below [`CAPACITY_REARM_PCT`].
    events_watermark_fired: bool,
    /// Set once the byte watermark fired; cleared below [`CAPACITY_REARM_PCT`].
    bytes_watermark_fired: bool,
    /// Total capacity warnings emitted for this group.
    pub(crate) capacity_warnings_emitted: u64,
}

impl GroupHistory {
    /// Re-arms watermarks that fell below 70% and returns every watermark newly crossing 80%.
    pub(crate) fn update_capacity_watermarks(
        &mut self,
        config: &RetentionConfig,
    ) -> Vec<CapacityWarning> {
        let mut warnings = Vec::new();
        let dims = [
            (
                CapacityDimension::Events,
                self.retained.len(),
                config.max_retained_events,
            ),
            (
                CapacityDimension::Bytes,
                self.retained_bytes,
                config.max_retained_bytes,
            ),
        ];
        for (dimension, current, limit) in dims {
            let fired = match dimension {
                CapacityDimension::Events => &mut self.events_watermark_fired,
                CapacityDimension::Bytes => &mut self.bytes_watermark_fired,
            };
            if limit == 0 {
                continue;
            }
            if *fired {
                if !at_or_above_pct(current, limit, CAPACITY_REARM_PCT) {
                    *fired = false;
                }
            } else if at_or_above_pct(current, limit, CAPACITY_WARN_PCT) {
                *fired = true;
                warnings.push(CapacityWarning {
                    dimension,
                    current,
                    limit,
                });
            }
        }
        self.capacity_warnings_emitted = self
            .capacity_warnings_emitted
            .saturating_add(warnings.len() as u64);
        warnings
    }

    /// Updates watermarks after an admitted append and logs newly crossed 80% thresholds.
    fn observe_capacity(&mut self, config: &RetentionConfig, event: &Event) {
        let warnings = self.update_capacity_watermarks(config);
        if warnings.is_empty() {
            return;
        }
        let group_id = extract_entity_id(event, "resource").unwrap_or_default();
        for warning in warnings {
            eprintln!(
                "{}",
                capacity_warning_log_line(
                    &group_id,
                    warning,
                    self.retained.len(),
                    self.retained_bytes,
                    config
                )
            );
        }
    }

    /// Approximate serialized bytes of live events currently retained in this group.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Returns `(live_count, live_bytes)` for events with `ts_ns >= cutoff` without mutating state.
    pub(crate) fn live_retained_stats(&self, cutoff: i64) -> (usize, usize) {
        let mut count = 0usize;
        let mut bytes = 0usize;
        for entry in &self.retained {
            if entry.ts_ns >= cutoff {
                count += 1;
                bytes = bytes.saturating_add(entry.approx_bytes);
            }
        }
        (count, bytes)
    }

    /// Indexes a successfully committed or recovered event.
    pub(crate) fn push_back(&mut self, entry: RetainedEntry) {
        if let Some(key) = record_key(&entry.event) {
            self.record_dedupe
                .entry(key)
                .or_default()
                .push_back((entry.ts_ns, entry.offset));
        }
        self.last_offset = Some(entry.offset);
        self.retained_bytes = self.retained_bytes.saturating_add(entry.approx_bytes);
        self.retained.push_back(entry);
    }

    /// Returns the first retained acknowledgement for this outcome.
    pub(crate) fn recorded(&self, event: &Event) -> Option<(i64, u64)> {
        self.record_dedupe
            .get(&record_key(event)?)?
            .front()
            .copied()
    }

    /// Returns `true` when any terminal outcome (`response` or `error`) for
    /// `(agent_id, action, request_id)` is still retained in the window.
    pub(crate) fn has_terminal_record(
        &self,
        agent_id: &str,
        action: &str,
        request_id: &str,
    ) -> bool {
        if !action.starts_with("fs:") {
            return [KIND_RESPONSE, KIND_ERROR].iter().any(|kind| {
                self.record_dedupe
                    .get(&(
                        agent_id.to_owned(),
                        action.to_owned(),
                        request_id.to_owned(),
                        (*kind).to_owned(),
                        String::new(),
                    ))
                    .is_some_and(|entries| !entries.is_empty())
            });
        }
        self.record_dedupe
            .iter()
            .any(|((a, act, req, kind, phase), entries)| {
                !entries.is_empty()
                    && a == agent_id
                    && act == action
                    && req == request_id
                    && (kind == KIND_ERROR
                        || (kind == KIND_RESPONSE && phase != "descriptor_issued"))
            })
    }

    /// Expires events and their corresponding idempotency keys together.
    pub(crate) fn prune_expired(&mut self, cutoff: i64) {
        while self
            .retained
            .front()
            .is_some_and(|entry| entry.ts_ns < cutoff)
        {
            let entry = self.retained.pop_front().unwrap();
            self.retained_bytes = self.retained_bytes.saturating_sub(entry.approx_bytes);
            if let Some(key) = record_key(&entry.event)
                && let Some(records) = self.record_dedupe.get_mut(&key)
                && records
                    .front()
                    .is_some_and(|&(_, offset)| offset == entry.offset)
            {
                // Both queues are populated and pruned in log order.
                records.pop_front();
                if records.is_empty() {
                    self.record_dedupe.remove(&key);
                }
            }
        }
    }

    fn reject(&mut self, cause: GroupReject) -> Rejection {
        let reason = match &cause {
            GroupReject::CapacityExceeded => "group retention capacity exceeded".into(),
            GroupReject::Storage(reason) => reason.clone(),
        };
        self.last_reject = Some(cause);
        Rejection::Unavailable { reason }
    }
}

/// Collects a bounded page of matching records across selected shards.
pub(crate) struct EventPage<'a> {
    query: &'a EventsQuery,
    limit: usize,
    upper: u64,
    first: Option<u64>,
    total: usize,
    matches: Vec<RetainedEntry>,
}

impl<'a> EventPage<'a> {
    /// Fixes the exclusive log boundary before reading any shard.
    pub(crate) fn new(query: &'a EventsQuery, upper: u64) -> Self {
        Self {
            query,
            limit: query
                .limit
                .unwrap_or(DEFAULT_EVENTS_LIMIT)
                .min(MAX_EVENTS_LIMIT),
            upper,
            first: None,
            total: 0,
            matches: Vec::new(),
        }
    }

    /// Takes only cheap event references while holding the history lock.
    pub(crate) fn collect(&mut self, history: &GroupHistory) {
        let records = &history.retained;
        let end = records.partition_point(|e| e.offset < self.upper);
        self.total += end;
        if end > 0 {
            let first = records[0].offset;
            self.first = Some(self.first.map_or(first, |old| old.min(first)));
        }
        let q = self.query;
        let start = records.partition_point(|e| e.offset < q.since_offset.unwrap_or(0));
        self.matches.extend(
            records
                .range(start.min(end)..end)
                .filter(|e| {
                    q.action.as_ref().is_none_or(|a| e.event.action() == a)
                        && q.kind.as_ref().is_none_or(|k| e.event.kind() == k)
                        && q.agent_id.as_ref().is_none_or(|a| {
                            extract_entity_id(&e.event, "principal").as_ref() == Some(a)
                        })
                })
                .take(self.limit)
                .cloned(),
        );
        if self.matches.len() > self.limit {
            self.matches
                .select_nth_unstable_by_key(self.limit, |e| e.offset);
            self.matches.truncate(self.limit);
        }
    }

    /// Sorts and serializes the merged page after releasing all shard locks.
    pub(crate) fn finish(mut self) -> EventsResponse {
        self.matches.sort_unstable_by_key(|e| e.offset);
        let next_offset = if self.limit == 0 {
            self.query.since_offset.or(self.first).unwrap_or(0)
        } else if self.matches.len() == self.limit {
            self.matches.last().unwrap().offset.saturating_add(1)
        } else {
            // An exhausted page advances past the whole scanned log, even with filters.
            self.upper.max(self.query.since_offset.unwrap_or(0))
        };
        let events = self
            .matches
            .into_iter()
            .map(|entry| {
                let event = &entry.event;
                EventRecordItem {
                    offset: entry.offset,
                    ts_ns: entry.ts_ns,
                    agent_id: extract_entity_id(event, "principal").unwrap_or_default(),
                    group_id: extract_entity_id(event, "resource").unwrap_or_default(),
                    action: event.action().into(),
                    kind: event.kind().into(),
                    request_id: extract_request_id(event).unwrap_or_default(),
                    event: event_to_json(event),
                }
            })
            .collect();
        EventsResponse {
            events,
            next_offset,
            total_retained: self.total,
        }
    }
}

/// Locks a shard or its history, retaining access after a poisoned mutex.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// Serialized event staged during deferred Dogwood evaluation for single-transaction
/// `append_bytes_with_meta` commit alongside post-decision security/budget metadata.
pub(crate) struct DeferredEvent {
    pub(crate) ts_ns: i64,
    pub(crate) cutoff: i64,
    pub(crate) bytes: Vec<u8>,
    pub(crate) approx_bytes: usize,
    pub(crate) event: Arc<Event>,
}

/// Per-shard commit coordination state shared between [`GroupShard`] and [`GroupTemporalEngine`].
#[derive(Default)]
pub(crate) struct CommitMode {
    /// When `true`, `try_observe` stages the serialized event in `deferred` and feeds the local
    /// temporal monitor without committing to `BatchLog` or `GroupHistory` yet.
    pub(crate) defer_commit: bool,
    /// Staged event waiting for [`commit_deferred_event`].
    pub(crate) deferred: Option<DeferredEvent>,
    /// Staged metadata entries committed atomically with the next immediate `try_observe` event.
    pub(crate) pending_meta: Vec<(String, Vec<u8>)>,
}

/// Per-shard slot coordinating immediate `pending_meta` and deferred single-transaction commits.
pub(crate) type CommitModeSlot = Arc<Mutex<CommitMode>>;

/// Persists live observations before forwarding them to the group monitor.
pub(crate) struct GroupTemporalEngine {
    inner: Arc<Mutex<LocalTemporalEngine>>,
    log: Arc<BatchLog>,
    history: Arc<Mutex<GroupHistory>>,
    commit_mode: CommitModeSlot,
    config: RetentionConfig,
    prepared: bool,
}

impl GroupTemporalEngine {
    /// The second handle permits replay directly into the prepared monitor without logging.
    #[cfg(test)]
    pub(crate) fn with_replay(
        log: Arc<BatchLog>,
        history: Arc<Mutex<GroupHistory>>,
        config: RetentionConfig,
    ) -> (Self, Arc<Mutex<LocalTemporalEngine>>) {
        let (engine, inner, _commit_mode) = Self::with_replay_and_meta(log, history, config);
        (engine, inner)
    }

    /// Creates a [`GroupTemporalEngine`] along with its replay monitor handle and a per-shard
    /// commit-mode slot supporting both immediate `pending_meta` and deferred single-transaction
    /// commits.
    pub(crate) fn with_replay_and_meta(
        log: Arc<BatchLog>,
        history: Arc<Mutex<GroupHistory>>,
        config: RetentionConfig,
    ) -> (Self, Arc<Mutex<LocalTemporalEngine>>, CommitModeSlot) {
        let inner = Arc::new(Mutex::new(
            LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS),
        ));
        let commit_mode = Arc::new(Mutex::new(CommitMode::default()));
        (
            Self {
                inner: inner.clone(),
                log,
                history,
                commit_mode: commit_mode.clone(),
                config,
                prepared: false,
            },
            inner,
            commit_mode,
        )
    }
}

/// Atomically commits a [`DeferredEvent`] together with `meta_entries` in a single `BatchLog`
/// transaction, pushing into `history` only after durable commit succeeds.
pub(crate) fn commit_deferred_event(
    log: &BatchLog,
    history: &Mutex<GroupHistory>,
    config: RetentionConfig,
    deferred: DeferredEvent,
    meta_entries: Vec<(String, Vec<u8>)>,
) -> Result<u64, GroupReject> {
    let mut history = lock(history);
    let offset = log
        .append_bytes_with_meta(deferred.ts_ns, deferred.bytes, meta_entries)
        .map_err(GroupReject::Storage)?;
    let event = deferred.event;
    history.push_back(RetainedEntry {
        offset,
        ts_ns: deferred.ts_ns,
        approx_bytes: deferred.approx_bytes,
        event: event.clone(),
    });
    history.observe_capacity(&config, &event);
    drop(history);
    let _ = log.prune_expired(deferred.cutoff, deferred.ts_ns, config.prune_batch, false);
    Ok(offset)
}

/// Atomically commits multiple [`DeferredEvent`] records together with `meta_entries` in a single
/// `BatchLog` transaction, pushing them into `history` in order only after durable commit succeeds.
pub(crate) fn commit_deferred_events(
    log: &BatchLog,
    history: &Mutex<GroupHistory>,
    config: RetentionConfig,
    deferred_events: Vec<DeferredEvent>,
    meta_entries: Vec<(String, Vec<u8>)>,
) -> Result<Vec<u64>, GroupReject> {
    if deferred_events.is_empty() {
        if !meta_entries.is_empty() {
            log.set_meta_batch(meta_entries)
                .map_err(GroupReject::Storage)?;
        }
        return Ok(Vec::new());
    }
    let mut history = lock(history);
    let mut records = Vec::with_capacity(deferred_events.len());
    let mut meta = Vec::with_capacity(deferred_events.len());
    for d in deferred_events {
        records.push((d.ts_ns, d.bytes));
        meta.push((d.ts_ns, d.approx_bytes, d.cutoff, d.event));
    }
    let offsets = log
        .append_many_bytes_with_meta(records, meta_entries)
        .map_err(GroupReject::Storage)?;
    let mut last_cutoff_ts = None;
    for (&offset, (ts_ns, approx_bytes, cutoff, event)) in offsets.iter().zip(meta) {
        history.push_back(RetainedEntry {
            offset,
            ts_ns,
            approx_bytes,
            event: event.clone(),
        });
        history.observe_capacity(&config, &event);
        last_cutoff_ts = Some((cutoff, ts_ns));
    }
    drop(history);
    if let Some((cutoff, ts_ns)) = last_cutoff_ts {
        let _ = log.prune_expired(cutoff, ts_ns, config.prune_batch, false);
    }
    Ok(offsets)
}

/// Renders one structured JSON stderr line for a per-group 80% retention capacity warning.
pub(crate) fn capacity_warning_log_line(
    group_id: &str,
    warning: CapacityWarning,
    retained_events: usize,
    retained_bytes: usize,
    config: &RetentionConfig,
) -> String {
    serde_json::json!({
        "level": "warn",
        "event": "dbox.retention.capacity_warning",
        "group_id": group_id,
        "dimension": warning.dimension.as_str(),
        "current": warning.current,
        "limit": warning.limit,
        "threshold_pct": CAPACITY_WARN_PCT as u64,
        "rearm_pct": CAPACITY_REARM_PCT as u64,
        "retained_events": retained_events,
        "max_retained_events": config.max_retained_events,
        "retained_bytes": retained_bytes,
        "max_retained_bytes": config.max_retained_bytes,
    })
    .to_string()
}

fn serialize_event_record(event: &Event, ts_ns: i64) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedEventRecord {
        v: RECORD_VERSION,
        ts_ns,
        payload: event_to_json(event),
    })
    .map_err(|err| err.to_string())
}

impl TemporalEngine for GroupTemporalEngine {
    fn prepare(
        &mut self,
        leaves: &[TemporalField],
        schema: &Schema,
        events: &[EventSignature],
    ) -> Result<(), Error> {
        lock(&self.inner).prepare(leaves, schema, events)?;
        self.prepared = true;
        Ok(())
    }

    fn observe(&mut self, event: &Event) {
        let _ = self.try_observe(event);
    }

    fn try_observe(&mut self, event: &Event) -> Result<(), Rejection> {
        let (defer_commit, meta_entries) = {
            let mut mode = lock(&self.commit_mode);
            let defer = mode.defer_commit;
            let meta = if defer {
                Vec::new()
            } else {
                std::mem::take(&mut mode.pending_meta)
            };
            (defer, meta)
        };
        let ts_ns = event.timestamp();
        let cutoff = ts_ns.saturating_sub(self.config.retention_ns.max(0));
        let mut history = lock(&self.history);
        history.prune_expired(cutoff);
        let bytes = serialize_event_record(event, ts_ns)
            .map_err(|err| history.reject(GroupReject::Storage(err)))?;
        let approx_bytes = bytes.len();
        if history.retained.len() >= self.config.max_retained_events
            || history.retained_bytes.saturating_add(approx_bytes) > self.config.max_retained_bytes
        {
            return Err(history.reject(GroupReject::CapacityExceeded));
        }
        if defer_commit {
            drop(history);
            lock(&self.inner).observe(event);
            lock(&self.commit_mode).deferred = Some(DeferredEvent {
                ts_ns,
                cutoff,
                bytes,
                approx_bytes,
                event: Arc::new(event.clone()),
            });
            return Ok(());
        }
        let offset = if meta_entries.is_empty() {
            self.log.append(ts_ns, bytes)
        } else {
            self.log.append_bytes_with_meta(ts_ns, bytes, meta_entries)
        }
        .map_err(|err| history.reject(GroupReject::Storage(err)))?;
        history.push_back(RetainedEntry {
            offset,
            ts_ns,
            approx_bytes,
            event: Arc::new(event.clone()),
        });
        history.observe_capacity(&self.config, event);
        drop(history);
        lock(&self.inner).observe(event);
        // The append is durable. A failed compaction can be retried on the next call.
        let _ = self
            .log
            .prune_expired(cutoff, ts_ns, self.config.prune_batch, false);
        Ok(())
    }

    fn evaluate(&mut self) -> Result<TemporalBindings, String> {
        lock(&self.inner).evaluate()
    }

    fn supports_partitioning(&self) -> bool {
        true
    }

    fn set_partition_keys(&mut self, keys: &[PartitionKey]) {
        if !self.prepared {
            lock(&self.inner).set_partition_keys(keys);
        }
    }
}

/// Persisted delegation metadata recovered across legacy monolithic and 64-bucket sharded keys.
#[derive(Debug, Default, Clone)]
pub(crate) struct RecoveredDelegationState {
    /// Core `dbox.deleg.state` payload (sharded v2 core or legacy v1 monolithic), if present.
    pub(crate) core_or_legacy: Option<Vec<u8>>,
    /// Present sharded bucket payloads `(bucket_idx, bytes)` from `dbox.deleg.bucket.00..63`.
    pub(crate) buckets: Vec<(usize, Vec<u8>)>,
}

impl RecoveredDelegationState {
    /// Returns `true` when no delegation metadata keys exist in the durable log.
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.core_or_legacy.is_none() && self.buckets.is_empty()
    }
}

/// Persisted IFC taint metadata recovered across legacy monolithic and 64-bucket sharded keys.
#[derive(Debug, Default, Clone)]
pub(crate) struct RecoveredTaintState {
    /// Legacy monolithic `dbox.taint.state` payload, if present.
    pub(crate) legacy_state: Option<Vec<u8>>,
    /// Sharded core metadata `dbox.taint.core` payload, if present.
    pub(crate) core: Option<Vec<u8>>,
    /// Present sharded bucket payloads `(bucket_idx, bytes)` from `dbox.taint.bucket.00..63`.
    pub(crate) buckets: Vec<(usize, Vec<u8>)>,
    /// Independent sharded audit trail `dbox.taint.audit` payload, if present.
    pub(crate) audit: Option<Vec<u8>>,
    /// Independent sharded alerts `dbox.taint.alerts` payload, if present.
    pub(crate) alerts: Option<Vec<u8>>,
    /// Independent 8-byte big-endian object version counter `dbox.taint.seq`, if present.
    pub(crate) seq: Option<Vec<u8>>,
}

impl RecoveredTaintState {
    /// Returns `true` when no taint metadata keys exist in the durable log.
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.legacy_state.is_none()
            && self.core.is_none()
            && self.buckets.is_empty()
            && self.audit.is_none()
            && self.alerts.is_none()
            && self.seq.is_none()
    }
}

/// Durable state needed to rebuild the writer and group shards.
#[derive(Debug)]
pub(crate) struct RecoveredState {
    /// Live log entries.
    pub(crate) entries: VecDeque<RetainedEntry>,
    /// Per-group snapshots before TTL filtering and outcome replay.
    pub(crate) reservations: HashMap<String, Vec<PersistedReservation>>,
    /// Largest persisted timestamp.
    pub(crate) max_ts_ns: i64,
    committed_last_ts_ns: Option<i64>,
    /// Last committed policy.
    pub(crate) policy_source: Option<String>,
    /// Last committed generation.
    pub(crate) policy_generation: u64,
    /// Number of expired records.
    pub(crate) skipped_records: usize,
    /// Persisted delegation manager snapshot read independently of event retention.
    pub(crate) delegation_state: RecoveredDelegationState,
    /// Persisted IFC taint manager snapshot read independently of event retention.
    pub(crate) taint_state: RecoveredTaintState,
    /// Persisted pending `fs:delete` admission permits read independently of event retention.
    pub(crate) admitted_deletes: Option<Vec<u8>>,
    /// Persisted policy history versions read independently of event retention.
    pub(crate) policy_history: Option<Vec<u8>>,
    /// Persisted dynamic scoped tokens read independently of event retention.
    pub(crate) dynamic_tokens: Option<Vec<u8>>,
    /// Persisted admin-quarantined agents read independently of event retention.
    pub(crate) quarantined_agents: Option<Vec<u8>>,
    /// Persisted multi-policy documents read independently of event retention.
    pub(crate) policy_documents: Option<Vec<u8>>,
    /// Persisted roles and agent role bindings read independently of event retention.
    pub(crate) roles: Option<Vec<u8>>,
    /// Persisted dynamic resource groups read independently of event retention.
    pub(crate) resource_groups: Option<Vec<u8>>,
    /// Persisted unified World Registry read independently of event retention.
    pub(crate) registry: Option<Vec<u8>>,
    /// Persisted file completion records read independently of event retention.
    pub(crate) completions: Option<Vec<u8>>,
    /// Persisted per-tool MCP server Cedar schema fragments read independently of event retention.
    pub(crate) mcp_schemas: Option<Vec<u8>>,
    /// Persisted per-group scoped allowlist rules read independently of event retention.
    pub(crate) scoped_sets: Option<Vec<u8>>,
    /// Persisted Exclusive Private Plane non-secret control state read independently of retention.
    pub(crate) private_plane_state: Option<Vec<u8>>,
}

fn read_meta_be8(log: &DurableLog, key: &str) -> Result<Option<[u8; 8]>, String> {
    match log
        .get_meta(key)
        .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
    {
        Some(bytes) => {
            let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
                format!(
                    "corrupt `{key}` metadata: expected 8 bytes, got {}",
                    bytes.len()
                )
            })?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];
const REDB_HEADER_SIZE: usize = 320;
const REDB_FORMAT_V3: u8 = 3;
const REDB_LEAF: u8 = 1;
const REDB_BRANCH: u8 = 2;
const REDB_TABLE_NORMAL: u8 = 3;
const REDB_MAX_PAGE_ORDER: u8 = 20;
const REDB_MAX_BTREE_DEPTH: usize = 128;
const REDB_META_TABLE_NAME: &[u8] = b"dogwood_meta";

#[derive(Debug, Clone, Copy)]
struct RedbPageNumber {
    region: u32,
    page_index: u32,
    page_order: u8,
}

impl RedbPageNumber {
    fn from_le_bytes(bytes: &[u8]) -> Result<Self, String> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| "corrupt redb page number slice".to_string())?;
        let raw = u64::from_le_bytes(arr);
        let page_order = (raw >> 59) as u8;
        if page_order > REDB_MAX_PAGE_ORDER {
            return Err(format!("corrupt redb page order {page_order}"));
        }
        let page_index = (raw & (0x000F_FFFFu64 >> page_order)) as u32;
        let region = ((raw >> 20) & 0x000F_FFFFu64) as u32;
        Ok(Self {
            region,
            page_index,
            page_order,
        })
    }
}

struct RedbMetaScanner {
    file: File,
    file_len: u64,
    page_size: u32,
    region_header_bytes: u64,
    region_size: u64,
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, String> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| format!("corrupt redb page: u32 out of bounds at {offset}"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, String> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| format!("corrupt redb page: u16 out of bounds at {offset}"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn leaf_entry(page: &[u8], num_pairs: usize, idx: usize) -> Result<(&[u8], &[u8]), String> {
    let key_section_start = 4usize
        .checked_add(num_pairs.checked_mul(8).ok_or("redb leaf overflow")?)
        .ok_or("redb leaf overflow")?;
    let key_start = if idx == 0 {
        key_section_start
    } else {
        read_u32_le(page, 4 + 4 * (idx - 1))? as usize
    };
    let key_end = read_u32_le(page, 4 + 4 * idx)? as usize;
    let val_ptr_base = 4 + 4 * num_pairs;
    let val_start = if idx == 0 {
        read_u32_le(page, 4 + 4 * (num_pairs - 1))? as usize
    } else {
        read_u32_le(page, val_ptr_base + 4 * (idx - 1))? as usize
    };
    let val_end = read_u32_le(page, val_ptr_base + 4 * idx)? as usize;
    if key_start > key_end || val_start > val_end {
        return Err("corrupt redb leaf entry offsets".to_string());
    }
    let key = page
        .get(key_start..key_end)
        .ok_or_else(|| "corrupt redb leaf key range".to_string())?;
    let val = page
        .get(val_start..val_end)
        .ok_or_else(|| "corrupt redb leaf value range".to_string())?;
    Ok((key, val))
}

fn branch_child_page(
    page: &[u8],
    count_children: usize,
    idx: usize,
) -> Result<RedbPageNumber, String> {
    let offset = 8usize
        .checked_add(
            count_children
                .checked_mul(16)
                .ok_or("redb branch overflow")?,
        )
        .and_then(|v| v.checked_add(idx.checked_mul(8)?))
        .ok_or("redb branch overflow")?;
    let slice = page
        .get(offset..offset + 8)
        .ok_or_else(|| "corrupt redb branch child pointer".to_string())?;
    RedbPageNumber::from_le_bytes(slice)
}

fn branch_separator_key(page: &[u8], num_keys: usize, idx: usize) -> Result<&[u8], String> {
    let count_children = num_keys + 1;
    let key_ptr_base = 8usize
        .checked_add(
            count_children
                .checked_mul(24)
                .ok_or("redb branch overflow")?,
        )
        .ok_or("redb branch overflow")?;
    let key_section_start = key_ptr_base
        .checked_add(num_keys.checked_mul(4).ok_or("redb branch overflow")?)
        .ok_or("redb branch overflow")?;
    let start = if idx == 0 {
        key_section_start
    } else {
        read_u32_le(page, key_ptr_base + 4 * (idx - 1))? as usize
    };
    let end = read_u32_le(page, key_ptr_base + 4 * idx)? as usize;
    if start > end {
        return Err("corrupt redb branch key offsets".to_string());
    }
    page.get(start..end)
        .ok_or_else(|| "corrupt redb branch key range".to_string())
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

impl RedbMetaScanner {
    fn open(db_path: &Path) -> Result<(Self, Option<RedbPageNumber>), String> {
        let mut file = File::open(db_path)
            .map_err(|err| format!("failed to open durable log for metadata scan: {err}"))?;
        let file_len = file
            .metadata()
            .map_err(|err| format!("failed to stat durable log for metadata scan: {err}"))?
            .len();
        let mut header = [0u8; REDB_HEADER_SIZE];
        file.read_exact(&mut header)
            .map_err(|err| format!("failed to read redb super-header: {err}"))?;
        if header[..REDB_MAGIC.len()] != REDB_MAGIC {
            return Err("corrupt redb super-header: invalid magic".to_string());
        }
        let god = header[9];
        let primary_slot = usize::from((god & 1) != 0);
        let primary_unflushed = (god & 8) != 0;
        let slot_idx = if primary_unflushed {
            primary_slot ^ 1
        } else {
            primary_slot
        };
        let page_size = read_u32_le(&header, 12)?;
        let region_header_pages = read_u32_le(&header, 16)?;
        let region_max_data_pages = read_u32_le(&header, 20)?;
        if !page_size.is_power_of_two()
            || (page_size as usize) < REDB_HEADER_SIZE
            || region_max_data_pages == 0
        {
            return Err("corrupt redb super-header geometry".to_string());
        }
        let slot_off = 64 + slot_idx * 128;
        if header[slot_off] != REDB_FORMAT_V3 {
            return Err(format!(
                "unsupported redb format version {} during metadata prefix scan",
                header[slot_off]
            ));
        }
        let master_root = if header[slot_off + 1] != 0 {
            Some(RedbPageNumber::from_le_bytes(
                &header[slot_off + 8..slot_off + 16],
            )?)
        } else {
            None
        };
        let page_size_u64 = u64::from(page_size);
        let region_header_bytes = u64::from(region_header_pages)
            .checked_mul(page_size_u64)
            .ok_or("redb region header overflow")?;
        let region_size = u64::from(region_header_pages)
            .checked_add(u64::from(region_max_data_pages))
            .and_then(|pages| pages.checked_mul(page_size_u64))
            .ok_or("redb region size overflow")?;
        Ok((
            Self {
                file,
                file_len,
                page_size,
                region_header_bytes,
                region_size,
            },
            master_root,
        ))
    }

    fn read_page(&mut self, pn: RedbPageNumber) -> Result<Vec<u8>, String> {
        let page_bytes = (1u64 << pn.page_order)
            .checked_mul(u64::from(self.page_size))
            .ok_or("redb page byte size overflow")?;
        let regional_start = self
            .region_header_bytes
            .checked_add(
                u64::from(pn.page_index)
                    .checked_mul(page_bytes)
                    .ok_or("redb page index overflow")?,
            )
            .ok_or("redb regional offset overflow")?;
        let start = u64::from(self.page_size)
            .checked_add(
                u64::from(pn.region)
                    .checked_mul(self.region_size)
                    .ok_or("redb region offset overflow")?,
            )
            .and_then(|v| v.checked_add(regional_start))
            .ok_or("redb page address overflow")?;
        let end = start
            .checked_add(page_bytes)
            .ok_or("redb page end overflow")?;
        if end > self.file_len {
            return Err(format!(
                "corrupt redb page {pn:?}: range {start}..{end} exceeds file length {}",
                self.file_len
            ));
        }
        let len = usize::try_from(page_bytes).map_err(|_| "redb page length overflow")?;
        let mut buf = vec![0u8; len];
        self.file
            .seek(SeekFrom::Start(start))
            .map_err(|err| format!("failed to seek redb page: {err}"))?;
        self.file
            .read_exact(&mut buf)
            .map_err(|err| format!("failed to read redb page: {err}"))?;
        Ok(buf)
    }

    fn lookup_var_btree(
        &mut self,
        root: RedbPageNumber,
        target: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        let mut current = root;
        for _ in 0..REDB_MAX_BTREE_DEPTH {
            let page = self.read_page(current)?;
            let page_type = *page.first().ok_or("empty redb page")?;
            match page_type {
                REDB_LEAF => {
                    let num_pairs = usize::from(read_u16_le(&page, 2)?);
                    for i in 0..num_pairs {
                        let (k, v) = leaf_entry(&page, num_pairs, i)?;
                        match k.cmp(target) {
                            std::cmp::Ordering::Equal => return Ok(Some(v.to_vec())),
                            std::cmp::Ordering::Greater => return Ok(None),
                            std::cmp::Ordering::Less => {}
                        }
                    }
                    return Ok(None);
                }
                REDB_BRANCH => {
                    let num_keys = usize::from(read_u16_le(&page, 2)?);
                    let mut child_idx = num_keys;
                    for i in 0..num_keys {
                        let sep = branch_separator_key(&page, num_keys, i)?;
                        if target <= sep {
                            child_idx = i;
                            break;
                        }
                    }
                    current = branch_child_page(&page, num_keys + 1, child_idx)?;
                }
                other => return Err(format!("corrupt redb btree page type {other}")),
            }
        }
        Err("corrupt redb btree: exceeded maximum depth".to_string())
    }

    fn scan_prefix_keys(
        &mut self,
        page_num: RedbPageNumber,
        prefix: &[u8],
        upper: Option<&[u8]>,
        depth: usize,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        if depth >= REDB_MAX_BTREE_DEPTH {
            return Err("corrupt redb meta btree: exceeded maximum depth".to_string());
        }
        let page = self.read_page(page_num)?;
        let page_type = *page.first().ok_or("empty redb meta page")?;
        match page_type {
            REDB_LEAF => {
                let num_pairs = usize::from(read_u16_le(&page, 2)?);
                for i in 0..num_pairs {
                    let (k, _) = leaf_entry(&page, num_pairs, i)?;
                    if upper.is_some_and(|ub| k >= ub) {
                        break;
                    }
                    if k.starts_with(prefix) {
                        let key_str = std::str::from_utf8(k).map_err(|err| {
                            format!("corrupt persisted taint state: non-UTF-8 meta key: {err}")
                        })?;
                        out.push(key_str.to_string());
                    }
                }
                Ok(())
            }
            REDB_BRANCH => {
                let num_keys = usize::from(read_u16_le(&page, 2)?);
                let count_children = num_keys + 1;
                let mut children = Vec::new();
                for i in 0..count_children {
                    if i > 0
                        && let Some(ub) = upper
                        && branch_separator_key(&page, num_keys, i - 1)? >= ub
                    {
                        break;
                    }
                    if i < num_keys && branch_separator_key(&page, num_keys, i)? < prefix {
                        continue;
                    }
                    children.push(branch_child_page(&page, count_children, i)?);
                }
                for child in children {
                    self.scan_prefix_keys(child, prefix, upper, depth + 1, out)?;
                }
                Ok(())
            }
            other => Err(format!("corrupt redb meta btree page type {other}")),
        }
    }
}

/// Scans all keys in redb's `dogwood_meta` table starting with `prefix`.
pub(crate) fn scan_redb_meta_keys_with_prefix(
    db_path: &Path,
    prefix: &str,
) -> Result<Vec<String>, String> {
    let (mut scanner, Some(master_root)) = RedbMetaScanner::open(db_path)? else {
        return Ok(Vec::new());
    };
    let Some(table_def) = scanner.lookup_var_btree(master_root, REDB_META_TABLE_NAME)? else {
        return Ok(Vec::new());
    };
    if table_def.len() < 18 || table_def[0] != REDB_TABLE_NORMAL {
        return Err("corrupt redb `dogwood_meta` table definition".to_string());
    }
    if table_def[9] == 0 {
        return Ok(Vec::new());
    }
    let meta_root = RedbPageNumber::from_le_bytes(&table_def[10..18])?;
    let prefix_bytes = prefix.as_bytes();
    let upper = prefix_upper_bound(prefix_bytes);
    let mut keys = Vec::new();
    scanner.scan_prefix_keys(meta_root, prefix_bytes, upper.as_deref(), 0, &mut keys)?;
    Ok(keys)
}

/// Recovers every live event irrespective of current admission limits.
#[cfg(test)]
pub(crate) fn recover_from_log(
    log: &DurableLog,
    now_ns: i64,
    config: RetentionConfig,
) -> Result<RecoveredState, String> {
    recover_from_log_at(log, None, now_ns, config)
}

/// Recovers every live event and scans all persisted taint metadata keys (including out-of-range
/// or malformed `dbox.taint.bucket.*` keys when backed by a persistent redb file at `db_path`).
pub(crate) fn recover_from_log_at(
    log: &DurableLog,
    db_path: Option<&Path>,
    now_ns: i64,
    config: RetentionConfig,
) -> Result<RecoveredState, String> {
    let policy_source = match log
        .get_meta(META_POLICY_SOURCE)
        .map_err(|err| format!("failed to read `{META_POLICY_SOURCE}` metadata: {err}"))?
    {
        Some(bytes) => Some(String::from_utf8(bytes).map_err(|err| {
            format!("corrupt `{META_POLICY_SOURCE}` metadata (invalid UTF-8): {err}")
        })?),
        None => None,
    };

    let policy_generation =
        read_meta_be8(log, META_POLICY_GENERATION)?.map_or(0, u64::from_be_bytes);
    let committed_last_ts_ns = read_meta_be8(log, META_LAST_TS_NS)?.map(i64::from_be_bytes);
    let delegation_core_or_legacy =
        log.get_meta(crate::deleg::META_DELEGATION_STATE)
            .map_err(|err| {
                format!(
                    "failed to read `{}` metadata: {err}",
                    crate::deleg::META_DELEGATION_STATE
                )
            })?;
    let mut delegation_buckets = Vec::new();
    if let Some(path) = db_path {
        let bucket_keys =
            scan_redb_meta_keys_with_prefix(path, crate::deleg::META_DELEGATION_BUCKET_PREFIX)?;
        for key in bucket_keys {
            let Some(idx) = crate::deleg::parse_deleg_bucket_key(&key) else {
                return Err(format!(
                    "corrupt persisted delegation state: invalid delegation bucket metadata key `{key}`"
                ));
            };
            let bytes = log
                .get_meta(&key)
                .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
                .ok_or_else(|| {
                    format!(
                        "corrupt persisted delegation state: indexed bucket key `{key}` missing from durable log"
                    )
                })?;
            delegation_buckets.push((idx, bytes));
        }
    } else {
        for idx in 0..crate::deleg::DELEG_BUCKET_COUNT {
            let key = crate::deleg::deleg_bucket_key(idx);
            if let Some(bytes) = log
                .get_meta(&key)
                .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
            {
                delegation_buckets.push((idx, bytes));
            }
        }
    }
    let delegation_state = RecoveredDelegationState {
        core_or_legacy: delegation_core_or_legacy,
        buckets: delegation_buckets,
    };
    let legacy_taint_state = log
        .get_meta(crate::taint::META_TAINT_STATE)
        .map_err(|err| {
            format!(
                "failed to read `{}` metadata: {err}",
                crate::taint::META_TAINT_STATE
            )
        })?;
    let taint_core = log.get_meta(crate::taint::META_TAINT_CORE).map_err(|err| {
        format!(
            "failed to read `{}` metadata: {err}",
            crate::taint::META_TAINT_CORE
        )
    })?;
    let taint_audit = log
        .get_meta(crate::taint::META_TAINT_AUDIT)
        .map_err(|err| {
            format!(
                "failed to read `{}` metadata: {err}",
                crate::taint::META_TAINT_AUDIT
            )
        })?;
    let taint_alerts = log
        .get_meta(crate::taint::META_TAINT_ALERTS)
        .map_err(|err| {
            format!(
                "failed to read `{}` metadata: {err}",
                crate::taint::META_TAINT_ALERTS
            )
        })?;
    let taint_seq = log.get_meta(crate::taint::META_TAINT_SEQ).map_err(|err| {
        format!(
            "failed to read `{}` metadata: {err}",
            crate::taint::META_TAINT_SEQ
        )
    })?;
    let mut taint_buckets = Vec::new();
    if let Some(path) = db_path {
        let bucket_keys =
            scan_redb_meta_keys_with_prefix(path, crate::taint::META_TAINT_BUCKET_PREFIX)?;
        for key in bucket_keys {
            let Some(idx) = crate::taint::parse_taint_bucket_key(&key) else {
                return Err(format!(
                    "corrupt persisted taint state: invalid taint bucket metadata key `{key}`"
                ));
            };
            let bytes = log
                .get_meta(&key)
                .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
                .ok_or_else(|| {
                    format!(
                        "corrupt persisted taint state: indexed bucket key `{key}` missing from durable log"
                    )
                })?;
            taint_buckets.push((idx, bytes));
        }
    } else {
        for idx in 0..crate::taint::TAINT_BUCKET_COUNT {
            let key = crate::taint::taint_bucket_key(idx);
            if let Some(bytes) = log
                .get_meta(&key)
                .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
            {
                taint_buckets.push((idx, bytes));
            }
        }
    }
    let taint_state = RecoveredTaintState {
        legacy_state: legacy_taint_state,
        core: taint_core,
        buckets: taint_buckets,
        audit: taint_audit,
        alerts: taint_alerts,
        seq: taint_seq,
    };
    let admitted_deletes = log
        .get_meta(META_ADMITTED_DELETES)
        .map_err(|err| format!("failed to read `{META_ADMITTED_DELETES}` metadata: {err}"))?;
    let policy_history = log
        .get_meta(META_POLICY_HISTORY)
        .map_err(|err| format!("failed to read `{META_POLICY_HISTORY}` metadata: {err}"))?;
    let dynamic_tokens = log
        .get_meta(META_DYNAMIC_TOKENS)
        .map_err(|err| format!("failed to read `{META_DYNAMIC_TOKENS}` metadata: {err}"))?;
    let quarantined_agents = log
        .get_meta(META_QUARANTINED_AGENTS)
        .map_err(|err| format!("failed to read `{META_QUARANTINED_AGENTS}` metadata: {err}"))?;
    let policy_documents = log
        .get_meta(META_POLICY_DOCUMENTS)
        .map_err(|err| format!("failed to read `{META_POLICY_DOCUMENTS}` metadata: {err}"))?;
    let roles = log
        .get_meta(META_ROLES)
        .map_err(|err| format!("failed to read `{META_ROLES}` metadata: {err}"))?;
    let resource_groups = log
        .get_meta(META_RESOURCE_GROUPS)
        .map_err(|err| format!("failed to read `{META_RESOURCE_GROUPS}` metadata: {err}"))?;
    let registry = log
        .get_meta(META_REGISTRY)
        .map_err(|err| format!("failed to read `{META_REGISTRY}` metadata: {err}"))?;
    let completions = log
        .get_meta(META_COMPLETIONS)
        .map_err(|err| format!("failed to read `{META_COMPLETIONS}` metadata: {err}"))?;
    let mcp_schemas = log
        .get_meta(META_MCP_SCHEMAS)
        .map_err(|err| format!("failed to read `{META_MCP_SCHEMAS}` metadata: {err}"))?;
    let scoped_sets = log
        .get_meta(META_SCOPED_SETS)
        .map_err(|err| format!("failed to read `{META_SCOPED_SETS}` metadata: {err}"))?;
    let private_plane_state = log
        .get_meta(META_PRIVATE_PLANE_STATE)
        .map_err(|err| format!("failed to read `{META_PRIVATE_PLANE_STATE}` metadata: {err}"))?;
    let mut max_ts_ns = committed_last_ts_ns.unwrap_or(0);

    let cutoff = now_ns.saturating_sub(config.retention_ns.max(0));
    let mut entries = VecDeque::new();
    let mut skipped_records = 0usize;
    let mut decode_err: Option<String> = None;

    log.scan_from(log.base_offset(), |offset, bytes| {
        if decode_err.is_some() {
            return;
        }
        let record: PersistedEventRecord = match serde_json::from_slice(bytes) {
            Ok(record) => record,
            Err(err) => {
                decode_err = Some(format!(
                    "corrupt persisted event record at offset {offset}: {err}"
                ));
                return;
            }
        };
        if record.v != RECORD_VERSION {
            decode_err = Some(format!(
                "unsupported persisted event record version {} at offset {offset}",
                record.v
            ));
            return;
        }

        max_ts_ns = max_ts_ns.max(record.ts_ns);

        if record.ts_ns < cutoff {
            skipped_records = skipped_records.saturating_add(1);
            return;
        }

        match event_from_json(&record.payload, record.ts_ns) {
            Ok(event) => {
                entries.push_back(RetainedEntry {
                    offset,
                    ts_ns: record.ts_ns,
                    approx_bytes: bytes.len(),
                    event: Arc::new(event),
                });
            }
            Err(err) => {
                decode_err = Some(format!(
                    "failed to decode event payload at offset {offset}: {err}"
                ));
            }
        }
    })
    .map_err(|err| format!("failed to scan durable log: {err}"))?;

    if let Some(err) = decode_err {
        return Err(err);
    }

    let mut reservations = HashMap::<String, Vec<PersistedReservation>>::new();
    for entry in &entries {
        let group = extract_entity_id(&entry.event, "resource")
            .ok_or_else(|| format!("missing group at offset {}", entry.offset))?;
        if let std::collections::hash_map::Entry::Vacant(slot) = reservations.entry(group) {
            let key = reservation_key(slot.key());
            let snapshot = log
                .get_meta(&key)
                .map_err(|err| format!("failed to read `{key}` metadata: {err}"))?
                .map(|bytes| serde_json::from_slice(&bytes))
                .transpose()
                .map_err(|err| format!("corrupt `{key}` metadata: {err}"))?;
            slot.insert(snapshot.unwrap_or_default());
        }
    }

    Ok(RecoveredState {
        entries,
        reservations,
        max_ts_ns,
        committed_last_ts_ns,
        policy_source,
        policy_generation,
        skipped_records,
        delegation_state,
        taint_state,
        admitted_deletes,
        policy_history,
        dynamic_tokens,
        quarantined_agents,
        policy_documents,
        roles,
        resource_groups,
        registry,
        completions,
        mcp_schemas,
        scoped_sets,
        private_plane_state,
    })
}

#[cfg(test)]
fn persist_policy_meta(
    log: &DurableLog,
    source: &str,
    generation: u64,
    last_ts_ns: i64,
    history_bytes: Option<&[u8]>,
    documents_bytes: Option<&[u8]>,
    registry_bytes: Option<&[u8]>,
) -> Result<(), String> {
    persist_policy_meta_cas(
        log,
        source,
        generation,
        None,
        last_ts_ns,
        history_bytes,
        documents_bytes,
        registry_bytes,
        None,
    )
    .map_err(|err| match err {
        BundleCommitError::GenerationConflict { expected, actual } => {
            format!("generation conflict: expected {expected}, actual {actual}")
        }
        BundleCommitError::Storage(msg) => msg,
    })
}

#[allow(clippy::too_many_arguments)]
fn persist_policy_meta_cas(
    log: &DurableLog,
    source: &str,
    generation: u64,
    expected_generation: Option<u64>,
    last_ts_ns: i64,
    history_bytes: Option<&[u8]>,
    documents_bytes: Option<&[u8]>,
    registry_bytes: Option<&[u8]>,
    mcp_schemas_bytes: Option<&[u8]>,
) -> Result<(), BundleCommitError> {
    if let Some(expected) = expected_generation {
        let actual = read_meta_be8(log, META_POLICY_GENERATION)
            .map_err(BundleCommitError::Storage)?
            .map_or(0, u64::from_be_bytes);
        if actual != expected {
            return Err(BundleCommitError::GenerationConflict { expected, actual });
        }
    }
    let generation_bytes = generation.to_be_bytes();
    let last_ts_bytes = last_ts_ns.to_be_bytes();
    let mut writes = Vec::with_capacity(7);
    writes.push(Write::Meta {
        key: META_POLICY_SOURCE,
        value: source.as_bytes(),
    });
    writes.push(Write::Meta {
        key: META_POLICY_GENERATION,
        value: generation_bytes.as_slice(),
    });
    writes.push(Write::Meta {
        key: META_LAST_TS_NS,
        value: last_ts_bytes.as_slice(),
    });
    if let Some(history) = history_bytes {
        writes.push(Write::Meta {
            key: META_POLICY_HISTORY,
            value: history,
        });
    }
    if let Some(documents) = documents_bytes {
        writes.push(Write::Meta {
            key: META_POLICY_DOCUMENTS,
            value: documents,
        });
    }
    if let Some(registry) = registry_bytes {
        writes.push(Write::Meta {
            key: META_REGISTRY,
            value: registry,
        });
    }
    if let Some(mcp_schemas) = mcp_schemas_bytes {
        writes.push(Write::Meta {
            key: META_MCP_SCHEMAS,
            value: mcp_schemas,
        });
    }
    log.commit(&writes).map(|_| ()).map_err(|err| {
        BundleCommitError::Storage(format!("failed to commit policy metadata: {err}"))
    })
}

/// Derives the sibling audit `redb` path from the main PDP `db_path`.
pub(crate) fn audit_db_path_for(db_path: &Path) -> PathBuf {
    if db_path.file_name().and_then(|s| s.to_str()) == Some("dbox-pdp.redb") {
        db_path.with_file_name("dbox-audit.redb")
    } else {
        let stem = db_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("dbox");
        db_path.with_file_name(format!("{stem}-audit.redb"))
    }
}

fn read_redb_meta_u64(
    meta: &redb::Table<'_, &str, &[u8]>,
    key: &str,
) -> Result<Option<u64>, String> {
    let Some(val) = meta
        .get(key)
        .map_err(|err| format!("read audit meta `{key}`: {err}"))?
    else {
        return Ok(None);
    };
    let bytes = val.value();
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        format!(
            "corrupt audit meta `{key}`: expected 8 bytes, got {}",
            bytes.len()
        )
    })?;
    Ok(Some(u64::from_be_bytes(arr)))
}

fn read_redb_meta_i64(
    meta: &redb::Table<'_, &str, &[u8]>,
    key: &str,
) -> Result<Option<i64>, String> {
    let Some(val) = meta
        .get(key)
        .map_err(|err| format!("read audit meta `{key}`: {err}"))?
    else {
        return Ok(None);
    };
    let bytes = val.value();
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        format!(
            "corrupt audit meta `{key}`: expected 8 bytes, got {}",
            bytes.len()
        )
    })?;
    Ok(Some(i64::from_be_bytes(arr)))
}

#[derive(Deserialize)]
struct LegacyWrappedAuditRecord {
    record: DecisionAuditRecord,
}

fn decode_legacy_audit_record(offset: u64, bytes: &[u8]) -> Result<DecisionAuditRecord, String> {
    if let Ok(mut rec) = serde_json::from_slice::<DecisionAuditRecord>(bytes) {
        if rec.audit_id == 0 {
            rec.audit_id = offset.saturating_add(1);
        }
        return Ok(rec);
    }
    if let Ok(mut wrapped) = serde_json::from_slice::<LegacyWrappedAuditRecord>(bytes) {
        if wrapped.record.audit_id == 0 {
            wrapped.record.audit_id = offset.saturating_add(1);
        }
        return Ok(wrapped.record);
    }
    if let Ok(legacy_ev) = serde_json::from_slice::<PersistedEventRecord>(bytes) {
        if let Ok(mut rec) = serde_json::from_value::<DecisionAuditRecord>(legacy_ev.payload) {
            if rec.audit_id == 0 {
                rec.audit_id = offset.saturating_add(1);
            }
            if rec.ts_ns == 0 {
                rec.ts_ns = legacy_ev.ts_ns;
            }
            return Ok(rec);
        }
        return Err(format!(
            "legacy dogwood_log offset {offset} contains PersistedEventRecord without an authentic decision; refusing to fabricate audit decision"
        ));
    }
    Err(format!(
        "corrupt legacy audit record at dogwood_log offset {offset}: expected DecisionAuditRecord JSON"
    ))
}

struct AuditAppendReq {
    record: DecisionAuditRecord,
    broadcast_tx: Option<broadcast::Sender<Arc<DecisionAuditRecord>>>,
    reply: mpsc::SyncSender<Result<Arc<DecisionAuditRecord>, String>>,
}

enum AuditCmd {
    Append(Box<AuditAppendReq>),
    Prune {
        cutoff: i64,
        now_ns: i64,
        reply: mpsc::SyncSender<Result<usize, String>>,
    },
}

struct AuditShared {
    next_audit_id: AtomicU64,
    prune_watermark: AtomicU64,
    last_persisted_ts_ns: AtomicI64,
    last_prune_ts_ns: AtomicI64,
    prune_errors: AtomicU64,
    audit_commit_txns: AtomicU64,
    audit_committed_records: AtomicU64,
}

struct AuditWriterHandle {
    tx: Mutex<Option<mpsc::Sender<AuditCmd>>>,
    handle: Mutex<Option<JoinHandle<()>>>,
    closed: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for AuditWriterHandle {
    fn drop(&mut self) {
        drop(lock(&self.tx).take());
        if let Some(handle) = lock(&self.handle).take()
            && thread::current().id() != handle.thread().id()
        {
            let _ = handle.join();
        }
        let (mu, cvar) = &*self.closed;
        *lock(mu) = true;
        cvar.notify_all();
    }
}

struct AuditWriter {
    db: Arc<RedbDatabase>,
    shared: Arc<AuditShared>,
    max_batch: usize,
}

impl AuditWriter {
    fn run(self, rx: mpsc::Receiver<AuditCmd>) {
        let mut pending = None;
        while let Some(cmd) = pending.take().or_else(|| rx.recv().ok()) {
            match cmd {
                AuditCmd::Append(first) => {
                    let mut batch = Vec::with_capacity(self.max_batch.min(64));
                    batch.push(*first);
                    while batch.len() < self.max_batch {
                        match rx.try_recv() {
                            Ok(AuditCmd::Append(req)) => batch.push(*req),
                            Ok(other) => {
                                pending = Some(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    self.commit_append_batch(batch);
                }
                AuditCmd::Prune {
                    cutoff,
                    now_ns,
                    reply,
                } => {
                    let _ = reply.send(self.prune_all(cutoff, now_ns));
                }
            }
        }
    }

    fn commit_append_batch(&self, batch: Vec<AuditAppendReq>) {
        let mut cur_id = self.shared.next_audit_id.load(Ordering::Acquire).max(1);
        let mut cur_ts = self.shared.last_persisted_ts_ns.load(Ordering::Acquire);
        let mut prepared = Vec::with_capacity(batch.len());

        for mut req in batch {
            if req.record.ts_ns < cur_ts {
                req.record.ts_ns = cur_ts;
            }
            let persisted_ts = req.record.ts_ns;
            req.record.audit_id = cur_id;
            match serde_json::to_vec(&req.record) {
                Ok(bytes) => {
                    cur_id = cur_id.saturating_add(1);
                    cur_ts = persisted_ts;
                    prepared.push((req.record, bytes, req.broadcast_tx, req.reply));
                }
                Err(err) => {
                    let _ = req.reply.send(Err(format!("encode audit record: {err}")));
                }
            }
        }
        if prepared.is_empty() {
            return;
        }

        let commit_result: Result<(), String> = (|| {
            let mut txn = self
                .db
                .begin_write()
                .map_err(|err| format!("begin audit write txn: {err}"))?;
            txn.set_durability(RedbDurability::Immediate)
                .map_err(|err| format!("set audit write durability: {err}"))?;
            {
                let mut records = txn
                    .open_table(AUDIT_RECORDS_TABLE)
                    .map_err(|err| format!("open audit records table: {err}"))?;
                let mut ts_index = txn
                    .open_table(AUDIT_TS_INDEX_TABLE)
                    .map_err(|err| format!("open audit ts index table: {err}"))?;
                let mut meta = txn
                    .open_table(AUDIT_META_TABLE)
                    .map_err(|err| format!("open audit meta table: {err}"))?;
                for (record, bytes, _, _) in &prepared {
                    records
                        .insert(record.audit_id, bytes.as_slice())
                        .map_err(|err| format!("insert audit record: {err}"))?;
                    ts_index
                        .insert((record.ts_ns, record.audit_id), ())
                        .map_err(|err| format!("insert audit ts index: {err}"))?;
                }
                meta.insert(AUDIT_META_NEXT_ID, &cur_id.to_be_bytes()[..])
                    .map_err(|err| format!("update audit next_id: {err}"))?;
                meta.insert(AUDIT_META_LAST_TS_NS, &cur_ts.to_be_bytes()[..])
                    .map_err(|err| format!("update audit last_ts_ns: {err}"))?;
            }
            txn.commit()
                .map_err(|err| format!("commit audit record: {err}"))?;
            Ok(())
        })();

        match commit_result {
            Ok(()) => {
                let batch_len = prepared.len() as u64;
                self.shared.next_audit_id.store(cur_id, Ordering::Release);
                self.shared
                    .last_persisted_ts_ns
                    .store(cur_ts, Ordering::Release);
                self.shared
                    .audit_commit_txns
                    .fetch_add(1, Ordering::Release);
                self.shared
                    .audit_committed_records
                    .fetch_add(batch_len, Ordering::Release);
                for (record, _, broadcast_tx, reply) in prepared {
                    let arc = Arc::new(record);
                    if let Some(tx) = broadcast_tx {
                        let _ = tx.send(Arc::clone(&arc));
                    }
                    let _ = reply.send(Ok(arc));
                }
            }
            Err(err) => {
                for (_, _, _, reply) in prepared {
                    let _ = reply.send(Err(err.clone()));
                }
            }
        }
    }

    fn prune_all(&self, cutoff: i64, now_ns: i64) -> Result<usize, String> {
        let mut total_removed = 0usize;
        loop {
            match self.prune_one_batch(cutoff) {
                Ok((removed, done)) => {
                    total_removed += removed;
                    if done {
                        break;
                    }
                }
                Err(err) => {
                    self.shared.prune_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        self.shared
            .last_prune_ts_ns
            .store(now_ns, Ordering::Release);
        Ok(total_removed)
    }

    fn prune_one_batch(&self, cutoff: i64) -> Result<(usize, bool), String> {
        let mut txn = self
            .db
            .begin_write()
            .map_err(|err| format!("begin audit prune txn: {err}"))?;
        txn.set_durability(RedbDurability::Immediate)
            .map_err(|err| format!("set audit prune durability: {err}"))?;

        let watermark = self.shared.prune_watermark.load(Ordering::Acquire);
        let fallback_next_id = self.shared.next_audit_id.load(Ordering::Acquire).max(1);
        let (removed, new_watermark, done) = {
            let mut records = txn
                .open_table(AUDIT_RECORDS_TABLE)
                .map_err(|err| format!("open audit records table for prune: {err}"))?;
            let mut ts_index = txn
                .open_table(AUDIT_TS_INDEX_TABLE)
                .map_err(|err| format!("open audit ts index table for prune: {err}"))?;
            let mut meta = txn
                .open_table(AUDIT_META_TABLE)
                .map_err(|err| format!("open audit meta table for prune: {err}"))?;

            let mut to_delete: Vec<(i64, u64)> = Vec::with_capacity(AUDIT_PRUNE_BATCH.min(64));
            let mut exhausted = true;
            {
                let range = ts_index
                    .range(..(cutoff, 0u64))
                    .map_err(|err| format!("scan audit ts index for prune: {err}"))?;
                for item in range {
                    let (k, _) = item.map_err(|err| format!("read audit ts index entry: {err}"))?;
                    if to_delete.len() >= AUDIT_PRUNE_BATCH {
                        exhausted = false;
                        break;
                    }
                    to_delete.push(k.value());
                }
            }

            let removed = to_delete.len();
            for &(ts_ns, audit_id) in &to_delete {
                records
                    .remove(audit_id)
                    .map_err(|err| format!("delete expired audit record {audit_id}: {err}"))?;
                ts_index.remove((ts_ns, audit_id)).map_err(|err| {
                    format!("delete expired audit ts index ({ts_ns}, {audit_id}): {err}")
                })?;
            }
            let new_watermark = records
                .first()
                .map_err(|err| format!("read first live audit record after prune: {err}"))?
                .map_or(fallback_next_id, |(k, _)| k.value())
                .max(1);
            if new_watermark != watermark {
                meta.insert(AUDIT_META_PRUNE_WATERMARK, &new_watermark.to_be_bytes()[..])
                    .map_err(|err| format!("persist audit prune_watermark: {err}"))?;
            }
            let done = exhausted;
            (removed, new_watermark, done)
        };
        if removed == 0 && new_watermark == watermark {
            drop(txn);
            return Ok((0, true));
        }
        txn.commit()
            .map_err(|err| format!("commit audit prune txn: {err}"))?;
        if new_watermark != watermark {
            self.shared
                .prune_watermark
                .store(new_watermark, Ordering::Release);
        }
        Ok((removed, done))
    }
}

/// Independent durable decision audit store backed directly by `redb` (`dbox-audit.redb`),
/// isolated from main event retention pruning.
///
/// Uses a dedicated ordered group-commit writer thread (`Durability::Immediate`) for appends
/// and prunes, while `GET /v1/audit/decisions`, SSE backfill, and `GET /v1/agents` queries run
/// lock-free via `redb` native MVCC read transactions without holding 30-day history in RAM.
pub(crate) struct AuditStore {
    /// Declared before `writer` so the last `Arc<RedbDatabase>` drops inside
    /// `dbox-audit-writer` before `AuditWriterHandle::drop` returns from `join()`.
    db: Arc<RedbDatabase>,
    retention_ns: i64,
    shared: Arc<AuditShared>,
    prune_in_flight: AtomicBool,
    appends_since_prune: AtomicU64,
    fail_next_write: AtomicBool,
    #[cfg(test)]
    fail_next_prune: AtomicBool,
    writer: AuditWriterHandle,
}

impl AuditStore {
    /// Opens (or creates) an independent audit redb file alongside `db_path`, or an in-memory
    /// redb database when `db_path` is `None`.
    ///
    /// Automatically performs a one-shot fail-closed atomic merge migration whenever legacy
    /// `DurableLog` table `dogwood_log` exists (whether `dbox_audit_records` is empty or
    /// non-empty) and backfills `dbox_audit_ts_index` if absent or out of sync.
    #[cfg(test)]
    pub(crate) fn open(
        db_path: Option<&Path>,
        retention_ns: i64,
        now_ns: i64,
    ) -> Result<Self, String> {
        Self::open_with_max_batch(db_path, retention_ns, now_ns, AUDIT_MAX_COMMIT_BATCH)
    }

    /// Opens (or creates) an independent audit redb store with an explicit group-commit batch cap.
    pub(crate) fn open_with_max_batch(
        db_path: Option<&Path>,
        retention_ns: i64,
        now_ns: i64,
        max_batch: usize,
    ) -> Result<Self, String> {
        let db = match db_path {
            Some(path) => {
                let audit_path = audit_db_path_for(path);
                if let Some(parent) = audit_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|err| format!("create audit db parent dir: {err}"))?;
                }
                RedbDatabase::create(&audit_path)
                    .map_err(|err| format!("open audit redb: {err}"))?
            }
            None => RedbDatabase::builder()
                .create_with_backend(redb::backends::InMemoryBackend::new())
                .map_err(|err| format!("open ephemeral audit redb: {err}"))?,
        };

        let (next_audit_id, prune_watermark, last_persisted_ts_ns) = {
            let mut txn = db
                .begin_write()
                .map_err(|err| format!("begin audit init txn: {err}"))?;
            txn.set_durability(RedbDurability::Immediate)
                .map_err(|err| format!("set audit init durability: {err}"))?;

            let mut has_legacy_log = false;
            let mut has_legacy_meta = false;
            let mut has_ts_index = false;
            for handle in txn
                .list_tables()
                .map_err(|err| format!("list audit tables: {err}"))?
            {
                match handle.name() {
                    "dogwood_log" => has_legacy_log = true,
                    "dogwood_meta" => has_legacy_meta = true,
                    "dbox_audit_ts_index" => has_ts_index = true,
                    _ => {}
                }
            }

            let mut migrated_legacy = false;
            let (next_id, watermark, last_ts) = {
                let mut records = txn
                    .open_table(AUDIT_RECORDS_TABLE)
                    .map_err(|err| format!("open audit records table: {err}"))?;
                let mut ts_index = txn
                    .open_table(AUDIT_TS_INDEX_TABLE)
                    .map_err(|err| format!("open audit ts index table: {err}"))?;
                let mut meta = txn
                    .open_table(AUDIT_META_TABLE)
                    .map_err(|err| format!("open audit meta table: {err}"))?;

                let existing_count = records
                    .len()
                    .map_err(|err| format!("count audit records table: {err}"))?;
                let ts_index_count = ts_index
                    .len()
                    .map_err(|err| format!("count audit ts index table: {err}"))?;
                if (!has_ts_index || ts_index_count != existing_count) && existing_count > 0 {
                    let stale_keys: Vec<(i64, u64)> = ts_index
                        .iter()
                        .map_err(|err| format!("scan stale audit ts index: {err}"))?
                        .map(|entry| {
                            entry
                                .map(|(k, _)| k.value())
                                .map_err(|err| format!("read stale audit ts index entry: {err}"))
                        })
                        .collect::<Result<_, _>>()?;
                    for key in stale_keys {
                        ts_index
                            .remove(key)
                            .map_err(|err| format!("clear stale audit ts index entry: {err}"))?;
                    }
                    let backfill_keys: Vec<(i64, u64)> = records
                        .iter()
                        .map_err(|err| format!("scan audit records for ts index backfill: {err}"))?
                        .map(|entry| {
                            let (k, v) = entry.map_err(|err| {
                                format!("read audit record during ts index backfill: {err}")
                            })?;
                            let id = k.value();
                            let rec: DecisionAuditRecord =
                                serde_json::from_slice(v.value()).map_err(|err| {
                                    format!("corrupt audit record at id {id} during index backfill: {err}")
                                })?;
                            Ok((rec.ts_ns, id))
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    for key in backfill_keys {
                        ts_index
                            .insert(key, ())
                            .map_err(|err| format!("backfill audit ts index: {err}"))?;
                    }
                }

                let mut legacy_min_next_id = 1u64;
                if has_legacy_log {
                    if has_legacy_meta {
                        let legacy_meta = txn
                            .open_table(LEGACY_AUDIT_META_TABLE)
                            .map_err(|err| format!("open legacy dogwood_meta table: {err}"))?;
                        if let Some(next_off) =
                            read_redb_meta_u64(&legacy_meta, LEGACY_NEXT_OFFSET_KEY)?
                        {
                            legacy_min_next_id = next_off.saturating_add(1).max(1);
                        }
                    }

                    // Validate and decode EVERY legacy record before mutating new tables;
                    // any record without an authentic decision aborts the transaction fail-closed
                    // and leaves `dogwood_log` intact.
                    let legacy_rows: Vec<(u64, DecisionAuditRecord)> = {
                        let legacy = txn
                            .open_table(LEGACY_AUDIT_LOG_TABLE)
                            .map_err(|err| format!("open legacy dogwood_log table: {err}"))?;
                        let mut rows = Vec::new();
                        for entry in legacy
                            .iter()
                            .map_err(|err| format!("iterate legacy dogwood_log table: {err}"))?
                        {
                            let (k, v) = entry
                                .map_err(|err| format!("read legacy dogwood_log entry: {err}"))?;
                            let rec = decode_legacy_audit_record(k.value(), v.value())?;
                            rows.push((rec.audit_id, rec));
                        }
                        rows
                    };

                    let existing_last_plus_one = records
                        .last()
                        .map_err(|err| format!("read last audit record before migration: {err}"))?
                        .map_or(1, |(k, _)| k.value().saturating_add(1));
                    let existing_meta_next = read_redb_meta_u64(&meta, AUDIT_META_NEXT_ID)?
                        .filter(|&id| id >= 1)
                        .unwrap_or(1);
                    let max_legacy_plus_one = legacy_rows
                        .iter()
                        .map(|(id, _)| id.saturating_add(1))
                        .max()
                        .unwrap_or(1);
                    let mut conflict_next_id = existing_last_plus_one
                        .max(existing_meta_next)
                        .max(legacy_min_next_id)
                        .max(max_legacy_plus_one)
                        .max(1);

                    for (raw_id, mut rec) in legacy_rows {
                        let assigned_id = if raw_id >= 1 {
                            let existing_bytes = records
                                .get(raw_id)
                                .map_err(|err| format!("check migrated id {raw_id}: {err}"))?
                                .map(|v| v.value().to_vec());
                            match existing_bytes {
                                None => raw_id,
                                Some(bytes) => {
                                    let existing_rec: DecisionAuditRecord =
                                        serde_json::from_slice(&bytes).map_err(|err| {
                                            format!(
                                                "corrupt existing audit record at id {raw_id} during merge: {err}"
                                            )
                                        })?;
                                    rec.audit_id = raw_id;
                                    if existing_rec == rec {
                                        // Idempotent duplicate already present in new table.
                                        continue;
                                    }
                                    while records
                                        .get(conflict_next_id)
                                        .map_err(|err| {
                                            format!(
                                                "probe conflict audit id {conflict_next_id}: {err}"
                                            )
                                        })?
                                        .is_some()
                                    {
                                        conflict_next_id = conflict_next_id.saturating_add(1);
                                    }
                                    let allocated = conflict_next_id;
                                    conflict_next_id = conflict_next_id.saturating_add(1);
                                    allocated
                                }
                            }
                        } else {
                            while records
                                .get(conflict_next_id)
                                .map_err(|err| {
                                    format!("probe conflict audit id {conflict_next_id}: {err}")
                                })?
                                .is_some()
                            {
                                conflict_next_id = conflict_next_id.saturating_add(1);
                            }
                            let allocated = conflict_next_id;
                            conflict_next_id = conflict_next_id.saturating_add(1);
                            allocated
                        };
                        rec.audit_id = assigned_id;
                        let encoded = serde_json::to_vec(&rec)
                            .map_err(|err| format!("encode migrated audit record: {err}"))?;
                        records
                            .insert(assigned_id, encoded.as_slice())
                            .map_err(|err| format!("insert migrated audit record: {err}"))?;
                        ts_index
                            .insert((rec.ts_ns, assigned_id), ())
                            .map_err(|err| format!("index migrated audit record: {err}"))?;
                    }
                    legacy_min_next_id = legacy_min_next_id.max(conflict_next_id);
                    migrated_legacy = true;
                }

                let last_id_plus_one = records
                    .last()
                    .map_err(|err| format!("read last audit record: {err}"))?
                    .map_or(1, |(k, _)| k.value().saturating_add(1));
                let next_id = read_redb_meta_u64(&meta, AUDIT_META_NEXT_ID)?
                    .filter(|&id| id >= 1)
                    .unwrap_or(1)
                    .max(last_id_plus_one)
                    .max(legacy_min_next_id);

                let first_id = records
                    .first()
                    .map_err(|err| format!("read first audit record: {err}"))?
                    .map_or(next_id, |(k, _)| k.value());
                let watermark = if migrated_legacy {
                    first_id.max(1)
                } else {
                    read_redb_meta_u64(&meta, AUDIT_META_PRUNE_WATERMARK)?
                        .filter(|&w| w >= 1)
                        .map_or(first_id.max(1), |w| w.min(first_id).max(1))
                };

                let max_indexed_ts = ts_index
                    .last()
                    .map_err(|err| format!("read max indexed audit ts_ns: {err}"))?
                    .map_or(0, |(k, _)| k.value().0);
                let last_ts = read_redb_meta_i64(&meta, AUDIT_META_LAST_TS_NS)?
                    .unwrap_or(0)
                    .max(max_indexed_ts);

                meta.insert(AUDIT_META_NEXT_ID, &next_id.to_be_bytes()[..])
                    .map_err(|err| format!("persist audit next_id: {err}"))?;
                meta.insert(AUDIT_META_PRUNE_WATERMARK, &watermark.to_be_bytes()[..])
                    .map_err(|err| format!("persist audit prune_watermark: {err}"))?;
                meta.insert(AUDIT_META_LAST_TS_NS, &last_ts.to_be_bytes()[..])
                    .map_err(|err| format!("persist audit last_ts_ns: {err}"))?;
                (next_id, watermark, last_ts)
            };

            if migrated_legacy {
                let _ = txn
                    .delete_table(LEGACY_AUDIT_LOG_TABLE)
                    .map_err(|err| format!("delete legacy dogwood_log table: {err}"))?;
                if has_legacy_meta {
                    let _ = txn
                        .delete_table(LEGACY_AUDIT_META_TABLE)
                        .map_err(|err| format!("delete legacy dogwood_meta table: {err}"))?;
                }
            }

            txn.commit()
                .map_err(|err| format!("commit audit init txn: {err}"))?;
            (next_id, watermark, last_ts)
        };

        let db = Arc::new(db);
        let shared = Arc::new(AuditShared {
            next_audit_id: AtomicU64::new(next_audit_id),
            prune_watermark: AtomicU64::new(prune_watermark),
            last_persisted_ts_ns: AtomicI64::new(last_persisted_ts_ns),
            last_prune_ts_ns: AtomicI64::new(now_ns),
            prune_errors: AtomicU64::new(0),
            audit_commit_txns: AtomicU64::new(0),
            audit_committed_records: AtomicU64::new(0),
        });
        let (tx, rx) = mpsc::channel();
        let writer_state = AuditWriter {
            db: Arc::clone(&db),
            shared: Arc::clone(&shared),
            max_batch: max_batch.max(1),
        };
        let handle = thread::Builder::new()
            .name("dbox-audit-writer".into())
            .spawn(move || writer_state.run(rx))
            .map_err(|err| format!("spawn audit writer thread: {err}"))?;
        let writer = AuditWriterHandle {
            tx: Mutex::new(Some(tx)),
            handle: Mutex::new(Some(handle)),
            closed: Arc::new((Mutex::new(false), Condvar::new())),
        };
        let store = Self {
            db,
            retention_ns,
            shared,
            prune_in_flight: AtomicBool::new(false),
            appends_since_prune: AtomicU64::new(0),
            fail_next_write: AtomicBool::new(false),
            #[cfg(test)]
            fail_next_prune: AtomicBool::new(false),
            writer,
        };
        store.prune_expired_all(now_ns)?;
        Ok(store)
    }

    /// Returns a detached signal set once `AuditWriterHandle::drop` has joined `dbox-audit-writer`.
    pub(crate) fn closed_signal(&self) -> Arc<(Mutex<bool>, Condvar)> {
        Arc::clone(&self.writer.closed)
    }

    /// Returns `(audit_commit_txns, audit_committed_records)`.
    pub(crate) fn commit_metrics(&self) -> (u64, u64) {
        (
            self.shared.audit_commit_txns.load(Ordering::Acquire),
            self.shared.audit_committed_records.load(Ordering::Acquire),
        )
    }

    /// Injects a single write failure on the next [`Self::append`] call (for fail-closed testing).
    pub(crate) fn inject_next_write_failure(&self) {
        self.fail_next_write.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn inject_next_prune_failure(&self) {
        self.fail_next_prune.store(true, Ordering::Release);
    }

    /// Cumulative number of audit expiration pruning errors observed.
    pub(crate) fn prune_errors(&self) -> u64 {
        self.shared.prune_errors.load(Ordering::Relaxed)
    }

    /// Checks whether a throttled low-traffic audit prune should run at `now_ns`.
    ///
    /// Fast path is a single atomic load when fewer than `interval_ns` have elapsed since the
    /// previous prune. When the interval has elapsed, performs a lock-free MVCC check against the
    /// oldest record and only claims the in-flight prune token when expired records actually exist.
    pub(crate) fn try_claim_throttled_prune(&self, now_ns: i64, interval_ns: i64) -> bool {
        if self.retention_ns <= 0 {
            return false;
        }
        let last = self.shared.last_prune_ts_ns.load(Ordering::Acquire);
        if now_ns.saturating_sub(last) < interval_ns {
            return false;
        }
        let cutoff = now_ns.saturating_sub(self.retention_ns);
        match self.oldest_record_expired(cutoff) {
            Ok(false) => {
                self.shared
                    .last_prune_ts_ns
                    .store(now_ns, Ordering::Release);
                false
            }
            Ok(true) => self
                .prune_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            Err(err) => {
                self.shared.prune_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("dbox-server: throttled audit prune precheck failed: {err}");
                false
            }
        }
    }

    /// Releases the in-flight throttled prune token claimed by [`Self::try_claim_throttled_prune`].
    pub(crate) fn release_throttled_prune(&self) {
        self.prune_in_flight.store(false, Ordering::Release);
    }

    fn send_cmd<T>(
        &self,
        cmd: impl FnOnce(mpsc::SyncSender<Result<T, String>>) -> AuditCmd,
    ) -> Result<Result<T, String>, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let guard = lock(&self.writer.tx);
            guard
                .as_ref()
                .ok_or_else(|| "audit writer stopped".to_string())?
                .send(cmd(reply_tx))
                .map_err(|_| "audit writer stopped".to_string())?;
        }
        reply_rx
            .recv()
            .map_err(|_| "audit writer stopped".to_string())
    }

    /// Durably appends a decision audit record through the ordered group-commit writer with
    /// `Durability::Immediate`, assigning a monotonic `audit_id` and non-decreasing `ts_ns`.
    /// When `broadcast_tx` is provided, the writer broadcasts committed records in exact ascending
    /// `audit_id` order immediately after durable commit so SSE emission strictly matches disk.
    pub(crate) fn append(
        &self,
        record: DecisionAuditRecord,
        broadcast_tx: Option<&broadcast::Sender<Arc<DecisionAuditRecord>>>,
    ) -> Result<Arc<DecisionAuditRecord>, String> {
        if self.fail_next_write.load(Ordering::Relaxed)
            && self.fail_next_write.swap(false, Ordering::AcqRel)
        {
            return Err("injected audit persistence failure".to_string());
        }
        let arc = self.send_cmd(|reply| {
            AuditCmd::Append(Box::new(AuditAppendReq {
                record,
                broadcast_tx: broadcast_tx.cloned(),
                reply,
            }))
        })??;
        let persisted_ts = arc.ts_ns;

        if self.retention_ns > 0
            && self
                .appends_since_prune
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1)
                >= AUDIT_ONLINE_PRUNE_INTERVAL
        {
            self.appends_since_prune.store(0, Ordering::Relaxed);
            if let Err(err) = self.prune_expired_all(persisted_ts) {
                eprintln!("dbox-server: audit retention prune failed: {err}");
            }
        }
        Ok(arc)
    }

    /// Thoroughly removes all contiguous expired prefix records from disk across bounded write
    /// transactions on the audit writer thread, advancing and persisting `prune_watermark`.
    ///
    /// Performs a lock-free MVCC pre-check before submitting to the writer thread, and records any
    /// failure in [`Self::prune_errors`] without silently discarding errors.
    pub(crate) fn prune_expired_all(&self, now_ns: i64) -> Result<usize, String> {
        #[cfg(test)]
        if self.fail_next_prune.load(Ordering::Relaxed)
            && self.fail_next_prune.swap(false, Ordering::AcqRel)
        {
            self.shared.prune_errors.fetch_add(1, Ordering::Relaxed);
            return Err("injected audit prune failure".to_string());
        }
        if self.retention_ns <= 0 {
            return Ok(0);
        }
        let cutoff = now_ns.saturating_sub(self.retention_ns);

        // Lock-free MVCC pre-check: avoid waking the writer when the oldest record is still live.
        let needs_prune = match self.oldest_record_expired(cutoff) {
            Ok(v) => v,
            Err(err) => {
                self.shared.prune_errors.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };
        if !needs_prune {
            self.shared
                .last_prune_ts_ns
                .store(now_ns, Ordering::Release);
            return Ok(0);
        }

        match self.send_cmd(|reply| AuditCmd::Prune {
            cutoff,
            now_ns,
            reply,
        }) {
            Ok(res) => res,
            Err(err) => {
                self.shared.prune_errors.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    fn oldest_record_expired(&self, cutoff: i64) -> Result<bool, String> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| format!("begin audit read txn for prune check: {err}"))?;
        let ts_index = read_txn
            .open_table(AUDIT_TS_INDEX_TABLE)
            .map_err(|err| format!("open audit ts index table for prune check: {err}"))?;
        let Some((first_key, _)) = ts_index
            .first()
            .map_err(|err| format!("read earliest audit ts index entry: {err}"))?
        else {
            return Ok(false);
        };
        Ok(first_key.value().0 < cutoff)
    }

    /// Queries persisted decision audit records newest-first via lock-free MVCC `redb` read
    /// transactions, never blocking `/v1/decide` writes.
    pub(crate) fn query(
        &self,
        q: &AuditDecisionsQuery,
        now_ns: i64,
    ) -> Result<AuditDecisionsResponse, ApiError> {
        let decision_filter = match q.decision.as_deref() {
            None => None,
            Some("allow") => Some(DecisionKind::Allow),
            Some("deny") => Some(DecisionKind::Deny),
            Some(other) => {
                return Err(ApiError::new(
                    error_code::INVALID_QUERY,
                    format!("invalid decision filter `{other}`; expected `allow` or `deny`"),
                ));
            }
        };
        let limit = q.limit.unwrap_or(DEFAULT_AUDIT_LIMIT).min(MAX_AUDIT_LIMIT);
        let cutoff = if self.retention_ns > 0 {
            now_ns.saturating_sub(self.retention_ns)
        } else {
            i64::MIN
        };

        let read_txn = self.db.begin_read().map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("begin audit read txn: {err}"),
            )
        })?;
        let table = read_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("open audit records table: {err}"),
            )
        })?;
        let watermark = self.shared.prune_watermark.load(Ordering::Acquire);
        let iter = table.range(watermark..).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("scan audit records: {err}"),
            )
        })?;

        let mut total_matched = 0usize;
        let mut items = Vec::with_capacity(limit.min(64));
        let mut has_more = false;

        for entry in iter.rev() {
            let (k, v) = entry.map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("read audit record entry: {err}"),
                )
            })?;
            let key = k.value();
            let rec: DecisionAuditRecord = serde_json::from_slice(v.value()).map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("corrupt audit decision record at id {key}: {err}"),
                )
            })?;
            if rec.ts_ns < cutoff {
                continue;
            }
            if decision_filter.is_some_and(|d| rec.decision != d) {
                continue;
            }
            if q.group_id.as_deref().is_some_and(|g| rec.group_id != g) {
                continue;
            }
            if q.agent_id.as_deref().is_some_and(|a| rec.agent_id != a) {
                continue;
            }
            if q.action.as_deref().is_some_and(|a| rec.action != a) {
                continue;
            }
            if q.policy_id
                .as_deref()
                .is_some_and(|p| !rec.determining_policies.iter().any(|dp| dp == p))
            {
                continue;
            }
            if q.since_ts_ns.is_some_and(|since| rec.ts_ns < since) {
                continue;
            }
            if q.until_ts_ns.is_some_and(|until| rec.ts_ns > until) {
                continue;
            }
            total_matched += 1;

            if q.cursor.is_some_and(|cursor| rec.audit_id >= cursor) {
                continue;
            }
            if items.len() < limit {
                items.push(rec);
            } else {
                has_more = true;
            }
        }

        let next_cursor = if has_more {
            items.last().map(|rec| rec.audit_id)
        } else {
            None
        };

        Ok(AuditDecisionsResponse {
            items,
            next_cursor,
            total_matched,
        })
    }

    /// Looks up the latest persisted decision audit record matching `request_id`,
    /// optionally scoped to `enforced_workspace`.
    pub(crate) fn find_by_request_id(
        &self,
        request_id: &str,
        enforced_workspace: Option<&str>,
    ) -> Result<Option<DecisionAuditRecord>, ApiError> {
        let read_txn = self.db.begin_read().map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("begin audit lookup read txn: {err}"),
            )
        })?;
        let table = read_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("open audit records table for lookup: {err}"),
            )
        })?;
        let watermark = self.shared.prune_watermark.load(Ordering::Acquire);
        let iter = table.range(watermark..).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("scan audit records for lookup: {err}"),
            )
        })?;
        for entry in iter.rev() {
            let (k, v) = entry.map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("read audit record entry: {err}"),
                )
            })?;
            let key = k.value();
            let rec: DecisionAuditRecord = serde_json::from_slice(v.value()).map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("corrupt audit decision record at id {key}: {err}"),
                )
            })?;
            if rec.request_id == request_id
                && enforced_workspace.is_none_or(|ws| rec.group_id == ws)
            {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    /// Reads up to `max_records` persisted audit records strictly after `since_audit_id` in
    /// ascending `audit_id` order via lock-free MVCC B-tree range seek (used for SSE
    /// `Last-Event-ID` / `since_audit_id` resume). Returns `(records, truncated)`.
    pub(crate) fn read_since(
        &self,
        since_audit_id: u64,
        decision_filter: Option<DecisionKind>,
        group_id: Option<&str>,
        agent_id: Option<&str>,
        now_ns: i64,
        max_records: usize,
    ) -> Result<(Vec<DecisionAuditRecord>, bool), ApiError> {
        let cutoff = if self.retention_ns > 0 {
            now_ns.saturating_sub(self.retention_ns)
        } else {
            i64::MIN
        };
        let read_txn = self.db.begin_read().map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("begin audit backfill read txn: {err}"),
            )
        })?;
        let table = read_txn.open_table(AUDIT_RECORDS_TABLE).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("open audit records table for backfill: {err}"),
            )
        })?;
        let start_key = since_audit_id
            .saturating_add(1)
            .max(self.shared.prune_watermark.load(Ordering::Acquire));
        let range = table.range(start_key..).map_err(|err| {
            ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                format!("range audit records for backfill: {err}"),
            )
        })?;
        let mut out = Vec::new();
        let mut truncated = false;
        for entry in range {
            let (k, v) = entry.map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("read audit backfill entry: {err}"),
                )
            })?;
            let key = k.value();
            let rec: DecisionAuditRecord = serde_json::from_slice(v.value()).map_err(|err| {
                ApiError::new(
                    error_code::STORAGE_ERROR,
                    format!("corrupt audit decision record at id {key}: {err}"),
                )
            })?;
            if rec.ts_ns < cutoff {
                continue;
            }
            if decision_filter.is_some_and(|d| rec.decision != d) {
                continue;
            }
            if group_id.is_some_and(|g| rec.group_id != g) {
                continue;
            }
            if agent_id.is_some_and(|a| rec.agent_id != a) {
                continue;
            }
            if out.len() >= max_records {
                truncated = true;
                break;
            }
            out.push(rec);
        }
        Ok((out, truncated))
    }

    /// Returns total live audit records via lock-free MVCC read (O(1) when oldest indexed
    /// timestamp is live; otherwise subtracts expired count directly from `dbox_audit_ts_index`).
    pub(crate) fn len(&self, now_ns: i64) -> usize {
        let Ok(read_txn) = self.db.begin_read() else {
            return 0;
        };
        let Ok(table) = read_txn.open_table(AUDIT_RECORDS_TABLE) else {
            return 0;
        };
        let total = usize::try_from(table.len().unwrap_or(0)).unwrap_or(usize::MAX);
        if total == 0 || self.retention_ns <= 0 {
            return total;
        }
        let cutoff = now_ns.saturating_sub(self.retention_ns);
        let Ok(ts_index) = read_txn.open_table(AUDIT_TS_INDEX_TABLE) else {
            return total;
        };
        let Ok(Some((first_key, _))) = ts_index.first() else {
            return 0;
        };
        if first_key.value().0 >= cutoff {
            return total;
        }
        let Ok(expired_range) = ts_index.range(..(cutoff, 0u64)) else {
            return total;
        };
        let expired = expired_range.count();
        total.saturating_sub(expired)
    }

    /// Counts denied decisions per `(agent_id, group_id)` since `since_ts_ns` via lock-free MVCC
    /// time-index scan.
    pub(crate) fn deny_counts_since(&self, since_ts_ns: i64) -> HashMap<(String, String), usize> {
        let mut counts = HashMap::new();
        let Ok(read_txn) = self.db.begin_read() else {
            return counts;
        };
        let Ok(table) = read_txn.open_table(AUDIT_RECORDS_TABLE) else {
            return counts;
        };
        let Ok(ts_index) = read_txn.open_table(AUDIT_TS_INDEX_TABLE) else {
            return counts;
        };
        let Ok(range) = ts_index.range((since_ts_ns, 0u64)..) else {
            return counts;
        };
        for (k, _) in range.flatten() {
            let audit_id = k.value().1;
            let Ok(Some(val)) = table.get(audit_id) else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<DecisionAuditRecord>(val.value()) else {
                continue;
            };
            if rec.ts_ns >= since_ts_ns && rec.decision == DecisionKind::Deny {
                *counts.entry((rec.agent_id, rec.group_id)).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Scans only the recent audit tail (`ts_ns >= since_ts_ns`) via lock-free MVCC time-index
    /// read to seed passive agent discovery on startup without loading 30-day history into memory.
    pub(crate) fn recent_agent_observations(
        &self,
        since_ts_ns: i64,
    ) -> Vec<(String, String, i64, u64)> {
        let mut latest_by_agent: HashMap<(String, String), (i64, u64)> = HashMap::new();
        let Ok(read_txn) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = read_txn.open_table(AUDIT_RECORDS_TABLE) else {
            return Vec::new();
        };
        let Ok(ts_index) = read_txn.open_table(AUDIT_TS_INDEX_TABLE) else {
            return Vec::new();
        };
        let Ok(range) = ts_index.range((since_ts_ns, 0u64)..) else {
            return Vec::new();
        };
        for (k, _) in range.flatten() {
            let audit_id = k.value().1;
            let Ok(Some(val)) = table.get(audit_id) else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<DecisionAuditRecord>(val.value()) else {
                continue;
            };
            if rec.ts_ns >= since_ts_ns {
                latest_by_agent
                    .entry((rec.agent_id, rec.group_id))
                    .and_modify(|existing| {
                        if rec.ts_ns > existing.0 {
                            *existing = (rec.ts_ns, rec.generation);
                        }
                    })
                    .or_insert((rec.ts_ns, rec.generation));
            }
        }
        latest_by_agent
            .into_iter()
            .map(|((agent_id, group_id), (ts_ns, generation))| {
                (agent_id, group_id, ts_ns, generation)
            })
            .collect()
    }
}

fn persist_last_ts_ns(log: &DurableLog, last_ts_ns: i64) -> Result<(), String> {
    let last_ts_bytes = last_ts_ns.to_be_bytes();
    let writes = [Write::Meta {
        key: META_LAST_TS_NS,
        value: last_ts_bytes.as_slice(),
    }];
    log.commit(&writes)
        .map(|_| ())
        .map_err(|err| format!("failed to commit `{META_LAST_TS_NS}` metadata: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::load_box_schemas;
    use crate::test_helpers::{make_fs_read_event, make_shell_exec_event};
    use dbox_proto::KIND_REQUEST;
    use dogwood_language::ParsedPolicySet;

    fn engine(log: Arc<DurableLog>, config: RetentionConfig) -> GroupTemporalEngine {
        let recovered = recover_from_log(&log, 0, config).unwrap();
        let writer = Arc::new(BatchLog::start(log, &recovered, 256).unwrap());
        GroupTemporalEngine::with_replay(writer, Arc::default(), config).0
    }

    #[test]
    fn ready_appends_share_a_commit_and_pruning_stops_at_live_offsets() {
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let writer = LogWriter {
            log: log.clone(),
            live_offsets: VecDeque::new(),
            committed: None,
            high_water: 0,
            max_commit_batch: 256,
            metrics: Arc::default(),
        };
        let (tx, rx) = mpsc::channel();
        let (reply, replies) = mpsc::channel();
        for ts in [1, 5, 2] {
            tx.send(LogCmd::Append(ts, vec![0], reply.clone())).unwrap();
        }
        let (prune, result) = mpsc::channel();
        tx.send(LogCmd::Prune(4, 3, 10, true, prune)).unwrap();
        drop(tx);
        drop(reply);
        assert_eq!(writer.run(rx), 1);
        assert_eq!(
            replies.into_iter().map(Result::unwrap).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(result.recv().unwrap().unwrap(), 1);
        assert_eq!(log.base_offset(), 1);
        assert_eq!(
            read_meta_be8(&log, META_LAST_TS_NS).unwrap(),
            Some(5_i64.to_be_bytes())
        );
    }

    #[test]
    fn capacity_preserves_history_and_expiration_removes_dedupe_keys() {
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let mut engine = engine(
            log.clone(),
            RetentionConfig {
                retention_ns: 10,
                max_retained_events: 1,
                ..Default::default()
            },
        );
        let event = make_fs_read_event("a", "g", KIND_RESPONSE, "id", "~/file", 10);
        engine.try_observe(&event).unwrap();
        assert!(
            engine
                .try_observe(&make_shell_exec_event("a", "g", "next", 20))
                .is_err()
        );
        assert_eq!(log.next_offset(), 1);
        assert_eq!(lock(&engine.history).recorded(&event), Some((10, 0)));
        engine
            .try_observe(&make_shell_exec_event("a", "g", "next", 21))
            .unwrap();
        assert_eq!(lock(&engine.history).recorded(&event), None);
    }

    #[test]
    fn recovered_duplicate_outcomes_expire_individually() {
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let config = RetentionConfig::default();
        let mut engine = engine(log.clone(), config);
        let event = |ts| make_fs_read_event("a", "g", KIND_RESPONSE, "id", "~/file", ts);
        for ts in [10, 20] {
            engine.try_observe(&event(ts)).unwrap();
        }
        let mut history = GroupHistory::default();
        for entry in recover_from_log(&log, 20, config).unwrap().entries {
            history.push_back(entry);
        }
        assert_eq!(history.recorded(&event(30)), Some((10, 0)));
        history.prune_expired(11);
        assert_eq!(history.recorded(&event(30)), Some((20, 1)));
        history.prune_expired(21);
        assert!(history.record_dedupe.is_empty());
        assert_eq!(history.retained_bytes, 0);
    }

    #[test]
    fn corrupt_reservation_snapshot_fails_recovery_for_a_live_group() {
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let config = RetentionConfig::default();
        let mut engine = engine(log.clone(), config);
        engine
            .try_observe(&make_shell_exec_event("a", "g", "id", 10))
            .unwrap();
        engine
            .log
            .set_meta(reservation_key("g"), b"broken".to_vec())
            .unwrap();
        let err = recover_from_log(&log, 10, config).unwrap_err();
        assert!(err.contains("dbox.egress.in_flight.g"));
    }

    #[test]
    fn set_partition_keys_is_safe_after_prepare() {
        let schemas = load_box_schemas().expect("box schemas should load");
        let policy_src = r#"
permit (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/ok" }
};
"#;
        let lowered = ParsedPolicySet::parse(policy_src, &schemas.service)
            .expect("policy parses")
            .lower(&schemas.policy)
            .expect("policy lowers");
        let keys = lowered.partition_keys().to_vec();
        let leaves: Vec<_> = lowered.nonrelativized_temporal_fields().cloned().collect();
        let sigs: Vec<_> = lowered.event_signatures().collect();

        let log = Arc::new(DurableLog::ephemeral().expect("ephemeral log"));
        let mut engine = engine(log.clone(), RetentionConfig::default());

        engine.set_partition_keys(&keys);
        engine
            .prepare(&leaves, lowered.cedar_schema(), &sigs)
            .expect("first prepare succeeds");
        engine.set_partition_keys(&keys);
        engine.set_partition_keys(&[]);
        engine
            .prepare(&leaves, lowered.cedar_schema(), &sigs)
            .expect("second prepare succeeds");
    }

    #[test]
    fn recover_from_log_restores_meta_entries_and_high_water_clock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("pdp.redb");

        {
            let log = Arc::new(DurableLog::open(&db_path).expect("open durable log"));
            persist_policy_meta(&log, "policy-v1", 3, 50_000_000_000, None, None, None)
                .expect("persist policy meta");

            let mut engine = engine(log.clone(), RetentionConfig::default());

            let ev1 = make_fs_read_event(
                "agent-a",
                "default",
                KIND_REQUEST,
                "req-1",
                "~/old",
                10_000_000_000,
            );
            let ev2 = make_fs_read_event(
                "agent-b",
                "default",
                KIND_REQUEST,
                "req-2",
                "~/new",
                90_000_000_000,
            );
            engine.try_observe(&ev1).expect("observe ev1");
            engine.try_observe(&ev2).expect("observe ev2");
        }

        let reopened = DurableLog::open(&db_path).expect("reopen durable log");
        let short_retention = RetentionConfig {
            retention_ns: 30_000_000_000,
            ..RetentionConfig::default()
        };
        let recovered = recover_from_log(&reopened, 100_000_000_000, short_retention)
            .expect("recover succeeds");
        assert_eq!(recovered.policy_source.as_deref(), Some("policy-v1"));
        assert_eq!(recovered.policy_generation, 3);
        assert_eq!(recovered.max_ts_ns, 90_000_000_000);
        assert_eq!(recovered.skipped_records, 1);
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].offset, 1);
        assert_eq!(recovered.entries[0].ts_ns, 90_000_000_000);

        let all_expired = recover_from_log(&reopened, 500_000_000_000, short_retention)
            .expect("recover with all expired succeeds");
        assert!(all_expired.entries.is_empty());
        assert_eq!(all_expired.max_ts_ns, 90_000_000_000);
        assert_eq!(all_expired.skipped_records, 2);

        reopened
            .append(b"corrupt-json")
            .expect("append corrupt bytes");
        assert!(recover_from_log(&reopened, 100_000_000_000, short_retention).is_err());
    }

    #[test]
    fn recover_from_log_ignores_max_retained_events_and_bytes() {
        let log = Arc::new(DurableLog::ephemeral().expect("ephemeral log"));
        let mut engine = engine(log.clone(), RetentionConfig::default());

        for i in 0..6u64 {
            let ev = make_fs_read_event(
                "agent-a",
                "default",
                KIND_REQUEST,
                &format!("req-{i}"),
                "~/proj/file",
                ((i + 1) * 1_000) as i64,
            );
            engine.try_observe(&ev).expect("observe succeeds");
        }

        let by_count = recover_from_log(
            &log,
            10_000,
            RetentionConfig {
                retention_ns: 60 * NANOS_PER_SEC,
                max_retained_events: 3,
                ..RetentionConfig::default()
            },
        )
        .expect("recover with max_retained_events");
        let offsets: Vec<u64> = by_count.entries.iter().map(|e| e.offset).collect();
        assert_eq!(offsets, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(by_count.skipped_records, 0);
        assert_eq!(by_count.max_ts_ns, 6_000);

        let entry_bytes = by_count.entries[0].approx_bytes;
        assert!(entry_bytes > 0);
        let byte_budget = entry_bytes * 2;
        let by_bytes = recover_from_log(
            &log,
            10_000,
            RetentionConfig {
                retention_ns: 60 * NANOS_PER_SEC,
                max_retained_events: 100,
                max_retained_bytes: byte_budget,
                ..RetentionConfig::default()
            },
        )
        .expect("recover with max_retained_bytes");
        let byte_offsets: Vec<u64> = by_bytes.entries.iter().map(|e| e.offset).collect();
        assert_eq!(byte_offsets, offsets);
        assert_eq!(by_bytes.skipped_records, 0);
        let total_bytes: usize = by_bytes.entries.iter().map(|e| e.approx_bytes).sum();
        assert!(total_bytes > byte_budget);
    }

    #[test]
    fn gradual_pruning_persists_high_water_and_drains_across_batches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("prune.redb");
        let config = RetentionConfig {
            retention_ns: 4_000,
            max_retained_events: 5,
            prune_batch: 16,
            ..RetentionConfig::default()
        };

        {
            let log = Arc::new(DurableLog::open(&db_path).expect("open durable log"));
            let mut engine = engine(log.clone(), config);

            for i in 0..69u64 {
                let ts_ns = ((i + 1) * 1_000) as i64;
                let ev = make_fs_read_event(
                    "agent-a",
                    "default",
                    KIND_REQUEST,
                    &format!("req-{i}"),
                    "~/file",
                    ts_ns,
                );
                engine.try_observe(&ev).expect("observe succeeds");
            }
            assert_eq!(lock(&engine.history).retained.len(), 5);
            assert_eq!(log.base_offset(), 16);

            // Below threshold again (`79 - 16 = 63 < 64`): must not prune or rewrite meta per write.
            for i in 69..84u64 {
                let ts_ns = ((i + 1) * 1_000) as i64;
                let ev = make_fs_read_event(
                    "agent-a",
                    "default",
                    KIND_REQUEST,
                    &format!("req-{i}"),
                    "~/file",
                    ts_ns,
                );
                engine.try_observe(&ev).expect("observe succeeds");
            }
            assert_eq!(log.base_offset(), 16);
            assert_eq!(
                read_meta_be8(&log, META_LAST_TS_NS)
                    .expect("read meta")
                    .map(i64::from_be_bytes),
                Some(69_000)
            );

            // Offset 84 pushes `below = 80` (`80 - 16 = 64`): triggers next bounded prune batch.
            let trigger = make_fs_read_event(
                "agent-a",
                "default",
                KIND_REQUEST,
                "req-84",
                "~/file",
                85_000,
            );
            engine.try_observe(&trigger).expect("observe trigger");
            assert_eq!(log.base_offset(), 32);

            let extra = make_fs_read_event(
                "agent-a",
                "default",
                KIND_REQUEST,
                "req-85",
                "~/file",
                86_000,
            );
            engine.try_observe(&extra).expect("observe extra succeeds");
            assert_eq!(log.base_offset(), 32);
        }

        let reopened = DurableLog::open(&db_path).expect("reopen durable log");
        assert_eq!(
            read_meta_be8(&reopened, META_LAST_TS_NS)
                .expect("read meta")
                .map(i64::from_be_bytes),
            Some(85_000)
        );

        let tight = RetentionConfig {
            retention_ns: 100,
            ..RetentionConfig::default()
        };
        let recovered = recover_from_log(&reopened, 1_000_000, tight).expect("recover succeeds");
        assert!(recovered.entries.is_empty());
        assert_eq!(recovered.max_ts_ns, 86_000);
        assert_eq!(recovered.skipped_records, 54);

        reopened
            .prune_below(reopened.next_offset(), 64)
            .expect("prune remaining records");
        let empty_log_recovered =
            recover_from_log(&reopened, 1_000_000, tight).expect("recover empty log succeeds");
        assert!(empty_log_recovered.entries.is_empty());
        assert_eq!(empty_log_recovered.max_ts_ns, 85_000);
    }

    #[test]
    fn set_meta_batch_append_with_meta_and_admitted_deletes_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("atomic_batch.redb");
        let config = RetentionConfig {
            retention_ns: 1_000,
            ..RetentionConfig::default()
        };

        {
            let log = Arc::new(DurableLog::open(&db_path).expect("open durable log"));
            let recovered = recover_from_log(&log, 0, config).expect("recover empty");
            let batch = BatchLog::start(log.clone(), &recovered, 16).expect("start batch");

            // 1. set_meta_batch commits multiple keys atomically in one transaction.
            batch
                .set_meta_batch(vec![
                    ("k.a".to_string(), b"val-a".to_vec()),
                    ("k.b".to_string(), b"val-b".to_vec()),
                ])
                .expect("set_meta_batch succeeds");
            assert_eq!(log.get_meta("k.a").unwrap().as_deref(), Some(&b"val-a"[..]));
            assert_eq!(log.get_meta("k.b").unwrap().as_deref(), Some(&b"val-b"[..]));

            // 2. Fault injection and invalid reserved key roll back the entire batch atomically.
            batch.fail_next_meta.store(true, Ordering::Relaxed);
            assert!(
                batch
                    .set_meta_batch(vec![
                        ("k.a".to_string(), b"mut-a".to_vec()),
                        ("k.c".to_string(), b"mut-c".to_vec()),
                    ])
                    .is_err()
            );
            assert_eq!(log.get_meta("k.a").unwrap().as_deref(), Some(&b"val-a"[..]));
            assert_eq!(log.get_meta("k.c").unwrap(), None);

            batch.fail_meta_on_nth.store(2, Ordering::Relaxed);
            batch
                .set_meta_batch(vec![("k.first".to_string(), b"ok".to_vec())])
                .expect("1st batch succeeds");
            assert!(
                batch
                    .set_meta_batch(vec![("k.second".to_string(), b"fail".to_vec())])
                    .is_err()
            );
            assert_eq!(log.get_meta("k.second").unwrap(), None);

            // Reserved key inside batch forces DurableLog::commit rollback with zero partial write.
            assert!(
                batch
                    .set_meta_batch(vec![
                        ("k.a".to_string(), b"partial".to_vec()),
                        ("snapshot".to_string(), b"forbidden".to_vec()),
                    ])
                    .is_err()
            );
            assert_eq!(log.get_meta("k.a").unwrap().as_deref(), Some(&b"val-a"[..]));

            // 3. append_with_meta commits event + multiple metadata keys atomically.
            let ev1 = make_fs_read_event("agent-a", "g1", KIND_RESPONSE, "r1", "~/a", 100);
            let entry = batch
                .append_with_meta(
                    ev1,
                    vec![
                        (
                            META_ADMITTED_DELETES.to_string(),
                            b"{\"v\":1,\"permits\":[]}".to_vec(),
                        ),
                        ("k.tx".to_string(), b"tx1".to_vec()),
                    ],
                )
                .expect("append_with_meta succeeds");
            assert_eq!(entry.offset, 0);
            assert_eq!(entry.ts_ns, 100);
            assert_eq!(log.next_offset(), 1);
            assert_eq!(log.get_meta("k.tx").unwrap().as_deref(), Some(&b"tx1"[..]));

            // 4. Failure on append_with_meta (meta fault, append fault, or reserved key) leaves
            // BOTH the log offset and metadata untouched.
            batch.fail_next_meta.store(true, Ordering::Relaxed);
            let ev2 = make_fs_read_event("agent-a", "g1", KIND_RESPONSE, "r2", "~/b", 200);
            assert!(
                batch
                    .append_with_meta(ev2.clone(), vec![("k.tx".to_string(), b"tx2".to_vec())])
                    .is_err()
            );
            assert_eq!(log.next_offset(), 1);
            assert_eq!(log.get_meta("k.tx").unwrap().as_deref(), Some(&b"tx1"[..]));

            batch.fail_next_append.store(true, Ordering::Relaxed);
            assert!(
                batch
                    .append_with_meta(ev2.clone(), vec![("k.tx".to_string(), b"tx3".to_vec())])
                    .is_err()
            );
            assert_eq!(log.next_offset(), 1);
            assert_eq!(log.get_meta("k.tx").unwrap().as_deref(), Some(&b"tx1"[..]));

            assert!(
                batch
                    .append_with_meta(
                        ev2,
                        vec![
                            ("k.tx".to_string(), b"tx4".to_vec()),
                            ("next_offset".to_string(), b"bad".to_vec()),
                        ],
                    )
                    .is_err()
            );
            assert_eq!(log.next_offset(), 1);
            assert_eq!(log.get_meta("k.tx").unwrap().as_deref(), Some(&b"tx1"[..]));
        }

        // 5. Recovery restores META_ADMITTED_DELETES even after event log entries expire.
        let reopened = DurableLog::open(&db_path).expect("reopen");
        let recovered = recover_from_log(&reopened, 100_000, config).expect("recover");
        assert!(recovered.entries.is_empty());
        assert_eq!(
            recovered.admitted_deletes.as_deref(),
            Some(&b"{\"v\":1,\"permits\":[]}"[..])
        );
    }

    #[test]
    fn scan_redb_meta_prefix_detects_out_of_range_and_malformed_buckets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_multi = dir.path().join("multi.redb");
        {
            let log = DurableLog::open(&db_multi).expect("open multi");
            // Populate enough metadata keys to split redb `dogwood_meta` across branch + leaf pages.
            let mut pad_entries: Vec<(String, Vec<u8>)> = (0..220)
                .map(|i| (format!("z.pad.{i:03}"), vec![b'x'; 64]))
                .collect();
            pad_entries.push(("a.before".to_string(), b"before".to_vec()));
            pad_entries.push(("dbox.taint.bucket.00".to_string(), b"b00".to_vec()));
            pad_entries.push(("dbox.taint.bucket.63".to_string(), b"b63".to_vec()));
            let writes: Vec<Write<'_>> = pad_entries
                .iter()
                .map(|(k, v)| Write::Meta {
                    key: k.as_str(),
                    value: v.as_slice(),
                })
                .collect();
            log.commit(&writes).expect("commit pad + valid buckets");

            let scanned =
                scan_redb_meta_keys_with_prefix(&db_multi, crate::taint::META_TAINT_BUCKET_PREFIX)
                    .expect("scan prefix");
            assert_eq!(
                scanned,
                vec![
                    "dbox.taint.bucket.00".to_string(),
                    "dbox.taint.bucket.63".to_string(),
                ]
            );
            let recovered =
                recover_from_log_at(&log, Some(&db_multi), 0, RetentionConfig::default())
                    .expect("recover valid buckets");
            assert_eq!(recovered.taint_state.buckets.len(), 2);
            assert_eq!(recovered.taint_state.buckets[0].0, 0);
            assert_eq!(recovered.taint_state.buckets[1].0, 63);
        }

        for bad_key in [
            "dbox.taint.bucket.64",
            "dbox.taint.bucket.bad",
            "dbox.taint.bucket.0",
            "dbox.taint.bucket.001",
        ] {
            let db_bad = dir.path().join(format!("{bad_key}.redb"));
            let log = DurableLog::open(&db_bad).expect("open bad db");
            log.commit(&[Write::Meta {
                key: bad_key,
                value: b"{}",
            }])
            .expect("commit bad key");
            let err = recover_from_log_at(&log, Some(&db_bad), 0, RetentionConfig::default())
                .expect_err("invalid bucket key must fail closed");
            assert!(
                err.contains(bad_key),
                "expected error naming `{bad_key}`, got: {err}"
            );
        }
    }

    #[test]
    fn audit_store_mvcc_prunes_all_expired_batches_tracks_errors_and_reads_since() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let retention_ns = 10 * NANOS_PER_SEC;
        let store = AuditStore::open(Some(&db_path), retention_ns, 0).expect("open audit store");

        let make_rec = |i: usize, ts_ns: i64| DecisionAuditRecord {
            audit_id: 0,
            ts_ns,
            request_id: format!("req-{i}"),
            group_id: "g1".to_string(),
            agent_id: "agent-a".to_string(),
            action: "fs:read".to_string(),
            input: serde_json::json!({ "i": i }),
            decision: if i.is_multiple_of(2) {
                DecisionKind::Deny
            } else {
                DecisionKind::Allow
            },
            determining_policies: vec!["p1".to_string()],
            errors: Vec::new(),
            generation: 1,
            policy_hash: "hash".to_string(),
            model_hash: String::new(),
            delegation: None,
            taints: None,
            roles: Vec::new(),
            resource_tags: Vec::new(),
        };

        // Insert 620 expired records (> AUDIT_PRUNE_BATCH=512) at ts=1s, plus 5 live records at ts=100s.
        for i in 0..620 {
            store
                .append(make_rec(i, NANOS_PER_SEC + i as i64), None)
                .expect("append expired");
        }
        for i in 0..5 {
            store
                .append(make_rec(1000 + i, 100 * NANOS_PER_SEC + i as i64), None)
                .expect("append live");
        }

        // Injected prune error increments prune_errors counter instead of silently discarding.
        store.inject_next_prune_failure();
        assert!(store.prune_expired_all(100 * NANOS_PER_SEC).is_err());
        assert_eq!(store.prune_errors(), 1);

        // Thorough batched pruning removes ALL 620 expired records from disk in multiple batches.
        let removed = store
            .prune_expired_all(100 * NANOS_PER_SEC)
            .expect("prune all expired");
        assert_eq!(removed, 620);
        assert_eq!(store.len(100 * NANOS_PER_SEC), 5);

        // Verify disk table itself contains only 5 records after reopening.
        drop(store);
        let reopened =
            AuditStore::open(Some(&db_path), retention_ns, 100 * NANOS_PER_SEC).expect("reopen");
        assert_eq!(reopened.len(100 * NANOS_PER_SEC), 5);

        // Verify read_since seeks directly in ascending order and reports truncation.
        let (since, truncated) = reopened
            .read_since(622, None, Some("g1"), None, 100 * NANOS_PER_SEC, 16)
            .expect("read_since");
        let ids: Vec<u64> = since.iter().map(|r| r.audit_id).collect();
        assert_eq!(ids, vec![623, 624, 625]);
        assert!(!truncated);

        let (capped, truncated) = reopened
            .read_since(622, None, Some("g1"), None, 100 * NANOS_PER_SEC, 2)
            .expect("read_since capped");
        let capped_ids: Vec<u64> = capped.iter().map(|r| r.audit_id).collect();
        assert_eq!(capped_ids, vec![623, 624]);
        assert!(truncated);
    }

    #[test]
    fn audit_store_migrates_legacy_dogwood_log_preserving_ids_and_advancing_sequence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let audit_path = audit_db_path_for(&db_path);
        let now_ns = 1_000 * NANOS_PER_SEC;
        let retention_ns = 30 * 86_400 * NANOS_PER_SEC;

        // Build a legacy dbox-audit.redb using DurableLog (table `dogwood_log` + `dogwood_meta`).
        {
            let legacy_log = DurableLog::open(&audit_path).expect("open legacy DurableLog");
            let rec10 = DecisionAuditRecord {
                audit_id: 10,
                ts_ns: now_ns - 30 * NANOS_PER_SEC,
                request_id: "legacy-req-10".to_string(),
                group_id: "team-legacy".to_string(),
                agent_id: "agent-legacy".to_string(),
                action: "shell:exec".to_string(),
                input: serde_json::json!({"command": "id"}),
                decision: DecisionKind::Deny,
                determining_policies: vec!["forbid_shell".to_string()],
                errors: Vec::new(),
                generation: 2,
                policy_hash: "h-legacy".to_string(),
                model_hash: String::new(),
                delegation: None,
                taints: None,
                roles: Vec::new(),
                resource_tags: Vec::new(),
            };
            let rec25 = DecisionAuditRecord {
                audit_id: 25,
                ts_ns: now_ns - 20 * NANOS_PER_SEC,
                request_id: "legacy-req-25".to_string(),
                group_id: "team-legacy".to_string(),
                agent_id: "agent-legacy".to_string(),
                action: "fs:read".to_string(),
                input: serde_json::json!({"path": "~/a.txt"}),
                decision: DecisionKind::Allow,
                determining_policies: vec!["allow_fs".to_string()],
                errors: Vec::new(),
                generation: 2,
                policy_hash: "h-legacy".to_string(),
                model_hash: String::new(),
                delegation: None,
                taints: None,
                roles: Vec::new(),
                resource_tags: Vec::new(),
            };
            let wrapped_rec15 = serde_json::json!({
                "record": DecisionAuditRecord {
                    audit_id: 15,
                    ts_ns: now_ns - 10 * NANOS_PER_SEC,
                    request_id: "legacy-wrapped-15".to_string(),
                    group_id: "team-legacy".to_string(),
                    agent_id: "agent-ev".to_string(),
                    action: "fs:read".to_string(),
                    input: serde_json::json!({"path": "~/b.txt"}),
                    decision: DecisionKind::Deny,
                    determining_policies: vec!["forbid_secret".to_string()],
                    errors: Vec::new(),
                    generation: 2,
                    policy_hash: "h-legacy".to_string(),
                    model_hash: String::new(),
                    delegation: None,
                    taints: None,
                    roles: Vec::new(),
                    resource_tags: Vec::new(),
                }
            });

            legacy_log
                .append(&serde_json::to_vec(&rec10).unwrap())
                .expect("append legacy rec10");
            legacy_log
                .append(&serde_json::to_vec(&rec25).unwrap())
                .expect("append legacy rec25");
            legacy_log
                .append(&serde_json::to_vec(&wrapped_rec15).unwrap())
                .expect("append legacy wrapped rec15");
        }

        // Open with new AuditStore -> one-shot atomic migration from `dogwood_log`.
        let store =
            AuditStore::open(Some(&db_path), retention_ns, now_ns).expect("migrate legacy audit");

        let resp = store
            .query(&AuditDecisionsQuery::default(), now_ns)
            .expect("query migrated records");
        assert_eq!(resp.total_matched, 3);
        let mut by_req: HashMap<String, u64> = resp
            .items
            .iter()
            .map(|r| (r.request_id.clone(), r.audit_id))
            .collect();
        assert_eq!(by_req.remove("legacy-req-10"), Some(10));
        assert_eq!(by_req.remove("legacy-req-25"), Some(25));
        assert_eq!(by_req.remove("legacy-wrapped-15"), Some(15));

        // New appends receive strictly increasing IDs past the migrated maximum (25 -> 26, 27).
        let next1 = store
            .append(
                DecisionAuditRecord {
                    audit_id: 0,
                    ts_ns: now_ns,
                    request_id: "post-migrate-1".to_string(),
                    group_id: "team-legacy".to_string(),
                    agent_id: "agent-new".to_string(),
                    action: "fs:read".to_string(),
                    input: serde_json::json!({}),
                    decision: DecisionKind::Allow,
                    determining_policies: Vec::new(),
                    errors: Vec::new(),
                    generation: 3,
                    policy_hash: "h-new".to_string(),
                    model_hash: String::new(),
                    delegation: None,
                    taints: None,
                    roles: Vec::new(),
                    resource_tags: Vec::new(),
                },
                None,
            )
            .expect("append post-migrate-1");
        let next2 = store
            .append(
                DecisionAuditRecord {
                    audit_id: 0,
                    ts_ns: now_ns + 1,
                    request_id: "post-migrate-2".to_string(),
                    group_id: "team-legacy".to_string(),
                    agent_id: "agent-new".to_string(),
                    action: "fs:read".to_string(),
                    input: serde_json::json!({}),
                    decision: DecisionKind::Allow,
                    determining_policies: Vec::new(),
                    errors: Vec::new(),
                    generation: 3,
                    policy_hash: "h-new".to_string(),
                    model_hash: String::new(),
                    delegation: None,
                    taints: None,
                    roles: Vec::new(),
                    resource_tags: Vec::new(),
                },
                None,
            )
            .expect("append post-migrate-2");
        assert_eq!(next1.audit_id, 26);
        assert_eq!(next2.audit_id, 27);

        // Verify legacy `dogwood_log` table was removed and reopen is idempotent.
        drop(store);
        {
            let raw_db = RedbDatabase::open(&audit_path).expect("reopen raw redb");
            let read_txn = raw_db.begin_read().expect("begin read");
            let table_names: Vec<String> = read_txn
                .list_tables()
                .expect("list tables")
                .map(|t| t.name().to_string())
                .collect();
            assert!(
                !table_names.iter().any(|n| n == "dogwood_log"),
                "legacy dogwood_log table must be deleted after migration: {table_names:?}"
            );
            assert!(table_names.iter().any(|n| n == "dbox_audit_records"));
        }

        let reopened = AuditStore::open(Some(&db_path), retention_ns, now_ns + 5 * NANOS_PER_SEC)
            .expect("idempotent reopen");
        assert_eq!(reopened.len(now_ns + 5 * NANOS_PER_SEC), 5);
    }

    #[test]
    fn audit_store_enforces_monotonic_ts_and_throttled_low_traffic_prune() {
        let retention_ns = 50 * NANOS_PER_SEC;
        let open_ts = 200 * NANOS_PER_SEC;
        let store = AuditStore::open(None, retention_ns, open_ts).expect("open memory audit");

        let make_rec = |req: &str, ts_ns: i64| DecisionAuditRecord {
            audit_id: 0,
            ts_ns,
            request_id: req.to_string(),
            group_id: "g-mono".to_string(),
            agent_id: "a-mono".to_string(),
            action: "fs:read".to_string(),
            input: serde_json::json!({}),
            decision: DecisionKind::Allow,
            determining_policies: Vec::new(),
            errors: Vec::new(),
            generation: 1,
            policy_hash: "h".to_string(),
            model_hash: String::new(),
            delegation: None,
            taints: None,
            roles: Vec::new(),
            resource_tags: Vec::new(),
        };

        // Append high timestamp followed by out-of-order lower timestamps.
        let r1 = store
            .append(make_rec("r1", 200 * NANOS_PER_SEC), None)
            .expect("r1");
        let r2 = store
            .append(make_rec("r2", 50 * NANOS_PER_SEC), None)
            .expect("r2");
        let r3 = store
            .append(make_rec("r3", 120 * NANOS_PER_SEC), None)
            .expect("r3");
        assert_eq!(r1.ts_ns, 200 * NANOS_PER_SEC);
        assert_eq!(r2.ts_ns, 200 * NANOS_PER_SEC);
        assert_eq!(r3.ts_ns, 200 * NANOS_PER_SEC);

        // Before throttle interval (60s from open_ts=200s -> 255s), throttled prune does not fire.
        assert!(
            !store.try_claim_throttled_prune(255 * NANOS_PER_SEC, AUDIT_HEALTH_PRUNE_INTERVAL_NS)
        );

        // After throttle interval (261s >= 200s + 60s) and past retention (200s < 261s - 50s),
        // throttled prune claims once and thoroughly clears all 3 records with zero residue.
        assert!(
            store.try_claim_throttled_prune(261 * NANOS_PER_SEC, AUDIT_HEALTH_PRUNE_INTERVAL_NS)
        );
        // Re-entrant claim while in-flight is rejected.
        assert!(
            !store.try_claim_throttled_prune(262 * NANOS_PER_SEC, AUDIT_HEALTH_PRUNE_INTERVAL_NS)
        );
        let removed = store
            .prune_expired_all(261 * NANOS_PER_SEC)
            .expect("throttled prune");
        store.release_throttled_prune();
        assert_eq!(removed, 3);
        assert_eq!(store.len(261 * NANOS_PER_SEC), 0);

        // Subsequent check within next 60s window is throttled again.
        assert!(
            !store.try_claim_throttled_prune(270 * NANOS_PER_SEC, AUDIT_HEALTH_PRUNE_INTERVAL_NS)
        );
    }

    #[test]
    fn audit_store_merges_coexisting_legacy_and_new_tables_without_overwrite_or_loss() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let audit_path = audit_db_path_for(&db_path);
        let now_ns = 1_000 * NANOS_PER_SEC;
        let retention_ns = 30 * 86_400 * NANOS_PER_SEC;

        let make_rec =
            |audit_id: u64, req: &str, ts_ns: i64, decision: DecisionKind| DecisionAuditRecord {
                audit_id,
                ts_ns,
                request_id: req.to_string(),
                group_id: "team-merge".to_string(),
                agent_id: "agent-merge".to_string(),
                action: "fs:read".to_string(),
                input: serde_json::json!({"req": req}),
                decision,
                determining_policies: vec!["p1".to_string()],
                errors: Vec::new(),
                generation: 1,
                policy_hash: "h-merge".to_string(),
                model_hash: String::new(),
                delegation: None,
                taints: None,
                roles: Vec::new(),
                resource_tags: Vec::new(),
            };

        let same_rec_10 = make_rec(
            10,
            "shared-identical-10",
            now_ns - 40 * NANOS_PER_SEC,
            DecisionKind::Deny,
        );
        let new_rec_20 = make_rec(
            20,
            "new-record-20",
            now_ns - 15 * NANOS_PER_SEC,
            DecisionKind::Allow,
        );
        let legacy_unique_5 = make_rec(
            5,
            "legacy-unique-5",
            now_ns - 50 * NANOS_PER_SEC,
            DecisionKind::Deny,
        );
        let legacy_conflict_20 = make_rec(
            20,
            "legacy-conflict-20",
            now_ns - 30 * NANOS_PER_SEC,
            DecisionKind::Deny,
        );
        let legacy_unique_21 = make_rec(
            21,
            "legacy-unique-21",
            now_ns - 25 * NANOS_PER_SEC,
            DecisionKind::Allow,
        );

        // Seed a single redb file containing BOTH populated `dbox_audit_records` (without ts index)
        // AND legacy `dogwood_log` with:
        // - non-conflicting legacy IDs (5, 21)
        // - identical duplicate ID (10)
        // - conflicting ID with different payload (20)
        {
            let db = RedbDatabase::create(&audit_path).expect("create combined redb");
            let txn = db.begin_write().expect("begin seed txn");
            {
                let mut new_records = txn.open_table(AUDIT_RECORDS_TABLE).expect("open new");
                let mut new_meta = txn.open_table(AUDIT_META_TABLE).expect("open meta");
                new_records
                    .insert(10, serde_json::to_vec(&same_rec_10).unwrap().as_slice())
                    .unwrap();
                new_records
                    .insert(20, serde_json::to_vec(&new_rec_20).unwrap().as_slice())
                    .unwrap();
                new_meta
                    .insert(AUDIT_META_NEXT_ID, &21u64.to_be_bytes()[..])
                    .unwrap();
                new_meta
                    .insert(AUDIT_META_PRUNE_WATERMARK, &10u64.to_be_bytes()[..])
                    .unwrap();

                let mut legacy = txn.open_table(LEGACY_AUDIT_LOG_TABLE).expect("open legacy");
                legacy
                    .insert(0, serde_json::to_vec(&legacy_unique_5).unwrap().as_slice())
                    .unwrap();
                legacy
                    .insert(1, serde_json::to_vec(&same_rec_10).unwrap().as_slice())
                    .unwrap();
                legacy
                    .insert(
                        2,
                        serde_json::to_vec(&legacy_conflict_20).unwrap().as_slice(),
                    )
                    .unwrap();
                legacy
                    .insert(3, serde_json::to_vec(&legacy_unique_21).unwrap().as_slice())
                    .unwrap();
            }
            txn.commit().expect("commit combined seed");
        }

        // Open with AuditStore::open -> merges coexisting tables atomically, backfills ts index,
        // and deletes legacy table.
        let store = AuditStore::open(Some(&db_path), retention_ns, now_ns)
            .expect("coexisting migration must succeed");
        let resp = store
            .query(&AuditDecisionsQuery::default(), now_ns)
            .expect("query merged audit");
        assert_eq!(
            resp.total_matched, 5,
            "expected 5 distinct records (2 new + 3 non-duplicate legacy), got {:?}",
            resp.items
        );

        let by_id: HashMap<u64, &DecisionAuditRecord> =
            resp.items.iter().map(|r| (r.audit_id, r)).collect();
        // Original non-conflicting legacy IDs preserved (5 and 21).
        assert_eq!(by_id[&5].request_id, "legacy-unique-5");
        assert_eq!(by_id[&21].request_id, "legacy-unique-21");
        // Identical duplicate ID 10 kept once without duplicating.
        assert_eq!(by_id[&10].request_id, "shared-identical-10");
        // Existing new record at ID 20 MUST NOT be overwritten.
        assert_eq!(by_id[&20].request_id, "new-record-20");
        assert_eq!(by_id[&20].decision, DecisionKind::Allow);
        // Conflicting legacy record originally at ID 20 re-assigned to next free ID (22) with metadata intact.
        assert_eq!(by_id[&22].request_id, "legacy-conflict-20");
        assert_eq!(by_id[&22].decision, DecisionKind::Deny);
        assert_eq!(by_id[&22].ts_ns, legacy_conflict_20.ts_ns);

        // Next append strictly advances past all merged IDs (23).
        let appended = store
            .append(
                make_rec(0, "post-merge-append", now_ns, DecisionKind::Allow),
                None,
            )
            .expect("append after merge");
        assert_eq!(appended.audit_id, 23);

        // Verify legacy table removed and ts index populated.
        drop(store);
        {
            let raw_db = RedbDatabase::open(&audit_path).expect("reopen raw redb");
            let read_txn = raw_db.begin_read().expect("begin read");
            let table_names: Vec<String> = read_txn
                .list_tables()
                .expect("list tables")
                .map(|t| t.name().to_string())
                .collect();
            assert!(!table_names.iter().any(|n| n == "dogwood_log"));
            assert!(table_names.iter().any(|n| n == "dbox_audit_ts_index"));
            let idx = read_txn.open_table(AUDIT_TS_INDEX_TABLE).unwrap();
            assert_eq!(idx.len().unwrap(), 6);
        }
    }

    #[test]
    fn audit_store_migration_fails_closed_on_event_without_decision_and_preserves_legacy_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let audit_path = audit_db_path_for(&db_path);
        let now_ns = 1_000 * NANOS_PER_SEC;
        let retention_ns = 30 * 86_400 * NANOS_PER_SEC;

        // Seed legacy `dogwood_log` with a pure `PersistedEventRecord` lacking any authentic decision.
        {
            let legacy_log = DurableLog::open(&audit_path).expect("open legacy DurableLog");
            let raw_event = PersistedEventRecord {
                v: RECORD_VERSION,
                ts_ns: now_ns - 10 * NANOS_PER_SEC,
                payload: serde_json::json!({
                    "principal": {"type": "Box::Agent", "id": "agent-ev"},
                    "resource": {"type": "Box::Resource", "id": "team-legacy"},
                    "action": "fs:read",
                    "request_id": "raw-event-no-decision",
                    "input": {"path": "~/secret.txt"}
                }),
            };
            legacy_log
                .append(&serde_json::to_vec(&raw_event).unwrap())
                .expect("append raw event");
        }

        // AuditStore::open MUST fail closed (refuse to fabricate `Allow`).
        let err = AuditStore::open(Some(&db_path), retention_ns, now_ns)
            .err()
            .expect("open must fail closed on legacy event lacking decision");
        assert!(
            err.contains("refusing to fabricate"),
            "expected explicit fail-closed message, got: {err}"
        );

        // Legacy `dogwood_log` table MUST remain completely intact and untouched.
        let raw_db = RedbDatabase::open(&audit_path).expect("reopen raw redb");
        let read_txn = raw_db.begin_read().expect("begin read");
        let legacy = read_txn
            .open_table(LEGACY_AUDIT_LOG_TABLE)
            .expect("legacy dogwood_log must still exist after failed migration");
        assert_eq!(legacy.len().unwrap(), 1);
    }

    #[test]
    fn audit_store_ts_index_prunes_out_of_order_migrated_records_accurately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let audit_path = audit_db_path_for(&db_path);
        let retention_ns = 50 * NANOS_PER_SEC;
        let open_now_ns = 120 * NANOS_PER_SEC;

        // Legacy table has out-of-order timestamps:
        // - ID 10 has NEWER ts = 110s (live at now=150s since 110 >= 100)
        // - ID 25 has OLDER ts = 90s (expired at now=150s since 90 < 100)
        {
            let legacy_log = DurableLog::open(&audit_path).expect("open legacy DurableLog");
            let newer_id_10 = DecisionAuditRecord {
                audit_id: 10,
                ts_ns: 110 * NANOS_PER_SEC,
                request_id: "newer-id-10".to_string(),
                group_id: "team-ooo".to_string(),
                agent_id: "agent-ooo".to_string(),
                action: "fs:read".to_string(),
                input: serde_json::json!({}),
                decision: DecisionKind::Allow,
                determining_policies: Vec::new(),
                errors: Vec::new(),
                generation: 1,
                policy_hash: "h".to_string(),
                model_hash: String::new(),
                delegation: None,
                taints: None,
                roles: Vec::new(),
                resource_tags: Vec::new(),
            };
            let older_id_25 = DecisionAuditRecord {
                audit_id: 25,
                ts_ns: 90 * NANOS_PER_SEC,
                request_id: "older-id-25".to_string(),
                group_id: "team-ooo".to_string(),
                agent_id: "agent-ooo".to_string(),
                action: "shell:exec".to_string(),
                input: serde_json::json!({}),
                decision: DecisionKind::Deny,
                determining_policies: vec!["forbid_shell".to_string()],
                errors: Vec::new(),
                generation: 1,
                policy_hash: "h".to_string(),
                model_hash: String::new(),
                delegation: None,
                taints: None,
                roles: Vec::new(),
                resource_tags: Vec::new(),
            };
            legacy_log
                .append(&serde_json::to_vec(&newer_id_10).unwrap())
                .unwrap();
            legacy_log
                .append(&serde_json::to_vec(&older_id_25).unwrap())
                .unwrap();
        }

        // Open at t=120s: both ID 10 (110s) and ID 25 (90s) are within 50s retention (>= 70s).
        let store =
            AuditStore::open(Some(&db_path), retention_ns, open_now_ns).expect("migrate ooo");
        assert_eq!(store.len(open_now_ns), 2);

        // Advance time to t=150s (cutoff=100s): ID 25 (90s) is expired while ID 10 (110s) is live.
        let prune_now_ns = 150 * NANOS_PER_SEC;
        assert_eq!(store.len(prune_now_ns), 1);
        let removed = store
            .prune_expired_all(prune_now_ns)
            .expect("prune out-of-order expired record");
        assert_eq!(removed, 1, "must remove expired higher-id record (ID 25)");

        let resp = store
            .query(&AuditDecisionsQuery::default(), prune_now_ns)
            .expect("query after ooo prune");
        assert_eq!(resp.total_matched, 1);
        assert_eq!(resp.items.len(), 1);
        assert_eq!(resp.items[0].audit_id, 10);
        assert_eq!(resp.items[0].request_id, "newer-id-10");
        assert_eq!(resp.items[0].ts_ns, 110 * NANOS_PER_SEC);

        // Verify disk tables both contain strictly 1 entry (ID 10) and ID 25 is physically gone.
        drop(store);
        let raw_db = RedbDatabase::open(&audit_path).expect("reopen raw redb");
        let read_txn = raw_db.begin_read().expect("begin read");
        let rec_tbl = read_txn.open_table(AUDIT_RECORDS_TABLE).unwrap();
        let idx_tbl = read_txn.open_table(AUDIT_TS_INDEX_TABLE).unwrap();
        assert_eq!(rec_tbl.len().unwrap(), 1);
        assert_eq!(idx_tbl.len().unwrap(), 1);
        assert!(rec_tbl.get(10).unwrap().is_some());
        assert!(rec_tbl.get(25).unwrap().is_none());
    }

    #[test]
    fn audit_store_32_concurrent_appends_group_commit_preserve_sse_order_and_cold_reopen() {
        use std::sync::Barrier;

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("dbox-pdp.redb");
        let retention_ns = 30 * 86_400 * NANOS_PER_SEC;
        let base_ts = 1_000 * NANOS_PER_SEC;
        let store =
            Arc::new(AuditStore::open(Some(&db_path), retention_ns, base_ts).expect("open store"));

        const WORKERS: usize = 32;
        const PER_WORKER: usize = 8;
        const TOTAL: usize = WORKERS * PER_WORKER;

        let (btx, mut brx) = broadcast::channel::<Arc<DecisionAuditRecord>>(TOTAL * 2);
        let barrier = Arc::new(Barrier::new(WORKERS));

        let mut handles = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let btx = btx.clone();
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(PER_WORKER);
                barrier.wait();
                for i in 0..PER_WORKER {
                    // Mix non-monotonic timestamps across workers to test monotonic clamping too.
                    let ts_ns = base_ts + ((w as i64 * 17 + i as i64 * 3) % 97);
                    let rec = DecisionAuditRecord {
                        audit_id: 0,
                        ts_ns,
                        request_id: format!("w{w}-r{i}"),
                        group_id: format!("g{}", w % 4),
                        agent_id: format!("agent-{w}"),
                        action: "fs:read".to_string(),
                        input: serde_json::json!({"w": w, "i": i}),
                        decision: DecisionKind::Allow,
                        determining_policies: vec!["p-allow".to_string()],
                        errors: Vec::new(),
                        generation: 1,
                        policy_hash: "h-batch".to_string(),
                        model_hash: String::new(),
                        delegation: None,
                        taints: None,
                        roles: Vec::new(),
                        resource_tags: Vec::new(),
                    };
                    let committed = store.append(rec, Some(&btx)).expect("append");
                    local.push(committed);
                }
                local
            }));
        }

        let mut all_returned = Vec::with_capacity(TOTAL);
        for h in handles {
            all_returned.extend(h.join().expect("worker join"));
        }
        assert_eq!(all_returned.len(), TOTAL);

        // Verify real group commit coalescing occurred (`audit_commit_txns < audit_committed_records`).
        let (txns, committed_records) = store.commit_metrics();
        assert_eq!(committed_records, TOTAL as u64);
        assert!(txns >= 1);
        assert!(
            txns < committed_records,
            "expected 32 concurrent appends to coalesce into multi-record batches: txns={txns}, records={committed_records}"
        );
        println!(
            "audit_store_32_concurrent_appends: committed_records={committed_records}, audit_commit_txns={txns}, avg_batch={:.2}",
            committed_records as f64 / txns as f64
        );

        // Verify strictly contiguous audit_ids (1..=TOTAL) and non-decreasing ts_ns.
        all_returned.sort_by_key(|r| r.audit_id);
        let mut prev_ts = i64::MIN;
        for (idx, rec) in all_returned.iter().enumerate() {
            assert_eq!(rec.audit_id, (idx + 1) as u64);
            assert!(rec.ts_ns >= prev_ts, "timestamps must be non-decreasing");
            prev_ts = rec.ts_ns;
        }

        // Verify SSE broadcast emission order matches persisted audit_id order 100%.
        let mut broadcast_records = Vec::with_capacity(TOTAL);
        while let Ok(rec) = brx.try_recv() {
            broadcast_records.push(rec);
        }
        assert_eq!(broadcast_records.len(), TOTAL);
        for (expected, emitted) in all_returned.iter().zip(broadcast_records.iter()) {
            assert_eq!(emitted.audit_id, expected.audit_id);
            assert_eq!(emitted.request_id, expected.request_id);
            assert_eq!(emitted.ts_ns, expected.ts_ns);
        }

        // Verify injected failure fails only the targeted append without leaving an ID hole
        // or bumping commit counters.
        store.inject_next_write_failure();
        let injected_err = store
            .append(
                DecisionAuditRecord {
                    audit_id: 0,
                    ts_ns: base_ts + 1_000,
                    request_id: "injected-fail".to_string(),
                    group_id: "g0".to_string(),
                    agent_id: "agent-0".to_string(),
                    action: "fs:read".to_string(),
                    input: serde_json::json!({}),
                    decision: DecisionKind::Deny,
                    determining_policies: Vec::new(),
                    errors: Vec::new(),
                    generation: 1,
                    policy_hash: "h-batch".to_string(),
                    model_hash: String::new(),
                    delegation: None,
                    taints: None,
                    roles: Vec::new(),
                    resource_tags: Vec::new(),
                },
                Some(&btx),
            )
            .expect_err("injected write failure must fail closed");
        assert!(injected_err.contains("injected audit persistence failure"));
        assert_eq!(store.commit_metrics(), (txns, committed_records));
        assert!(brx.try_recv().is_err());

        // Drop store cleanly (joins background writer thread and releases redb file lock)
        // and verify cold restart recovers every record and advances next_audit_id cleanly.
        drop(store);
        let reopened = AuditStore::open(Some(&db_path), retention_ns, base_ts + 2_000)
            .expect("reopen audit store after drop");
        assert_eq!(reopened.len(base_ts + 2_000), TOTAL);
        let (persisted, truncated) = reopened
            .read_since(0, None, None, None, base_ts + 2_000, TOTAL + 16)
            .expect("read_since after reopen");
        assert!(!truncated);
        assert_eq!(persisted.len(), TOTAL);
        for (expected, rec) in all_returned.iter().zip(persisted.iter()) {
            assert_eq!(rec.audit_id, expected.audit_id);
            assert_eq!(rec.request_id, expected.request_id);
            assert_eq!(rec.ts_ns, expected.ts_ns);
        }

        let after_reopen = reopened
            .append(
                DecisionAuditRecord {
                    audit_id: 0,
                    ts_ns: base_ts + 3_000,
                    request_id: "post-reopen".to_string(),
                    group_id: "g0".to_string(),
                    agent_id: "agent-0".to_string(),
                    action: "fs:read".to_string(),
                    input: serde_json::json!({}),
                    decision: DecisionKind::Allow,
                    determining_policies: Vec::new(),
                    errors: Vec::new(),
                    generation: 1,
                    policy_hash: "h-batch".to_string(),
                    model_hash: String::new(),
                    delegation: None,
                    taints: None,
                    roles: Vec::new(),
                    resource_tags: Vec::new(),
                },
                None,
            )
            .expect("append after reopen");
        assert_eq!(after_reopen.audit_id, (TOTAL + 1) as u64);
    }

    #[test]
    fn capacity_watermark_fires_once_at_80_percent_and_rearms_below_70_percent() {
        let config = RetentionConfig {
            max_retained_events: 10,
            max_retained_bytes: usize::MAX,
            ..RetentionConfig::default()
        };
        let mut history = GroupHistory::default();
        let push = |history: &mut GroupHistory, offset: u64| {
            history.push_back(RetainedEntry {
                offset,
                ts_ns: offset as i64,
                approx_bytes: 1,
                event: Arc::new(make_shell_exec_event("a", "g", &format!("r{offset}"), 1)),
            });
            history.update_capacity_watermarks(&config)
        };
        for offset in 0..7 {
            assert!(push(&mut history, offset).is_empty());
        }
        let warnings = push(&mut history, 7);
        assert_eq!(
            warnings,
            vec![CapacityWarning {
                dimension: CapacityDimension::Events,
                current: 8,
                limit: 10,
            }]
        );
        assert!(push(&mut history, 8).is_empty());
        assert!(push(&mut history, 9).is_empty());
        assert_eq!(history.capacity_warnings_emitted, 1);

        // Dropping to 70% keeps the watermark armed-off; dropping below 70% re-arms it.
        history.prune_expired(3);
        assert_eq!(history.retained.len(), 7);
        assert!(history.update_capacity_watermarks(&config).is_empty());
        history.prune_expired(4);
        assert_eq!(history.retained.len(), 6);
        assert!(history.update_capacity_watermarks(&config).is_empty());
        assert!(push(&mut history, 10).is_empty());
        let rearmed = push(&mut history, 11);
        assert_eq!(rearmed.len(), 1);
        assert_eq!(rearmed[0].current, 8);
        assert_eq!(history.capacity_warnings_emitted, 2);
    }

    #[test]
    fn capacity_watermark_tracks_bytes_independently() {
        let config = RetentionConfig {
            max_retained_events: usize::MAX,
            max_retained_bytes: 1_000,
            ..RetentionConfig::default()
        };
        let mut history = GroupHistory::default();
        let mut push = |bytes: usize, offset: u64| {
            history.push_back(RetainedEntry {
                offset,
                ts_ns: offset as i64,
                approx_bytes: bytes,
                event: Arc::new(make_shell_exec_event("a", "g", &format!("r{offset}"), 1)),
            });
            history.update_capacity_watermarks(&config)
        };
        assert!(push(799, 0).is_empty());
        assert_eq!(
            push(1, 1),
            vec![CapacityWarning {
                dimension: CapacityDimension::Bytes,
                current: 800,
                limit: 1_000,
            }]
        );
        assert!(push(100, 2).is_empty());
    }

    #[test]
    fn capacity_warning_log_line_is_structured_json() {
        let config = RetentionConfig {
            max_retained_events: 10,
            max_retained_bytes: 4_096,
            ..RetentionConfig::default()
        };
        let line = capacity_warning_log_line(
            "group-a",
            CapacityWarning {
                dimension: CapacityDimension::Events,
                current: 8,
                limit: 10,
            },
            8,
            1_024,
            &config,
        );
        let json: serde_json::Value = serde_json::from_str(&line).expect("json log line");
        assert_eq!(json["level"], "warn");
        assert_eq!(json["event"], "dbox.retention.capacity_warning");
        assert_eq!(json["group_id"], "group-a");
        assert_eq!(json["dimension"], "events");
        assert_eq!(json["current"], 8);
        assert_eq!(json["limit"], 10);
        assert_eq!(json["threshold_pct"], 80);
        assert_eq!(json["retained_bytes"], 1_024);
        assert_eq!(json["max_retained_events"], 10);
        assert_eq!(json["max_retained_bytes"], 4_096);
    }

    #[test]
    fn engine_warns_at_80_percent_and_rejects_at_100_percent_by_events_and_bytes() {
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let mut events_engine = engine(
            log,
            RetentionConfig {
                max_retained_events: 5,
                ..RetentionConfig::default()
            },
        );
        for ts in 1..=3 {
            events_engine
                .try_observe(&make_shell_exec_event("a", "g", &format!("e{ts}"), ts))
                .unwrap();
        }
        assert_eq!(lock(&events_engine.history).capacity_warnings_emitted, 0);
        events_engine
            .try_observe(&make_shell_exec_event("a", "g", "e4", 4))
            .unwrap();
        assert_eq!(lock(&events_engine.history).capacity_warnings_emitted, 1);
        events_engine
            .try_observe(&make_shell_exec_event("a", "g", "e5", 5))
            .unwrap();
        assert!(matches!(
            events_engine.try_observe(&make_shell_exec_event("a", "g", "e6", 6)),
            Err(Rejection::Unavailable { .. })
        ));
        let mut history = lock(&events_engine.history);
        assert!(matches!(
            history.last_reject.take(),
            Some(GroupReject::CapacityExceeded)
        ));
        assert_eq!(history.retained.len(), 5);
        assert_eq!(history.capacity_warnings_emitted, 1);
        drop(history);

        let sample = make_shell_exec_event("a", "g", "b0", 1);
        let one = serialize_event_record(&sample, 1).unwrap().len();
        let log = Arc::new(DurableLog::ephemeral().unwrap());
        let mut bytes_engine = engine(
            log,
            RetentionConfig {
                max_retained_bytes: one * 5,
                ..RetentionConfig::default()
            },
        );
        for ts in 1..=3 {
            bytes_engine
                .try_observe(&make_shell_exec_event("a", "g", &format!("b{ts}"), ts))
                .unwrap();
        }
        assert_eq!(lock(&bytes_engine.history).capacity_warnings_emitted, 0);
        bytes_engine
            .try_observe(&make_shell_exec_event("a", "g", "b4", 4))
            .unwrap();
        assert_eq!(lock(&bytes_engine.history).capacity_warnings_emitted, 1);
        bytes_engine
            .try_observe(&make_shell_exec_event("a", "g", "b5", 5))
            .unwrap();
        assert!(
            bytes_engine
                .try_observe(&make_shell_exec_event("a", "g", "b6", 6))
                .is_err()
        );
        assert!(matches!(
            lock(&bytes_engine.history).last_reject.take(),
            Some(GroupReject::CapacityExceeded)
        ));
    }
}
