//! Durable file completion event store and live SSE broadcaster.
//!
//! Persists [`FileCompletionRecord`] entries atomically inside the `POST /v1/record` and
//! `POST /v1/taint/declassify` / `endorse` `redb` transactions under
//! [`crate::engine::META_COMPLETIONS`], eliminating pre-write races and SSE drop gaps.

use std::collections::VecDeque;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{
    ApiError, CompletionsQuery, CompletionsResponse, FileCompletionRecord, FileReviewStatus,
    PatchCompletionStatusRequest, TaintLabel, error_code, project_label_classes,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::engine::{BatchLog, META_COMPLETIONS};

const COMPLETIONS_STORE_VERSION: u8 = 1;
const MAX_RETAINED_COMPLETIONS: usize = 10_000;
const DEFAULT_COMPLETIONS_LIMIT: usize = 100;
const MAX_COMPLETIONS_LIMIT: usize = 1_000;
const BROADCAST_CAPACITY: usize = 512;

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCompletions {
    v: u8,
    next_completion_id: u64,
    #[serde(default)]
    next_updated_seq: u64,
    #[serde(default)]
    records: VecDeque<FileCompletionRecord>,
}

#[derive(Debug, Clone)]
struct CompletionState {
    next_completion_id: u64,
    next_updated_seq: u64,
    records: VecDeque<FileCompletionRecord>,
}

impl Default for CompletionState {
    fn default() -> Self {
        Self {
            next_completion_id: 1,
            next_updated_seq: 1,
            records: VecDeque::new(),
        }
    }
}

impl CompletionState {
    fn alloc_updated_seq(&mut self) -> u64 {
        let seq = self.next_updated_seq.max(1);
        self.next_updated_seq = seq.saturating_add(1);
        seq
    }
}

/// Parameters for staging a new file completion record on `POST /v1/record`.
#[derive(Debug, Clone)]
pub(crate) struct NewCompletionParams {
    pub(crate) request_id: String,
    pub(crate) workspace_id: String,
    pub(crate) producer_id: String,
    pub(crate) object_ref: String,
    pub(crate) object_version: u64,
    pub(crate) path: String,
    pub(crate) superseded_paths: Vec<String>,
    pub(crate) content_sha256: String,
    pub(crate) effective_label: TaintLabel,
    pub(crate) review_status: FileReviewStatus,
    pub(crate) model_hash: String,
    pub(crate) now_ns: u64,
}

/// Staged file completion update ready to commit atomically inside a `BatchLog` transaction.
pub(crate) struct StagedCompletionCommit {
    next_state: CompletionState,
    pub(crate) meta_bytes: Vec<u8>,
    broadcast_events: Vec<FileCompletionRecord>,
}

/// Durable store of [`FileCompletionRecord`] entries with live broadcast notifications for SSE.
pub(crate) struct FileCompletionStore {
    state: RwLock<CompletionState>,
    tx: broadcast::Sender<Arc<FileCompletionRecord>>,
}

impl Default for FileCompletionStore {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            state: RwLock::new(CompletionState::default()),
            tx,
        }
    }
}

impl FileCompletionStore {
    /// Recovers persisted file completion records from `META_COMPLETIONS`.
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Self, String> {
        let Some(raw) = bytes else {
            return Ok(Self::default());
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_COMPLETIONS}` metadata: empty payload"
            ));
        }
        let persisted: PersistedCompletions = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_COMPLETIONS}` metadata: {err}"))?;
        if persisted.v != COMPLETIONS_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_COMPLETIONS}` version {} (expected {COMPLETIONS_STORE_VERSION})",
                persisted.v
            ));
        }
        let mut records = persisted.records;
        let mut max_seq = records.iter().map(|r| r.updated_seq).max().unwrap_or(0);
        for rec in &mut records {
            if rec.updated_seq == 0 {
                let assigned = rec.completion_id.max(max_seq.saturating_add(1));
                rec.updated_seq = assigned;
                max_seq = max_seq.max(assigned);
            }
        }
        let next_completion_id = persisted.next_completion_id.max(1);
        let next_updated_seq = persisted
            .next_updated_seq
            .max(max_seq.saturating_add(1))
            .max(next_completion_id)
            .max(1);
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Ok(Self {
            state: RwLock::new(CompletionState {
                next_completion_id,
                next_updated_seq,
                records,
            }),
            tx,
        })
    }

    /// Subscribes to live completion events for `GET /v1/operations/completions/stream`.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Arc<FileCompletionRecord>> {
        self.tx.subscribe()
    }

    /// Returns a cloned copy of the completion record with `completion_id`, if present.
    pub(crate) fn get(&self, completion_id: u64) -> Option<FileCompletionRecord> {
        read_lock(&self.state)
            .records
            .iter()
            .find(|r| r.completion_id == completion_id)
            .cloned()
    }

    /// Returns the highest persisted `completion_id` (`0` if no completion records exist yet),
    /// optionally scoped to `workspace_id` and `enforced_agent`.
    pub(crate) fn latest_completion_id_for_workspace(
        &self,
        workspace_id: Option<&str>,
        enforced_agent: Option<&str>,
    ) -> u64 {
        let guard = read_lock(&self.state);
        match (workspace_id, enforced_agent) {
            (None, None) => guard.next_completion_id.saturating_sub(1),
            (ws, agent) => guard
                .records
                .iter()
                .filter(|r| ws.is_none_or(|w| r.workspace_id == w))
                .filter(|r| agent.is_none_or(|a| r.producer_id == a))
                .map(|r| r.completion_id)
                .max()
                .unwrap_or(0),
        }
    }

    /// Stages appending a new [`FileCompletionRecord`] (marking older non-superseded records for
    /// the same workspace `object_ref`, target `path`, or `superseded_paths` as
    /// [`FileReviewStatus::Superseded`]) without mutating in-memory state yet.
    pub(crate) fn stage_record_completion(
        &self,
        params: NewCompletionParams,
    ) -> Result<StagedCompletionCommit, String> {
        let mut next = read_lock(&self.state).clone();
        let completion_id = next.next_completion_id;
        next.next_completion_id = next.next_completion_id.saturating_add(1);

        let mut broadcast_events = Vec::new();
        // Supersede older non-superseded completion records in the SAME workspace for the same
        // object_ref, target path, or move source path.
        let mut superseded_indices = Vec::new();
        for (idx, rec) in next.records.iter().enumerate() {
            if rec.workspace_id != params.workspace_id
                || rec.review_status == FileReviewStatus::Superseded
            {
                continue;
            }
            let same_object = rec.object_ref == params.object_ref;
            let same_workspace_path = !params.path.is_empty() && rec.path == params.path;
            let same_superseded_path = params
                .superseded_paths
                .iter()
                .any(|sp| !sp.is_empty() && rec.path == *sp);
            if same_object || same_workspace_path || same_superseded_path {
                superseded_indices.push(idx);
            }
        }
        for idx in superseded_indices {
            let seq = next.alloc_updated_seq();
            let rec = &mut next.records[idx];
            rec.review_status = FileReviewStatus::Superseded;
            rec.updated_at_ns = params.now_ns;
            rec.updated_seq = seq;
            broadcast_events.push(rec.clone());
        }

        let effective_conf: Vec<String> = params.effective_label.conf.iter().cloned().collect();
        let effective_integ: Vec<String> = params.effective_label.integ.iter().cloned().collect();
        let effective_conf_classes: Vec<String> =
            project_label_classes(&params.effective_label.conf)
                .into_iter()
                .collect();
        let effective_integ_classes: Vec<String> =
            project_label_classes(&params.effective_label.integ)
                .into_iter()
                .collect();

        let updated_seq = next.alloc_updated_seq();
        let record = FileCompletionRecord {
            completion_id,
            updated_seq,
            request_id: params.request_id,
            workspace_id: params.workspace_id,
            producer_id: params.producer_id,
            object_ref: params.object_ref,
            object_version: params.object_version,
            path: params.path,
            content_sha256: params.content_sha256,
            effective_conf,
            effective_integ,
            effective_conf_classes,
            effective_integ_classes,
            review_status: params.review_status,
            review_reason: None,
            reviewer_id: None,
            model_hash: params.model_hash,
            created_at_ns: params.now_ns,
            updated_at_ns: params.now_ns,
        };
        next.records.push_back(record.clone());
        broadcast_events.push(record);
        while next.records.len() > MAX_RETAINED_COMPLETIONS {
            next.records.pop_front();
        }

        let meta_bytes = Self::serialize(&next)?;
        Ok(StagedCompletionCommit {
            next_state: next,
            meta_bytes,
            broadcast_events,
        })
    }

    /// Stages marking non-superseded completion records in `workspace_id` matching `object_refs`
    /// or `path` as [`FileReviewStatus::Superseded`] when a file is deleted (`fs:delete`).
    pub(crate) fn stage_supersede_for_delete(
        &self,
        workspace_id: &str,
        object_refs: &[String],
        path: Option<&str>,
        now_ns: u64,
    ) -> Result<Option<StagedCompletionCommit>, String> {
        let mut next = read_lock(&self.state).clone();
        let mut indices = Vec::new();
        for (idx, rec) in next.records.iter().enumerate() {
            if rec.workspace_id != workspace_id || rec.review_status == FileReviewStatus::Superseded
            {
                continue;
            }
            let ref_matches = object_refs.iter().any(|r| r == &rec.object_ref);
            let path_matches = path.is_some_and(|p| !p.is_empty() && rec.path == p);
            if ref_matches || path_matches {
                indices.push(idx);
            }
        }
        if indices.is_empty() {
            return Ok(None);
        }
        let mut broadcast_events = Vec::with_capacity(indices.len());
        for idx in indices {
            let seq = next.alloc_updated_seq();
            let rec = &mut next.records[idx];
            rec.review_status = FileReviewStatus::Superseded;
            rec.updated_at_ns = now_ns;
            rec.updated_seq = seq;
            broadcast_events.push(rec.clone());
        }
        let meta_bytes = Self::serialize(&next)?;
        Ok(Some(StagedCompletionCommit {
            next_state: next,
            meta_bytes,
            broadcast_events,
        }))
    }

    /// Stages marking matching completion record(s) in `workspace_id` as
    /// [`FileReviewStatus::Approved`] with `reviewer_id` inside the atomic
    /// `taint:declassify` / `taint:endorse` commit transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_mark_approved(
        &self,
        workspace_id: &str,
        object_refs: &[String],
        path_hints: &[String],
        content_sha256: &str,
        new_object_version: u64,
        new_label: &TaintLabel,
        reviewer_id: &str,
        now_ns: u64,
    ) -> Result<Option<StagedCompletionCommit>, String> {
        let mut next = read_lock(&self.state).clone();
        let mut indices = Vec::new();

        for (idx, rec) in next.records.iter().enumerate() {
            if rec.workspace_id != workspace_id {
                continue;
            }
            if matches!(
                rec.review_status,
                FileReviewStatus::Pending
                    | FileReviewStatus::Clean
                    | FileReviewStatus::Superseded
                    | FileReviewStatus::Approved
            ) {
                continue;
            }
            let ref_matches = object_refs.iter().any(|r| r == &rec.object_ref)
                || path_hints.iter().any(|p| p == &rec.path);
            let digest_matches =
                !rec.content_sha256.is_empty() && rec.content_sha256 == content_sha256;
            if ref_matches && digest_matches {
                indices.push(idx);
            }
        }

        if indices.is_empty() {
            return Ok(None);
        }

        let mut changed = Vec::with_capacity(indices.len());
        for idx in indices {
            let seq = next.alloc_updated_seq();
            let rec = &mut next.records[idx];
            rec.review_status = FileReviewStatus::Approved;
            rec.review_reason = None;
            rec.reviewer_id = Some(reviewer_id.to_string());
            rec.object_version = new_object_version;
            rec.effective_conf = new_label.conf.iter().cloned().collect();
            rec.effective_integ = new_label.integ.iter().cloned().collect();
            rec.effective_conf_classes =
                project_label_classes(&new_label.conf).into_iter().collect();
            rec.effective_integ_classes = project_label_classes(&new_label.integ)
                .into_iter()
                .collect();
            rec.updated_at_ns = now_ns;
            rec.updated_seq = seq;
            changed.push(rec.clone());
        }

        let meta_bytes = Self::serialize(&next)?;
        Ok(Some(StagedCompletionCommit {
            next_state: next,
            meta_bytes,
            broadcast_events: changed,
        }))
    }

    /// Commits a previously staged completion mutation into memory and notifies SSE listeners.
    pub(crate) fn commit_staged(&self, staged: StagedCompletionCommit) {
        *write_lock(&self.state) = staged.next_state;
        for rec in staged.broadcast_events {
            let _ = self.tx.send(Arc::new(rec));
        }
    }

    /// Updates a completion record's review status (`Clean` / `Scanning` / `Rejected` / `Error`)
    /// with workspace isolation and optimistic concurrency verification (`409 Conflict` on mismatch).
    pub(crate) fn patch_status(
        &self,
        completion_id: u64,
        req: PatchCompletionStatusRequest,
        enforced_workspace: Option<&str>,
        reviewer_id: &str,
        now_ns: u64,
        log: &BatchLog,
    ) -> Result<FileCompletionRecord, ApiError> {
        if !matches!(
            req.status,
            FileReviewStatus::Clean
                | FileReviewStatus::Scanning
                | FileReviewStatus::Rejected
                | FileReviewStatus::Error
        ) {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!(
                    "invalid completion status `{}`; PATCH only accepts `Clean`, `Scanning`, `Rejected`, or `Error`",
                    req.status.as_str()
                ),
            ));
        }

        let mut guard = write_lock(&self.state);
        let mut next = guard.clone();
        let Some(rec_idx) = next
            .records
            .iter()
            .position(|r| r.completion_id == completion_id)
        else {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown completion_id `{completion_id}`"),
            ));
        };

        if let Some(ws) = enforced_workspace
            && next.records[rec_idx].workspace_id != ws
        {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                "caller is not authorized to update this completion",
            ));
        }

        if matches!(
            next.records[rec_idx].review_status,
            FileReviewStatus::Clean | FileReviewStatus::Superseded | FileReviewStatus::Approved
        ) {
            return Err(ApiError::new(
                error_code::OBJECT_VERSION_CONFLICT,
                format!(
                    "completion {completion_id} is already `{}` and cannot be updated",
                    next.records[rec_idx].review_status.as_str()
                ),
            ));
        }

        if req.status == FileReviewStatus::Clean {
            let rec = &next.records[rec_idx];
            if !rec.effective_conf.is_empty()
                || !rec.effective_conf_classes.is_empty()
                || rec.has_integrity_defects()
            {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!(
                        "completion {completion_id} carries non-empty confidentiality or integrity labels and cannot be marked `Clean` via PATCH; use taint:declassify or taint:endorse"
                    ),
                ));
            }
        }

        if let Some(expected_ver) = req.object_version
            && next.records[rec_idx].object_version != expected_ver
        {
            return Err(ApiError::new(
                error_code::OBJECT_VERSION_CONFLICT,
                format!(
                    "completion {completion_id} object_version mismatch: expected {expected_ver}, actual {}",
                    next.records[rec_idx].object_version
                ),
            ));
        }

        if let Some(ref expected_sha) = req.content_sha256 {
            let trimmed = expected_sha.trim();
            if next.records[rec_idx].content_sha256 != trimmed {
                return Err(ApiError::new(
                    error_code::OBJECT_VERSION_CONFLICT,
                    format!(
                        "completion {completion_id} content_sha256 mismatch: expected `{trimmed}`, actual `{}`",
                        next.records[rec_idx].content_sha256
                    ),
                ));
            }
        }

        let next_seq = next.alloc_updated_seq();
        let rec = &mut next.records[rec_idx];
        rec.review_status = req.status;
        rec.review_reason = req
            .reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        rec.reviewer_id = Some(reviewer_id.to_string());
        rec.updated_at_ns = now_ns;
        rec.updated_seq = next_seq;
        let updated = rec.clone();

        let meta_bytes = Self::serialize(&next)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        log.set_meta(META_COMPLETIONS.to_string(), meta_bytes)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        *guard = next;
        drop(guard);

        let _ = self.tx.send(Arc::new(updated.clone()));
        Ok(updated)
    }

    /// Queries persisted completion records.
    ///
    /// - When `since_seq` is set, returns records with `updated_seq > since_seq` sorted ascending
    ///   by `(updated_seq, completion_id)`.
    /// - Otherwise when `since_id` is set, returns records with `completion_id > since_id` in
    ///   ascending `completion_id` order.
    /// - When both `since_id` and `since_seq` are omitted, returns records newest-first so
    ///   bounded pages return the latest completions.
    pub(crate) fn query(
        &self,
        q: &CompletionsQuery,
        enforced_workspace: Option<&str>,
        enforced_agent: Option<&str>,
    ) -> Result<CompletionsResponse, ApiError> {
        let effective_ws = match (enforced_workspace, q.workspace_id.as_deref()) {
            (Some(bound), Some(requested)) if requested != bound => {
                return Err(ApiError::new(
                    error_code::FORBIDDEN,
                    "caller is not authorized to query completions for another workspace",
                ));
            }
            (Some(bound), _) => Some(bound),
            (None, requested) => requested,
        };

        let limit = q
            .limit
            .unwrap_or(DEFAULT_COMPLETIONS_LIMIT)
            .min(MAX_COMPLETIONS_LIMIT);

        let guard = read_lock(&self.state);
        let latest_completion_id = match (effective_ws, enforced_agent) {
            (None, None) => guard.next_completion_id.saturating_sub(1),
            (ws, agent) => guard
                .records
                .iter()
                .filter(|r| ws.is_none_or(|w| r.workspace_id == w))
                .filter(|r| agent.is_none_or(|a| r.producer_id == a))
                .map(|r| r.completion_id)
                .max()
                .unwrap_or(0),
        };
        let ready_count = guard
            .records
            .iter()
            .filter(|r| effective_ws.is_none_or(|ws| r.workspace_id == ws))
            .filter(|r| enforced_agent.is_none_or(|a| r.producer_id == a))
            .filter(|r| r.review_status == FileReviewStatus::Ready)
            .count() as u64;

        let completions: Vec<FileCompletionRecord> = if let Some(since_seq) = q.since_seq {
            let mut matched: Vec<FileCompletionRecord> = guard
                .records
                .iter()
                .filter(|r| r.updated_seq > since_seq)
                .filter(|r| q.since_id.is_none_or(|id| r.completion_id > id))
                .filter(|r| effective_ws.is_none_or(|ws| r.workspace_id == ws))
                .filter(|r| enforced_agent.is_none_or(|a| r.producer_id == a))
                .filter(|r| q.status.is_none_or(|st| r.review_status == st))
                .cloned()
                .collect();
            matched.sort_by_key(|r| (r.updated_seq, r.completion_id));
            matched.truncate(limit);
            matched
        } else if let Some(since_id) = q.since_id {
            guard
                .records
                .iter()
                .filter(|r| r.completion_id > since_id)
                .filter(|r| effective_ws.is_none_or(|ws| r.workspace_id == ws))
                .filter(|r| enforced_agent.is_none_or(|a| r.producer_id == a))
                .filter(|r| q.status.is_none_or(|st| r.review_status == st))
                .take(limit)
                .cloned()
                .collect()
        } else {
            guard
                .records
                .iter()
                .rev()
                .filter(|r| effective_ws.is_none_or(|ws| r.workspace_id == ws))
                .filter(|r| enforced_agent.is_none_or(|a| r.producer_id == a))
                .filter(|r| q.status.is_none_or(|st| r.review_status == st))
                .take(limit)
                .cloned()
                .collect()
        };

        Ok(CompletionsResponse {
            completions,
            latest_completion_id,
            ready_count: Some(ready_count),
        })
    }

    /// Queries persisted completion backfill for SSE streaming in ascending
    /// `(updated_seq, completion_id)` order, returning `(records, truncated)`.
    pub(crate) fn query_stream_backfill(
        &self,
        workspace_id: Option<&str>,
        enforced_agent: Option<&str>,
        since_seq: Option<u64>,
        since_id: Option<u64>,
        max_records: usize,
    ) -> (Vec<FileCompletionRecord>, bool) {
        let guard = read_lock(&self.state);
        let mut matched: Vec<FileCompletionRecord> = guard
            .records
            .iter()
            .filter(|r| workspace_id.is_none_or(|ws| r.workspace_id == ws))
            .filter(|r| enforced_agent.is_none_or(|a| r.producer_id == a))
            .filter(|r| since_seq.is_none_or(|seq| r.updated_seq > seq))
            .filter(|r| since_id.is_none_or(|id| r.completion_id > id))
            .cloned()
            .collect();
        matched.sort_by_key(|r| (r.updated_seq, r.completion_id));
        let truncated = matched.len() > max_records;
        if truncated {
            matched.truncate(max_records);
        }
        (matched, truncated)
    }

    /// Returns all persisted completion records associated with `request_id`,
    /// optionally scoped to `enforced_workspace`.
    pub(crate) fn for_request_id(
        &self,
        request_id: &str,
        enforced_workspace: Option<&str>,
    ) -> Vec<FileCompletionRecord> {
        read_lock(&self.state)
            .records
            .iter()
            .filter(|r| r.request_id == request_id)
            .filter(|r| enforced_workspace.is_none_or(|ws| r.workspace_id == ws))
            .cloned()
            .collect()
    }

    fn serialize(state: &CompletionState) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedCompletions {
            v: COMPLETIONS_STORE_VERSION,
            next_completion_id: state.next_completion_id,
            next_updated_seq: state.next_updated_seq,
            records: state.records.clone(),
        })
        .map_err(|err| format!("failed to serialize `{META_COMPLETIONS}`: {err}"))
    }
}
