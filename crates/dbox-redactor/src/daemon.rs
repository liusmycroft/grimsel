//! Durable completion stream consumer, exact-set eligibility gate, review orchestrator, and dry-run helpers.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::client::RedactorClient;
use crate::config::CompiledConfig;
use crate::cursor::{CursorState, CursorStore};
use crate::error::RedactorError;
use crate::filters::{EvaluateMode, FilterOutcome, ReviewContext};
use crate::fs_safe;
use crate::types::{
    CompletionStreamEvent, DeclassifyOutcome, DeclassifyRequest, FileCompletionRecord,
    ReviewStatus, ReviewStatusUpdate, StatusUpdateOutcome, TaintLabel,
    UpdateCompletionStatusRequest,
};

/// Default justification recorded on automatic declassification requests.
pub const DEFAULT_APPROVAL_REASON: &str = "auto-reviewed by dbox-redactor: all filters passed";

/// Page size requested during `GET /v1/operations/completions` backfill.
const BACKFILL_PAGE_LIMIT: usize = 100;

/// Outcome of processing a single [`FileCompletionRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionAction {
    /// All eligibility and filter checks passed and `POST /v1/taint/declassify` succeeded.
    Approved,
    /// Object was rejected (fail-closed) and `PATCH .../status` (`Rejected`) was reported.
    Rejected {
        /// Scrubbed rejection reason reported to `dbox-server`.
        reason: String,
    },
    /// Unexpected I/O, filter execution, or server policy error reported as `Error`.
    ErrorReported {
        /// Scrubbed error summary reported to `dbox-server`.
        reason: String,
    },
    /// Object version was already superseded (HTTP 409 Conflict).
    Superseded,
    /// Object carried no confidentiality labels and required no declassification.
    AlreadyClean,
    /// `(object_ref, object_version)` had already been processed previously.
    Deduplicated,
    /// Sandbox path did not match configured `[watch]` include/exclude globs.
    IgnoredOutOfScope,
    /// Completion record was not in `Ready` state (`Pending` or `Scanning`).
    IgnoredNotReady,
    /// Completion record was already in a terminal review status (`Approved`/`Rejected`/`Superseded`/`Error`).
    IgnoredTerminal,
    /// Completion record belonged to a different workspace.
    IgnoredWorkspace,
    /// Completion record was no longer present on the server (HTTP 404).
    SkippedNotFound,
    /// Server policy denied `operation:review_status` for this completion (HTTP 403).
    SkippedForbidden {
        /// Scrubbed server denial reason.
        reason: String,
    },
}

/// Snapshot of daemon cursor state, configuration summary, and server connectivity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// Configured `dbox-server` base URL.
    pub server_url: String,
    /// Configured workspace ID.
    pub workspace: String,
    /// Configured agent ID.
    pub agent_id: String,
    /// Whether `dbox-server` responded successfully to an authenticated completion query.
    pub server_reachable: bool,
    /// Optional scrubbed connectivity or authentication error.
    pub server_error: Option<String>,
    /// Latest completion ID reported by `dbox-server` for this workspace, if reachable.
    pub latest_completion_id: Option<u64>,
    /// Count of `Ready` completions newer than the durable cursor (up to page cap), if reachable.
    pub pending_ready_count: Option<usize>,
    /// Configured durable cursor file path, if any.
    pub cursor_file: Option<PathBuf>,
    /// Last processed completion ID stored in the cursor file.
    pub last_completion_id: u64,
    /// Number of processed `(object_ref, object_version)` pairs tracked in the cursor file.
    pub processed_versions_count: usize,
    /// Error reading the cursor file, if any.
    pub cursor_error: Option<String>,
    /// Enabled built-in filter preset names.
    pub active_presets: Vec<String>,
    /// Number of configured custom regex rules.
    pub custom_regex_count: usize,
    /// Number of configured isolated script filters.
    pub script_filter_count: usize,
    /// Confidentiality classes eligible for automatic declassification.
    pub allowed_conf_classes: Vec<String>,
}

/// Long-running read-only auto-review declassification daemon.
pub struct RedactorDaemon {
    config: CompiledConfig,
    client: RedactorClient,
    cursor: CursorStore,
}

impl RedactorDaemon {
    /// Creates a new [`RedactorDaemon`], loading persisted cursor state if configured.
    pub fn new(
        config: CompiledConfig,
        agent_key: impl Into<String>,
    ) -> Result<Self, RedactorError> {
        let client = RedactorClient::new(&config.server.url, agent_key)?;
        let cursor = CursorStore::load_or_default(config.server.cursor_file.clone())?;
        Ok(Self {
            config,
            client,
            cursor,
        })
    }

    /// Returns a copy of the current durable cursor state.
    pub fn cursor_snapshot(&self) -> CursorState {
        self.cursor.snapshot()
    }

    /// Drains stranded `Scanning` completions owned by this agent and all `Ready` completions
    /// newer than the current cursor via REST pagination.
    /// Returns the number of completion records handled (excluding ignored records).
    pub async fn backfill_once(&mut self) -> Result<usize, RedactorError> {
        let mut handled = 0usize;
        let initial_since_id = self.cursor.last_completion_id();

        // Pass 1: Reclaim any stranded `Scanning` records owned by this agent_id, including
        // records whose completion_id may precede a previously advanced cursor.
        handled += self
            .drain_status_pages(0, Some(ReviewStatus::Scanning))
            .await?;

        // Pass 2: Drain all `Ready` records newer than the cursor snapshot taken at backfill start.
        handled += self
            .drain_status_pages(initial_since_id, Some(ReviewStatus::Ready))
            .await?;

        Ok(handled)
    }

    async fn drain_status_pages(
        &mut self,
        start_since_id: u64,
        status: Option<ReviewStatus>,
    ) -> Result<usize, RedactorError> {
        let mut handled = 0usize;
        let mut page_since_id = start_since_id;
        loop {
            let page = self
                .client
                .list_completions(
                    &self.config.server.workspace,
                    page_since_id,
                    status,
                    BACKFILL_PAGE_LIMIT,
                )
                .await?;

            if page.completions.is_empty() {
                break;
            }
            let page_len = page.completions.len();
            let mut max_seen_id = page_since_id;
            for record in &page.completions {
                if record.completion_id > max_seen_id {
                    max_seen_id = record.completion_id;
                }
                let action = self.process_completion(record).await?;
                if !matches!(
                    action,
                    CompletionAction::IgnoredNotReady
                        | CompletionAction::IgnoredTerminal
                        | CompletionAction::IgnoredWorkspace
                        | CompletionAction::SkippedNotFound
                        | CompletionAction::SkippedForbidden { .. }
                ) {
                    handled += 1;
                }
            }

            if page_len < BACKFILL_PAGE_LIMIT || max_seen_id <= page_since_id {
                break;
            }
            page_since_id = max_seen_id;
        }
        Ok(handled)
    }

    /// Runs the continuous backfill + SSE consumer loop until `shutdown` signals `true`.
    ///
    /// On startup, `event: lagged`, or SSE disconnect/EOF, the daemon backfills via
    /// `GET /v1/operations/completions` from its durable cursor before reconnecting SSE,
    /// ensuring zero missed completions.
    pub async fn run(
        &mut self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), RedactorError> {
        let backoff = Duration::from_millis(self.config.server.reconnect_backoff_ms);
        let poll_interval = Duration::from_secs(self.config.server.poll_interval_secs);

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }

            // Step 1: Always backfill from durable cursor before opening SSE.
            if let Err(err) = self.backfill_once().await {
                if !err.is_transient() {
                    return Err(err);
                }
                eprintln!(
                    "dbox-redactor: transient backfill error: {}",
                    self.config.filters.scrub_text(&err.to_string())
                );
                if wait_for_backoff_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                continue;
            }

            if *shutdown.borrow() {
                return Ok(());
            }

            // Step 2: Connect SSE stream starting at current durable cursor.
            let mut stream = match self
                .client
                .stream_completions(
                    &self.config.server.workspace,
                    self.cursor.last_completion_id(),
                )
                .await
            {
                Ok(stream) => stream,
                Err(err) => {
                    if !err.is_transient() {
                        return Err(err);
                    }
                    eprintln!(
                        "dbox-redactor: transient SSE connect error: {}",
                        self.config.filters.scrub_text(&err.to_string())
                    );
                    if wait_for_backoff_or_shutdown(backoff, &mut shutdown).await {
                        return Ok(());
                    }
                    continue;
                }
            };

            // Step 3: Consume live SSE events with periodic safety backfill and lagged recovery.
            let mut poll_ticker = tokio::time::interval(poll_interval);
            poll_ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Consume the immediate initial tick because we just completed backfill.
            poll_ticker.tick().await;

            let mut immediate_backfill = false;

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    next_evt = stream.next_event() => {
                        match next_evt {
                            Ok(Some(CompletionStreamEvent::Completion { id: _, record })) => {
                                if let Err(err) = self.process_completion(&record).await {
                                    if !err.is_transient() {
                                        return Err(err);
                                    }
                                    eprintln!(
                                        "dbox-redactor: transient error processing completion {}: {}",
                                        record.completion_id,
                                        self.config.filters.scrub_text(&err.to_string())
                                    );
                                    break;
                                }
                            }
                            Ok(Some(CompletionStreamEvent::Lagged(lagged))) => {
                                eprintln!(
                                    "dbox-redactor: SSE lagged (skipped={}, latest={}); triggering immediate backfill",
                                    lagged.skipped, lagged.latest_completion_id
                                );
                                immediate_backfill = true;
                                break;
                            }
                            Ok(None) => {
                                // Stream closed cleanly (EOF / disconnect); backfill before reconnecting.
                                break;
                            }
                            Err(err) => {
                                eprintln!(
                                    "dbox-redactor: SSE stream error: {}",
                                    self.config.filters.scrub_text(&err.to_string())
                                );
                                break;
                            }
                        }
                    }
                    _ = poll_ticker.tick() => {
                        if let Err(err) = self.backfill_once().await {
                            if !err.is_transient() {
                                return Err(err);
                            }
                            eprintln!(
                                "dbox-redactor: transient periodic backfill error: {}",
                                self.config.filters.scrub_text(&err.to_string())
                            );
                            break;
                        }
                    }
                }
            }

            if !immediate_backfill && wait_for_backoff_or_shutdown(backoff, &mut shutdown).await {
                return Ok(());
            }
        }
    }

    /// Processes a single file completion record through eligibility checks, safe read-only
    /// snapshot verification, dual-engine fail-closed filtering, and version-bound declassification.
    pub async fn process_completion(
        &mut self,
        record: &FileCompletionRecord,
    ) -> Result<CompletionAction, RedactorError> {
        if record.workspace_id != self.config.server.workspace {
            return Ok(CompletionAction::IgnoredWorkspace);
        }

        if record.review_status == ReviewStatus::Clean {
            self.finish_record(record)?;
            return Ok(CompletionAction::AlreadyClean);
        }

        let is_reclaimable_scan = record.review_status == ReviewStatus::Scanning
            && record.reviewer_id.as_deref() == Some(self.config.server.agent_id.as_str())
            && !self
                .cursor
                .is_processed(&record.object_ref, record.object_version);
        if record.review_status != ReviewStatus::Ready && !is_reclaimable_scan {
            if record.review_status.is_terminal() {
                self.cursor.advance_completion_id(record.completion_id);
                self.cursor.persist()?;
                return Ok(CompletionAction::IgnoredTerminal);
            }
            return Ok(CompletionAction::IgnoredNotReady);
        }

        if !self.config.matches_watch_globs(&record.path) {
            self.cursor.advance_completion_id(record.completion_id);
            self.cursor.persist()?;
            return Ok(CompletionAction::IgnoredOutOfScope);
        }

        // Verify watch.path_mappings coverage BEFORE claiming Scanning or mutating server status.
        match fs_safe::check_sandbox_mapping(&self.config.watch, &record.path) {
            fs_safe::SandboxMappingCheck::Mapped => {}
            fs_safe::SandboxMappingCheck::Unmapped => {
                self.cursor.advance_completion_id(record.completion_id);
                self.cursor.persist()?;
                return Ok(CompletionAction::IgnoredOutOfScope);
            }
            fs_safe::SandboxMappingCheck::InvalidPath(raw_reason) => {
                let reason = self.config.filters.scrub_text(&raw_reason);
                return self.reject_and_finish(record, reason).await;
            }
        }

        if self
            .cursor
            .is_processed(&record.object_ref, record.object_version)
        {
            self.cursor.advance_completion_id(record.completion_id);
            self.cursor.persist()?;
            return Ok(CompletionAction::Deduplicated);
        }

        // Eligibility check 1: Empty confidentiality AND empty integrity taint -> durably mark Clean.
        // Integrity-only tainted completions are never marked Clean and flow through explicit rejection.
        let conf_classes = record.resolved_conf_classes();
        let has_conf = !conf_classes.is_empty() || !record.effective_conf.is_empty();
        if !has_conf && !record.has_integrity_defects() {
            return match self
                .report_status(record, ReviewStatusUpdate::Clean, None)
                .await?
            {
                StatusUpdateOutcome::Updated => {
                    self.finish_record(record)?;
                    Ok(CompletionAction::AlreadyClean)
                }
                StatusUpdateOutcome::Superseded => {
                    self.finish_record(record)?;
                    Ok(CompletionAction::Superseded)
                }
                StatusUpdateOutcome::NotFound => self.skip_not_found(record),
                StatusUpdateOutcome::Forbidden(raw_msg) => self.skip_forbidden(record, &raw_msg),
            };
        }

        // Eligibility check 2: Integrity defects fail closed unless explicitly opted in.
        if !self.config.review.allow_untrusted_integ && record.has_integrity_defects() {
            let reason = "integrity defects present; manual approval required".to_string();
            return self.reject_and_finish(record, reason).await;
        }

        // Integrity-only completion with allow_untrusted_integ=true still cannot be declassified or
        // marked Clean because dbox-redactor never endorses integrity labels.
        if !has_conf {
            let reason =
                "integrity defects present without confidentiality labels; manual endorsement required"
                    .to_string();
            return self.reject_and_finish(record, reason).await;
        }

        // Eligibility check 3: Exact-set confidentiality check.
        let outside_scope = conf_classes
            .iter()
            .any(|class| !self.config.review.allowed_conf_classes.contains(class));
        if outside_scope {
            let reason =
                "object carries labels outside auto-review scope; manual approval required"
                    .to_string();
            return self.reject_and_finish(record, reason).await;
        }

        // Eligibility check 4: Provenance separation before Scanning, disk reads, or scripts.
        let producer = record.producer_id.trim();
        if producer.is_empty() || producer == self.config.server.agent_id {
            return self
                .reject_and_finish(
                    record,
                    "producer identity cannot self-declassify; manual approval required"
                        .to_string(),
                )
                .await;
        }

        // Report Scanning before inspecting disk content.
        match self
            .report_status(record, ReviewStatusUpdate::Scanning, None)
            .await?
        {
            StatusUpdateOutcome::Superseded => {
                self.finish_record(record)?;
                return Ok(CompletionAction::Superseded);
            }
            StatusUpdateOutcome::NotFound => {
                return self.skip_not_found(record);
            }
            StatusUpdateOutcome::Forbidden(raw_msg) => {
                return self.skip_forbidden(record, &raw_msg);
            }
            StatusUpdateOutcome::Updated => {}
        }

        // Read bounded read-only file snapshot on a blocking thread and verify SHA-256.
        let watch_cfg = self.config.watch.clone();
        let sandbox_path = record.path.clone();
        let snapshot_res = tokio::task::spawn_blocking(move || {
            fs_safe::read_sandbox_snapshot(&watch_cfg, &sandbox_path)
        })
        .await
        .map_err(|err| RedactorError::FileIo(format!("snapshot reader task failed: {err}")))?;

        let snapshot = match snapshot_res {
            Ok(snap) => snap,
            Err(RedactorError::FileRejected(raw_reason)) => {
                let reason = self.config.filters.scrub_text(&raw_reason);
                return self.reject_and_finish(record, reason).await;
            }
            Err(err) => {
                let reason = self.config.filters.scrub_text(&err.to_string());
                return self.error_and_finish(record, reason).await;
            }
        };

        if let Err(RedactorError::FileRejected(raw_reason)) =
            fs_safe::verify_sha256(&snapshot.sha256, &record.content_sha256)
        {
            let reason = self.config.filters.scrub_text(&raw_reason);
            return self.reject_and_finish(record, reason).await;
        }

        // Run dual-engine fail-closed filter pipeline.
        let ctx = ReviewContext {
            path: record.path.clone(),
            workspace_id: record.workspace_id.clone(),
            object_ref: record.object_ref.clone(),
            object_version: record.object_version,
            content_sha256: snapshot.sha256.clone(),
        };

        let eval_res = self
            .config
            .filters
            .evaluate_bytes(
                &snapshot.bytes,
                &snapshot.sha256,
                self.config.watch.reject_binary,
                &ctx,
                EvaluateMode::FailFast,
            )
            .await;

        let outcome = match eval_res {
            Ok(outcome) => outcome,
            Err(RedactorError::FileRejected(raw_reason)) => {
                let reason = self.config.filters.scrub_text(&raw_reason);
                return self.reject_and_finish(record, reason).await;
            }
            Err(err) => {
                let reason = self.config.filters.scrub_text(&err.to_string());
                return self.error_and_finish(record, reason).await;
            }
        };

        if !outcome.approved {
            let raw_reason = outcome
                .rejection_reason
                .unwrap_or_else(|| "rejected by filter pipeline".to_string());
            let reason = self.config.filters.scrub_text(&raw_reason);
            return self.reject_and_finish(record, reason).await;
        }

        // All filters passed: submit version- and digest-bound declassification request.
        let declassify_req = DeclassifyRequest {
            object_id: record.object_ref.clone(),
            object_version: Some(record.object_version),
            workspace_id: Some(record.workspace_id.clone()),
            content_sha256: snapshot.sha256,
            from_label: TaintLabel::from_tags(
                record.effective_conf.iter().cloned(),
                record.effective_integ.iter().cloned(),
            ),
            to_label: TaintLabel::from_tags(
                std::iter::empty::<String>(),
                record.effective_integ.iter().cloned(),
            ),
            requester: producer.to_string(),
            reason: DEFAULT_APPROVAL_REASON.to_string(),
            release_approval: None,
            delegation_permit: None,
        };

        match self.client.declassify(&declassify_req).await {
            Ok(DeclassifyOutcome::Approved) => {
                self.finish_record(record)?;
                Ok(CompletionAction::Approved)
            }
            Ok(DeclassifyOutcome::Superseded) => {
                self.finish_record(record)?;
                Ok(CompletionAction::Superseded)
            }
            Err(err) if err.is_transient() => Err(err),
            Err(err) => {
                let reason = self
                    .config
                    .filters
                    .scrub_text(&format!("declassify request failed: {err}"));
                self.error_and_finish(record, reason).await
            }
        }
    }

    async fn report_status(
        &self,
        record: &FileCompletionRecord,
        status: ReviewStatusUpdate,
        reason: Option<String>,
    ) -> Result<StatusUpdateOutcome, RedactorError> {
        let req = UpdateCompletionStatusRequest {
            status: status.into(),
            reason,
            object_version: Some(record.object_version),
            content_sha256: Some(record.content_sha256.clone()),
        };
        self.client
            .update_completion_status(record.completion_id, &req)
            .await
    }

    async fn reject_and_finish(
        &mut self,
        record: &FileCompletionRecord,
        reason: String,
    ) -> Result<CompletionAction, RedactorError> {
        match self
            .report_status(record, ReviewStatusUpdate::Rejected, Some(reason.clone()))
            .await?
        {
            StatusUpdateOutcome::Superseded => {
                self.finish_record(record)?;
                Ok(CompletionAction::Superseded)
            }
            StatusUpdateOutcome::Updated => {
                self.finish_record(record)?;
                Ok(CompletionAction::Rejected { reason })
            }
            StatusUpdateOutcome::NotFound => self.skip_not_found(record),
            StatusUpdateOutcome::Forbidden(raw_msg) => self.skip_forbidden(record, &raw_msg),
        }
    }

    async fn error_and_finish(
        &mut self,
        record: &FileCompletionRecord,
        reason: String,
    ) -> Result<CompletionAction, RedactorError> {
        match self
            .report_status(record, ReviewStatusUpdate::Error, Some(reason.clone()))
            .await?
        {
            StatusUpdateOutcome::Superseded => {
                self.finish_record(record)?;
                Ok(CompletionAction::Superseded)
            }
            StatusUpdateOutcome::Updated => {
                self.finish_record(record)?;
                Ok(CompletionAction::ErrorReported { reason })
            }
            StatusUpdateOutcome::NotFound => self.skip_not_found(record),
            StatusUpdateOutcome::Forbidden(raw_msg) => self.skip_forbidden(record, &raw_msg),
        }
    }

    fn skip_not_found(
        &mut self,
        record: &FileCompletionRecord,
    ) -> Result<CompletionAction, RedactorError> {
        eprintln!(
            "dbox-redactor: completion {} no longer exists on server (HTTP 404); skipping",
            record.completion_id
        );
        self.cursor.advance_completion_id(record.completion_id);
        self.cursor.persist()?;
        Ok(CompletionAction::SkippedNotFound)
    }

    fn skip_forbidden(
        &mut self,
        record: &FileCompletionRecord,
        raw_msg: &str,
    ) -> Result<CompletionAction, RedactorError> {
        let reason = self.config.filters.scrub_text(raw_msg);
        eprintln!(
            "dbox-redactor: completion {} status update denied by server policy (HTTP 403): {reason}",
            record.completion_id
        );
        self.cursor.advance_completion_id(record.completion_id);
        self.cursor.persist()?;
        Ok(CompletionAction::SkippedForbidden { reason })
    }

    fn finish_record(&mut self, record: &FileCompletionRecord) -> Result<(), RedactorError> {
        self.cursor.mark_processed(
            record.completion_id,
            record.object_ref.clone(),
            record.object_version,
        );
        self.cursor.persist()
    }
}

/// Evaluates a local file against the compiled filter pipeline without contacting `dbox-server`.
pub async fn test_file(
    config: &CompiledConfig,
    file_path: impl AsRef<Path>,
) -> Result<FilterOutcome, RedactorError> {
    let path_buf = file_path.as_ref().to_path_buf();
    let max_bytes = config.watch.max_file_bytes;
    let path_for_read = path_buf.clone();
    let snapshot = tokio::task::spawn_blocking(move || {
        fs_safe::read_local_file_snapshot(&path_for_read, max_bytes)
    })
    .await
    .map_err(|err| RedactorError::FileIo(format!("local snapshot reader failed: {err}")))??;

    let ctx = ReviewContext {
        path: path_buf.display().to_string(),
        workspace_id: config.server.workspace.clone(),
        object_ref: "local-test".to_string(),
        object_version: 0,
        content_sha256: snapshot.sha256.clone(),
    };

    config
        .filters
        .evaluate_bytes(
            &snapshot.bytes,
            &snapshot.sha256,
            config.watch.reject_binary,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
}

/// Reads local cursor state and checks authenticated connectivity against `dbox-server`.
pub async fn check_status(config: &CompiledConfig, agent_key: Option<&str>) -> DaemonStatus {
    let (cursor_state, cursor_error) =
        match CursorStore::read_snapshot(config.server.cursor_file.as_deref()) {
            Ok(state) => (state, None),
            Err(err) => (CursorState::default(), Some(err.to_string())),
        };

    let (server_reachable, server_error, latest_completion_id, pending_ready_count) =
        match agent_key.map(str::trim).filter(|k| !k.is_empty()) {
            None => (
                false,
                Some(format!(
                    "agent key environment variable '{}' is not set",
                    config.server.agent_key_env
                )),
                None,
                None,
            ),
            Some(key) => match RedactorClient::new(&config.server.url, key) {
                Err(err) => (
                    false,
                    Some(config.filters.scrub_text(&err.to_string())),
                    None,
                    None,
                ),
                Ok(client) => {
                    match client
                        .list_completions(
                            &config.server.workspace,
                            cursor_state.last_completion_id,
                            Some(ReviewStatus::Ready),
                            BACKFILL_PAGE_LIMIT,
                        )
                        .await
                    {
                        Ok(resp) => (
                            true,
                            None,
                            Some(resp.latest_completion_id),
                            Some(resp.completions.len()),
                        ),
                        Err(err) => (
                            false,
                            Some(config.filters.scrub_text(&err.to_string())),
                            None,
                            None,
                        ),
                    }
                }
            },
        };

    DaemonStatus {
        server_url: config.server.url.clone(),
        workspace: config.server.workspace.clone(),
        agent_id: config.server.agent_id.clone(),
        server_reachable,
        server_error,
        latest_completion_id,
        pending_ready_count,
        cursor_file: config.server.cursor_file.clone(),
        last_completion_id: cursor_state.last_completion_id,
        processed_versions_count: cursor_state.processed_versions.len(),
        cursor_error,
        active_presets: config.filters.active_presets().to_vec(),
        custom_regex_count: config.filters.custom_regex_count(),
        script_filter_count: config.filters.script_filter_count(),
        allowed_conf_classes: config.review.allowed_conf_classes.iter().cloned().collect(),
    }
}

/// Runs [`RedactorDaemon`] with the given configuration, bearer key, and shutdown channel.
pub async fn run_daemon(
    config: CompiledConfig,
    agent_key: impl Into<String>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), RedactorError> {
    let mut daemon = RedactorDaemon::new(config, agent_key)?;
    daemon.run(shutdown).await
}

async fn wait_for_backoff_or_shutdown(
    delay: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        changed = shutdown.changed() => {
            changed.is_err() || *shutdown.borrow()
        }
        _ = tokio::time::sleep(delay) => {
            *shutdown.borrow()
        }
    }
}
