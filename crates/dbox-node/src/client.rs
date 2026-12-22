//! Synchronous and async-bridged HTTP client for the remote `dbox-server` PDP API.
//!
//! [`PdpClient`] handles authorization decisions (`/v1/decide`), audit event recording
//! (`/v1/record`), bounded background flushing of indeterminate outcomes, optional per-client
//! and per-call [`RequestEnvelope`] propagation, delegation/IFC management endpoints
//! (`/v1/delegate/root`, `/v1/task/{task_id}/close`, `/v1/agent/{agent_id}/epoch`,
//! `/v1/taint/*`), orchestrator handoff/message hooks, policy management (`/v1/policies`),
//! health checks (`/v1/health`), and audit event queries (`/v1/events`).

use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::io::{self, Read as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, AdvanceEpochRequest, AdvanceEpochResponse,
    ApiError, CloseTaskResponse, DEFAULT_TASK_ID, DecideRequest, DecideResponse, DecisionKind,
    DeclassifyRequest, DeclassifyResponse, EndorseRequest, EndorseResponse, EventsQuery,
    EventsResponse, GetPoliciesResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse,
    IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse,
    KIND_REQUEST, KIND_RESPONSE, NodeIdentity, PutPoliciesRequest, PutPoliciesResponse,
    RecordRequest, RecordResponse, RequestEnvelope, TaintStateQuery, TaintStateResponse,
    build_event, event_to_json,
};
use dogwood_language::{Event, Value};
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const INDETERMINATE_QUEUE_CAP: usize = 1024;
const PENDING_RECORDS_CAP: usize = 1024;
const RECORD_RETRY_BACKOFF: Duration = Duration::from_millis(100);
const DROP_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const EVENTS_MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;

/// Configuration for constructing a [`PdpClient`].
#[derive(Debug, Clone)]
pub struct PdpClientConfig {
    /// Base HTTP(S) URL of the `dbox-server` PDP (without query string or fragment).
    pub base_url: String,
    /// End-to-end per-request timeout for PDP HTTP calls.
    pub timeout: Duration,
    /// Requires interceptors to propagate recording errors, even if they allow warnings locally.
    pub strict_record: bool,
    /// Optional bearer token attached as `Authorization: Bearer <token>` on every PDP request.
    pub auth_token: Option<String>,
}

impl PdpClientConfig {
    /// Creates a [`PdpClientConfig`] with a 5-second timeout, non-strict recording, and no auth key.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            timeout: Duration::from_secs(5),
            strict_record: false,
            auth_token: None,
        }
    }

    /// Configures the Bearer Agent Key (or Admin Key) attached to PDP requests.
    pub fn with_agent_key(mut self, key: impl Into<String>) -> Self {
        self.auth_token = Some(key.into());
        self
    }
}

impl Default for PdpClientConfig {
    fn default() -> Self {
        Self::new("http://127.0.0.1:8080")
    }
}

/// Errors returned by [`PdpClient`] configuration and HTTP operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Client configuration (such as `base_url` or `auth_token`) failed validation.
    #[error("invalid pdp client config: {0}")]
    InvalidConfig(String),
    /// The HTTP request to the PDP timed out.
    #[error("pdp request timed out: {0}")]
    Timeout(String),
    /// A transport failure or lost audit history prevented the operation.
    #[error("pdp transport error: {0}")]
    Transport(String),
    /// The PDP returned a non-2xx HTTP status.
    #[error("pdp server error ({status} {code}): {message}")]
    ServerError {
        /// HTTP status code returned by the PDP.
        status: u16,
        /// Machine-readable error code from `ApiError` or synthetic `HTTP_<status>`.
        code: String,
        /// Human-readable error summary (bounded to 4 KiB for non-JSON responses).
        message: String,
        /// Optional diagnostic detail lines from `ApiError`.
        details: Vec<String>,
    },
    /// A 2xx response body could not be decoded into the expected wire type.
    #[error("invalid pdp response: {0}")]
    InvalidResponse(String),
}

struct DoneGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_all();
    }
}

#[derive(Default)]
struct DefaultEnvelope {
    delegation_permit: Option<String>,
    task_id: Option<String>,
}

type PendingRecordEntry = (Event, Option<RequestEnvelope>);

#[derive(Default)]
struct PendingRecords {
    queue: VecDeque<PendingRecordEntry>,
    dropped: u64,
    dropped_indeterminate: u64,
}

fn is_transient_record_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Timeout(_)
            | ClientError::Transport(_)
            | ClientError::ServerError {
                status: 429 | 500..=599,
                ..
            }
    )
}

fn buffer_pending_record(
    pending: &Mutex<PendingRecords>,
    event: Event,
    envelope: Option<RequestEnvelope>,
    indeterminate: bool,
) {
    let mut pending = pending.lock().unwrap_or_else(|e| e.into_inner());
    if pending.queue.len() < PENDING_RECORDS_CAP {
        pending.queue.push_back((event, envelope));
        return;
    }
    pending.dropped += 1;
    if indeterminate {
        pending.dropped_indeterminate += 1;
    }
    let dropped = pending.dropped;
    let indeterminate = pending.dropped_indeterminate;
    drop(pending);
    eprintln!(
        "dbox-node: pending audit queue full; dropped {dropped} outcomes ({indeterminate} indeterminate)"
    );
}

struct PdpClientInner {
    base_url: String,
    auth_header: Option<String>,
    agent: ureq::Agent,
    strict_record: bool,
    request_seq: AtomicU64,
    instance_nonce: u64,
    default_envelope: RwLock<DefaultEnvelope>,
    // The worker must share the queue without keeping its own sender alive.
    pending_records: Arc<Mutex<PendingRecords>>,
    flush_lock: Mutex<()>,
    flushed: AtomicBool,
    indeterminate_tx: Mutex<Option<SyncSender<PendingRecordEntry>>>,
    indeterminate_done: Arc<(Mutex<bool>, Condvar)>,
    indeterminate_worker: Mutex<Option<JoinHandle<()>>>,
}

impl PdpClientInner {
    fn pending(&self) -> std::sync::MutexGuard<'_, PendingRecords> {
        self.pending_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn flush_pending_records(&self, deadline: Option<Instant>) -> Result<(), ClientError> {
        // Only the flusher removes entries. Producers can append during network I/O.
        let _flush = if deadline.is_some() {
            // Shutdown must not wait for an ongoing decision's flush.
            let Ok(guard) = self.flush_lock.try_lock() else {
                return Ok(());
            };
            guard
        } else {
            self.flush_lock.lock().unwrap_or_else(|e| e.into_inner())
        };
        let mut first_perm_err = None;
        loop {
            let (event, envelope) = {
                let pending = self.pending();
                if pending.dropped > 0 {
                    return Err(ClientError::Transport(
                        "pending audit outcome records were dropped; failing closed".to_string(),
                    ));
                }
                let Some(entry) = pending.queue.front() else {
                    break;
                };
                entry.clone()
            };
            match send_record_once_or_connect_retry(
                &self.agent,
                &self.base_url,
                self.auth_header.as_deref(),
                &event,
                envelope.as_ref(),
                deadline,
            ) {
                Ok(_) => {
                    self.pending().queue.pop_front();
                }
                Err(err) if is_transient_record_error(&err) => {
                    return Err(err);
                }
                Err(err) => {
                    self.pending().queue.pop_front();
                    eprintln!(
                        "dbox-node: dropping pending audit outcome after permanent record error: {err}"
                    );
                    if self.strict_record && first_perm_err.is_none() {
                        first_perm_err = Some(err);
                    }
                }
            }
        }
        match first_perm_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn flush_indeterminate(&self, timeout: Duration) {
        if self.flushed.swap(true, Ordering::AcqRel) {
            return;
        }
        let deadline = Instant::now().checked_add(timeout);
        {
            let mut tx = self
                .indeterminate_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            tx.take();
        }

        let (lock, cvar) = &*self.indeterminate_done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*finished {
            let remaining = match deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => break,
                },
                None => Duration::from_secs(3600),
            };
            let (guard, wait_res) = cvar
                .wait_timeout(finished, remaining)
                .unwrap_or_else(|e| e.into_inner());
            finished = guard;
            if wait_res.timed_out() && deadline.is_some() {
                break;
            }
        }
        let is_done = *finished;
        drop(finished);

        if is_done {
            let handle = self
                .indeterminate_worker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(handle) = handle {
                let _ = handle.join();
            }
            if let Err(err) = self.flush_pending_records(deadline) {
                eprintln!("dbox-node: failed to flush pending audit outcomes: {err}");
            }
        }
    }
}

impl Drop for PdpClientInner {
    fn drop(&mut self) {
        self.flush_indeterminate(DROP_FLUSH_TIMEOUT);
    }
}

/// Thread-safe, cloneable HTTP client for a remote `dbox-server` PDP.
///
/// Clones share the connection pool, request IDs, background recorder and pending audit queue.
/// Dropping the last handle attempts a bounded flush of both queues.
#[derive(Clone)]
pub struct PdpClient {
    inner: Arc<PdpClientInner>,
}

impl PdpClient {
    /// Validates `config` and constructs a new [`PdpClient`].
    ///
    /// Rejects non-HTTP(S) URLs, missing hosts, URLs containing query strings or fragments, and
    /// empty or header-unsafe `auth_token` values with [`ClientError::InvalidConfig`].
    pub fn new(config: PdpClientConfig) -> Result<Self, ClientError> {
        let base_url = validate_and_normalize_base_url(&config.base_url)?;
        let auth_header = validate_auth_token(config.auth_token.as_deref())?;

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            // Workspace TLS crates (egress-gateway / reqwest) use ring rather than aws-lc-rs.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(config.timeout))
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let (tx, rx) = mpsc::sync_channel::<PendingRecordEntry>(INDETERMINATE_QUEUE_CAP);
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let pending_records = Arc::new(Mutex::new(PendingRecords::default()));
        let worker_pending = Arc::clone(&pending_records);

        let worker_agent = agent.clone();
        let worker_base_url = base_url.clone();
        let worker_auth_header = auth_header.clone();
        let worker_done = Arc::clone(&done);
        let spawn_res = thread::Builder::new()
            .name("dbox-indeterminate".to_string())
            .spawn(move || {
                let _guard = DoneGuard(worker_done);
                while let Ok((event, envelope)) = rx.recv() {
                    if let Err(err) = send_record_once_or_connect_retry(
                        &worker_agent,
                        &worker_base_url,
                        worker_auth_header.as_deref(),
                        &event,
                        envelope.as_ref(),
                        None,
                    ) {
                        if is_transient_record_error(&err) {
                            buffer_pending_record(&worker_pending, event, envelope, true);
                            eprintln!("dbox-node: failed to record indeterminate event: {err}");
                        } else {
                            eprintln!(
                                "dbox-node: dropping indeterminate event after permanent record error: {err}"
                            );
                        }
                    }
                }
            });

        let (indeterminate_tx, indeterminate_worker) = match spawn_res {
            Ok(handle) => (Some(tx), Some(handle)),
            Err(err) => {
                eprintln!("dbox-node: failed to spawn indeterminate worker thread: {err}");
                let mut finished = done.0.lock().unwrap_or_else(|e| e.into_inner());
                *finished = true;
                (None, None)
            }
        };

        Ok(Self {
            inner: Arc::new(PdpClientInner {
                base_url,
                auth_header,
                agent,
                strict_record: config.strict_record,
                request_seq: AtomicU64::new(0),
                instance_nonce: RandomState::new()
                    .hash_one((SystemTime::now(), std::process::id())),
                default_envelope: RwLock::new(DefaultEnvelope::default()),
                pending_records,
                flush_lock: Mutex::new(()),
                flushed: AtomicBool::new(false),
                indeterminate_tx: Mutex::new(indeterminate_tx),
                indeterminate_done: done,
                indeterminate_worker: Mutex::new(indeterminate_worker),
            }),
        })
    }

    /// Sets or clears the default chained-HMAC Delegation Permit attached to decisions and records.
    ///
    /// Shared across all clones of this [`PdpClient`]. Per-call envelopes passed to
    /// [`Self::decide_with_envelope_sync`] or [`Self::record_with_envelope_sync`] take precedence
    /// over this default when they specify their own `delegation_permit` field.
    pub fn set_delegation_permit(&self, permit: Option<String>) {
        let mut guard = self
            .inner
            .default_envelope
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.delegation_permit = permit;
    }

    /// Returns the currently configured default Delegation Permit, if any.
    pub fn delegation_permit(&self) -> Option<String> {
        self.inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .delegation_permit
            .clone()
    }

    /// Compatibility alias for [`Self::set_delegation_permit`].
    pub fn set_delegation_token(&self, token: Option<String>) {
        self.set_delegation_permit(token);
    }

    /// Compatibility alias for [`Self::delegation_permit`].
    pub fn delegation_token(&self) -> Option<String> {
        self.delegation_permit()
    }

    /// Sets or clears the default task identifier attached to decisions and records.
    ///
    /// Shared across all clones of this [`PdpClient`]. Per-call envelopes take precedence when
    /// they specify their own `task_id` field.
    pub fn set_task_id(&self, task_id: Option<String>) {
        let mut guard = self
            .inner
            .default_envelope
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.task_id = task_id;
    }

    /// Returns the currently configured default task identifier, if any.
    pub fn task_id(&self) -> Option<String> {
        self.inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .task_id
            .clone()
    }

    fn merge_envelope(&self, per_call: Option<RequestEnvelope>) -> Option<RequestEnvelope> {
        let defaults = self
            .inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut merged = per_call.unwrap_or_default();
        if merged.delegation_permit.is_none() {
            merged.delegation_permit = defaults.delegation_permit.clone();
        }
        if merged.task_id.is_none() {
            merged.task_id = defaults.task_id.clone();
        }
        drop(defaults);
        if merged.is_empty() {
            None
        } else {
            Some(merged)
        }
    }

    /// Returns whether outcome recording failures should surface as errors to callers.
    pub fn strict_record(&self) -> bool {
        self.inner.strict_record
    }

    /// Returns the number of unconfirmed outcomes queued for replay across all client clones.
    ///
    /// Excludes dropped events and work still in the background recorder's channel.
    pub fn pending_record_count(&self) -> usize {
        self.inner.pending().queue.len()
    }

    /// Generates an ID from `agent_id`, the PID, a random client nonce and a shared sequence.
    pub fn next_request_id(&self, agent_id: &str) -> String {
        let seq = self.inner.request_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!(
            "{agent_id}-{}-{:016x}-{seq}",
            std::process::id(),
            self.inner.instance_nonce
        )
    }

    /// Synchronously evaluates `event` against the PDP via `POST /v1/decide`.
    ///
    /// Automatically attaches the client's default `delegation` token and `task_id` when set.
    /// Returns an error without sending the decision request if pending outcomes cannot
    /// be replayed or the queue has overflowed. Policy denials are successful responses.
    pub fn decide_sync(&self, event: &Event) -> Result<DecideResponse, ClientError> {
        self.decide_with_envelope_sync(event, None)
    }

    /// Synchronously evaluates `event` with an optional per-call [`RequestEnvelope`] via
    /// `POST /v1/decide`.
    ///
    /// Fields present in `envelope` take precedence; missing `delegation` or `task_id` fields
    /// fall back to the client defaults configured via [`Self::set_delegation_token`] and
    /// [`Self::set_task_id`]. If all envelope fields are `None`, the `envelope` wire key is
    /// omitted.
    pub fn decide_with_envelope_sync(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<DecideResponse, ClientError> {
        self.inner.flush_pending_records(None)?;
        let url = self.url("/v1/decide");
        let body = DecideRequest {
            event: event_to_json(event),
            envelope: self.merge_envelope(envelope),
        };
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &body,
        )
    }

    /// Asynchronously evaluates `event` against the PDP via `POST /v1/decide` on a blocking thread.
    ///
    /// Uses the same replay, default-envelope, and failure semantics as [`Self::decide_sync`].
    pub async fn decide_async(&self, event: Event) -> Result<DecideResponse, ClientError> {
        self.decide_with_envelope_async(event, None).await
    }

    /// Asynchronously evaluates `event` with an optional per-call [`RequestEnvelope`] via
    /// `POST /v1/decide` on a blocking thread.
    ///
    /// Uses the same replay, envelope-merging, and failure semantics as
    /// [`Self::decide_with_envelope_sync`].
    pub async fn decide_with_envelope_async(
        &self,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<DecideResponse, ClientError> {
        let client = self.clone();
        tokio::task::spawn_blocking(move || client.decide_with_envelope_sync(&event, envelope))
            .await
            .map_err(|err| ClientError::Transport(format!("blocking pdp task failed: {err}")))?
    }

    /// Records an outcome via `POST /v1/record`, retrying once only on pre-send failures.
    ///
    /// Automatically attaches the client's default `delegation` token and `task_id` when set.
    /// Returns the original error and queues unconfirmed outcomes (with their merged envelope)
    /// for replay before the next decision on transient errors (timeouts, transport failures,
    /// HTTP 429, or 5xx). Permanent errors skip replay.
    pub fn record_sync(&self, event: &Event) -> Result<RecordResponse, ClientError> {
        self.record_with_envelope_sync(event, None)
    }

    /// Records an outcome with an optional per-call [`RequestEnvelope`] via `POST /v1/record`.
    ///
    /// Retries once only on pre-send failures. On transient errors, buffers `(event, merged_envelope)`
    /// for replay before subsequent decisions so sideband metadata (`file_meta`, `move_id`,
    /// `delegation`, etc.) is preserved across retries.
    pub fn record_with_envelope_sync(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<RecordResponse, ClientError> {
        let envelope = self.merge_envelope(envelope);
        match send_record_once_or_connect_retry(
            &self.inner.agent,
            &self.inner.base_url,
            self.inner.auth_header.as_deref(),
            event,
            envelope.as_ref(),
            None,
        ) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                if is_transient_record_error(&err) {
                    buffer_pending_record(
                        &self.inner.pending_records,
                        event.clone(),
                        envelope,
                        false,
                    );
                }
                Err(err)
            }
        }
    }

    /// Asynchronously records a post-execution audit `event` via `POST /v1/record` on a blocking thread.
    pub async fn record_async(&self, event: Event) -> Result<RecordResponse, ClientError> {
        self.record_with_envelope_async(event, None).await
    }

    /// Asynchronously records a post-execution audit `event` with an optional per-call
    /// [`RequestEnvelope`] via `POST /v1/record` on a blocking thread.
    pub async fn record_with_envelope_async(
        &self,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<RecordResponse, ClientError> {
        let client = self.clone();
        tokio::task::spawn_blocking(move || client.record_with_envelope_sync(&event, envelope))
            .await
            .map_err(|err| ClientError::Transport(format!("blocking pdp task failed: {err}")))?
    }

    /// Enqueues an indeterminate outcome event onto the bounded background recorder without blocking.
    ///
    /// Snapshots the client's current default `delegation` and `task_id` into the queued envelope.
    /// A full or closed channel routes the outcome to the pending audit queue. Overflow
    /// of that queue permanently blocks further decisions for this client and its clones.
    pub fn enqueue_indeterminate(&self, event: Event) {
        self.enqueue_indeterminate_with_envelope(event, None);
    }

    /// Enqueues an indeterminate outcome event with an optional per-call [`RequestEnvelope`] onto
    /// the bounded background recorder without blocking.
    ///
    /// Merges the per-call envelope with the client's current default `delegation` and `task_id`
    /// at enqueue time so later mutations do not alter pending outcomes.
    pub fn enqueue_indeterminate_with_envelope(
        &self,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) {
        let envelope = self.merge_envelope(envelope);
        let guard = self
            .inner
            .indeterminate_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = match guard.as_ref() {
            Some(tx) => match tx.try_send((event, envelope)) {
                Ok(()) => return,
                Err(TrySendError::Full(entry) | TrySendError::Disconnected(entry)) => entry,
            },
            None => (event, envelope),
        };
        drop(guard);
        buffer_pending_record(&self.inner.pending_records, entry.0, entry.1, true);
    }

    /// Issues a signed root delegation token via `POST /v1/delegate/root`.
    pub fn issue_delegation_root(
        &self,
        req: &IssueDelegationRequest,
    ) -> Result<IssueDelegationResponse, ClientError> {
        let url = self.url("/v1/delegate/root");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
    }

    /// Closes a delegation task and invalidates its active obligations/tokens via
    /// `POST /v1/task/{task_id}/close`.
    pub fn close_task(&self, task_id: &str) -> Result<CloseTaskResponse, ClientError> {
        let encoded_id = validate_and_encode_path_segment("task_id", task_id)?;
        let url = self.url(&format!("/v1/task/{encoded_id}/close"));
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &serde_json::json!({}),
        )
    }

    /// Advances an agent's LLM context epoch to start a fresh taint state via
    /// `POST /v1/agent/{agent_id}/epoch`.
    pub fn advance_epoch(
        &self,
        agent_id: &str,
        task_id: Option<String>,
    ) -> Result<AdvanceEpochResponse, ClientError> {
        let encoded_id = validate_and_encode_path_segment("agent_id", agent_id)?;
        let url = self.url(&format!("/v1/agent/{encoded_id}/epoch"));
        let body = AdvanceEpochRequest { task_id };
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &body,
        )
    }

    /// Issues a single-use signed Release Approval for declassification or endorsement via
    /// `POST /v1/approvals`.
    pub fn issue_approval(
        &self,
        req: &IssueApprovalRequest,
    ) -> Result<IssueApprovalResponse, ClientError> {
        let url = self.url("/v1/approvals");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
    }

    /// Requests controlled confidentiality declassification of a content-addressed data object
    /// via `POST /v1/taint/declassify`.
    pub fn declassify(&self, req: &DeclassifyRequest) -> Result<DeclassifyResponse, ClientError> {
        let url = self.url("/v1/taint/declassify");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
    }

    /// Requests controlled integrity endorsement of a content-addressed data object via
    /// `POST /v1/taint/endorse`.
    pub fn endorse(&self, req: &EndorseRequest) -> Result<EndorseResponse, ClientError> {
        let url = self.url("/v1/taint/endorse");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
    }

    /// Queries the PDP's taint tracking summary via `GET /v1/taint/state` with optional
    /// `agent_id` and `task_id` query filters.
    pub fn query_taint_state(
        &self,
        query: &TaintStateQuery,
    ) -> Result<TaintStateResponse, ClientError> {
        let mut url = self.url("/v1/taint/state");
        let mut sep = '?';
        if let Some(ref agent_id) = query.agent_id {
            let _ = write!(&mut url, "{sep}agent_id={}", percent_encode(agent_id));
            sep = '&';
        }
        if let Some(ref task_id) = query.task_id {
            let _ = write!(&mut url, "{sep}task_id={}", percent_encode(task_id));
        }
        get_json(&self.inner.agent, &url, self.inner.auth_header.as_deref())
    }

    /// Queries the PDP's current global taint tracking summary via `GET /v1/taint/state`.
    pub fn taint_state(&self) -> Result<TaintStateResponse, ClientError> {
        self.query_taint_state(&TaintStateQuery::default())
    }

    /// Authorizes and records an orchestrator `agent:handoff` edge from `from` to `(to_agent, to_group)`.
    ///
    /// Constructs a Dogwood `agent:handoff::request` event with a fresh `message_id`, optional
    /// downstream attenuated `child_delegation_token`, and optional `content_sha256`, then calls
    /// [`Self::decide_with_envelope_sync`]. When allowed, immediately records the matching
    /// `agent:handoff::response` event via [`Self::record_with_envelope_sync`] before returning.
    pub fn handoff(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        child_delegation_token: Option<String>,
        content_sha256: Option<String>,
    ) -> Result<DecideResponse, ClientError> {
        let request_id = self.next_request_id(&from.agent_id);
        let mut inputs = vec![
            ("from_agent", Value::String(from.agent_id.clone())),
            ("to_agent", Value::String(to_agent.to_string())),
            ("to_group", Value::String(to_group.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("session_id", Value::String(task_id.to_string())),
            ("direction", Value::String("forward".to_string())),
            ("message_id", Value::String(request_id.clone())),
        ];
        if let Some(ref digest) = content_sha256 {
            inputs.push(("content_sha256", Value::String(digest.clone())));
        }
        let envelope = RequestEnvelope {
            delegation_permit: child_delegation_token,
            task_id: Some(task_id.to_string()),
            content_sha256,
            ..Default::default()
        };
        let req_event = build_event(
            from,
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            &request_id,
            &inputs,
            None,
        );
        let resp = self.decide_with_envelope_sync(&req_event, Some(envelope.clone()))?;
        if resp.decision == DecisionKind::Allow {
            let rec_event = build_event(
                from,
                ACTION_AGENT_HANDOFF,
                KIND_RESPONSE,
                &request_id,
                &inputs,
                None,
            );
            self.record_with_envelope_sync(&rec_event, Some(envelope))?;
        }
        Ok(resp)
    }

    /// Authorizes and records an orchestrator `agent:handoff` edge bound to `payload` bytes.
    ///
    /// Computes the SHA-256 digest of `payload` inside the node PEP via [`compute_payload_sha256`],
    /// forwards it to [`Self::handoff`], and returns both the PDP decision and the PEP-computed
    /// digest so receivers can verify received bytes with [`verify_payload_sha256`].
    pub fn handoff_payload(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        child_delegation_token: Option<String>,
        payload: &[u8],
    ) -> Result<(DecideResponse, String), ClientError> {
        let sha = compute_payload_sha256(payload);
        let resp = self.handoff(
            from,
            to_agent,
            to_group,
            task_id,
            child_delegation_token,
            Some(sha.clone()),
        )?;
        Ok((resp, sha))
    }

    /// Authorizes and records an orchestrator `agent:message` edge from `from` to `(to_agent, to_group)`.
    ///
    /// Supports optional named `channel`, content hash binding (`content_sha256`), and
    /// low-bandwidth open-channel enum cardinality (`typed_enum_size`). For closed-enum typed
    /// channels declaring `enum_values` (such as `task-status`), use
    /// [`Self::send_typed_message_value`]. Calls [`Self::decide_with_envelope_sync`] first, and
    /// when allowed, records the matching `agent:message::response` event via
    /// [`Self::record_with_envelope_sync`] with the identical envelope before returning.
    #[allow(clippy::too_many_arguments)]
    pub fn send_agent_message(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        channel: Option<&str>,
        content_sha256: Option<String>,
        typed_enum_size: Option<u32>,
    ) -> Result<DecideResponse, ClientError> {
        self.send_agent_message_inner(
            from,
            to_agent,
            to_group,
            task_id,
            channel,
            content_sha256,
            typed_enum_size,
            None,
        )
    }

    /// Authorizes and records an `agent:message` over a closed-enum typed channel, sending both
    /// `typed_enum_value` and optional `typed_enum_size` on the identical [`RequestEnvelope`]
    /// for both `/v1/decide` and `/v1/record`.
    #[allow(clippy::too_many_arguments)]
    pub fn send_typed_message_value(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        channel: &str,
        enum_value: &str,
        typed_enum_size: Option<u32>,
        content_sha256: Option<String>,
    ) -> Result<DecideResponse, ClientError> {
        let ch = channel.trim();
        if ch.is_empty() {
            return Err(ClientError::InvalidConfig(
                "typed_channel must not be empty".to_string(),
            ));
        }
        let val = enum_value.trim();
        if val.is_empty() {
            return Err(ClientError::InvalidConfig(
                "typed_enum_value must not be empty".to_string(),
            ));
        }
        self.send_agent_message_inner(
            from,
            to_agent,
            to_group,
            task_id,
            Some(ch),
            content_sha256,
            typed_enum_size,
            Some(val.to_string()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_agent_message_inner(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        channel: Option<&str>,
        content_sha256: Option<String>,
        typed_enum_size: Option<u32>,
        typed_enum_value: Option<String>,
    ) -> Result<DecideResponse, ClientError> {
        let request_id = self.next_request_id(&from.agent_id);
        let mut inputs = vec![
            ("from_agent", Value::String(from.agent_id.clone())),
            ("to_agent", Value::String(to_agent.to_string())),
            ("to_group", Value::String(to_group.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("session_id", Value::String(task_id.to_string())),
            ("message_id", Value::String(request_id.clone())),
        ];
        if let Some(ch) = channel {
            inputs.push(("channel", Value::String(ch.to_string())));
        }
        if let Some(ref digest) = content_sha256 {
            inputs.push(("content_sha256", Value::String(digest.clone())));
        }
        let envelope = RequestEnvelope {
            task_id: Some(task_id.to_string()),
            content_sha256,
            typed_channel: channel.map(str::to_string),
            typed_enum_size,
            typed_enum_value,
            ..Default::default()
        };
        let req_event = build_event(
            from,
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            &request_id,
            &inputs,
            None,
        );
        let resp = self.decide_with_envelope_sync(&req_event, Some(envelope.clone()))?;
        if resp.decision == DecisionKind::Allow {
            let rec_event = build_event(
                from,
                ACTION_AGENT_MESSAGE,
                KIND_RESPONSE,
                &request_id,
                &inputs,
                None,
            );
            self.record_with_envelope_sync(&rec_event, Some(envelope))?;
        }
        Ok(resp)
    }

    /// Authorizes and records an `agent:message` edge bound to `payload` bytes.
    ///
    /// Computes the SHA-256 digest of `payload` inside the node PEP via [`compute_payload_sha256`]
    /// and binds it to both `envelope.content_sha256` and `input.content_sha256`. When `task_id`
    /// is `None` or empty, falls back to the client's default task identifier or `"default"`.
    pub fn send_agent_message_payload(
        &self,
        from: &NodeIdentity,
        to_agent: &str,
        to_group: &str,
        task_id: Option<&str>,
        payload: &[u8],
    ) -> Result<(DecideResponse, String), ClientError> {
        let resolved_task_id = task_id
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .or_else(|| self.task_id().filter(|id| !id.is_empty()))
            .unwrap_or_else(|| DEFAULT_TASK_ID.to_string());
        let sha = compute_payload_sha256(payload);
        let resp = self.send_agent_message(
            from,
            to_agent,
            to_group,
            &resolved_task_id,
            None,
            Some(sha.clone()),
            None,
        )?;
        Ok((resp, sha))
    }

    /// Sends an agent liveness and metadata heartbeat to the PDP via `POST /v1/agents/heartbeat`.
    pub fn send_heartbeat(&self, req: &HeartbeatRequest) -> Result<HeartbeatResponse, ClientError> {
        let url = self.url("/v1/agents/heartbeat");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
    }

    /// Queries PDP liveness and policy generation metadata via `GET /v1/health`.
    pub fn health(&self) -> Result<HealthResponse, ClientError> {
        let url = self.url("/v1/health");
        get_json(&self.inner.agent, &url, self.inner.auth_header.as_deref())
    }

    /// Fetches the active Dogwood policy source and metadata via `GET /v1/policies`.
    pub fn get_policies(&self) -> Result<GetPoliciesResponse, ClientError> {
        let url = self.url("/v1/policies");
        get_json(&self.inner.agent, &url, self.inner.auth_header.as_deref())
    }

    /// Replaces the active Dogwood policy set via `PUT /v1/policies`.
    pub fn put_policies(&self, source: String) -> Result<PutPoliciesResponse, ClientError> {
        let url = self.url("/v1/policies");
        let body = PutPoliciesRequest::new(source);
        put_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &body,
        )
    }

    /// Queries retained audit events from the PDP via `GET /v1/events`.
    pub fn query_events(&self, q: &EventsQuery) -> Result<EventsResponse, ClientError> {
        let url = self.url("/v1/events");
        let mut req = apply_auth(
            self.inner.agent.get(url.as_str()),
            self.inner.auth_header.as_deref(),
        );
        if let Some(group_id) = &q.group_id {
            req = req.query("group_id", group_id);
        }
        if let Some(agent_id) = &q.agent_id {
            req = req.query("agent_id", agent_id);
        }
        if let Some(action) = &q.action {
            req = req.query("action", action);
        }
        if let Some(kind) = &q.kind {
            req = req.query("kind", kind);
        }
        if let Some(since_offset) = q.since_offset {
            req = req.query("since_offset", since_offset.to_string());
        }
        if let Some(limit) = q.limit {
            req = req.query("limit", limit.to_string());
        }
        let resp = req.call().map_err(map_ureq_error)?;
        decode_response_with_limit(resp, EVENTS_MAX_RESPONSE_BYTES)
    }

    /// Closes the background queue, waits for the worker and uses the remaining `timeout`
    /// budget to replay pending outcomes.
    ///
    /// Subsequent calls (including the final [`Drop`] of the client) are no-ops so callers never
    /// pay the drain wait more than once.
    pub fn flush_indeterminate(&self, timeout: Duration) {
        self.inner.flush_indeterminate(timeout);
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.inner.base_url)
    }
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `payload`.
pub fn compute_payload_sha256(payload: &[u8]) -> String {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        unreachable!("TLS13_AES_128_GCM_SHA256 is always a TLS 1.3 suite");
    };
    let mut ctx = suite.common.hash_provider.start();
    ctx.update(payload);
    let digest = ctx.finish();
    let mut hex_out = String::with_capacity(digest.as_ref().len() * 2);
    for &byte in digest.as_ref() {
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    hex_out
}

/// Verifies that `payload` matches `expected_sha256` using constant-time comparison.
///
/// Accepts valid 64-character ASCII hexadecimal digests (case-insensitive) and rejects any
/// non-64-character or non-hexadecimal input.
pub fn verify_payload_sha256(expected_sha256: &str, payload: &[u8]) -> bool {
    let expected = expected_sha256.as_bytes();
    if expected.len() != 64 {
        return false;
    }
    let actual = compute_payload_sha256(payload);
    let mut diff = 0u8;
    let mut invalid = false;
    for (&e, &a) in expected.iter().zip(actual.as_bytes().iter()) {
        let normalized = match e {
            b'0'..=b'9' | b'a'..=b'f' => e,
            b'A'..=b'F' => e + (b'a' - b'A'),
            _ => {
                invalid = true;
                0
            }
        };
        diff |= normalized ^ a;
    }
    !invalid && diff == 0
}

fn validate_and_normalize_base_url(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        ClientError::InvalidConfig(format!("invalid pdp base_url '{trimmed}': {err}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ClientError::InvalidConfig(format!(
            "unsupported pdp base_url scheme '{}': expected http or https",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ClientError::InvalidConfig(format!(
            "pdp base_url '{trimmed}' must include a host"
        )));
    }
    if parsed.query().is_some() {
        return Err(ClientError::InvalidConfig(
            "pdp base_url must not contain a query string".to_string(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ClientError::InvalidConfig(
            "pdp base_url must not contain a fragment".to_string(),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn validate_auth_token(token: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(token) = token else {
        return Ok(None);
    };
    if token.trim().is_empty() {
        return Err(ClientError::InvalidConfig(
            "auth_token must not be empty or whitespace".to_string(),
        ));
    }
    let header = format!("Bearer {token}");
    ureq::http::HeaderValue::from_str(&header).map_err(|err| {
        ClientError::InvalidConfig(format!(
            "auth_token contains invalid header characters: {err}"
        ))
    })?;
    Ok(Some(header))
}

fn apply_auth<B>(
    req: ureq::RequestBuilder<B>,
    auth_header: Option<&str>,
) -> ureq::RequestBuilder<B> {
    match auth_header {
        Some(value) => req.header("authorization", value),
        None => req,
    }
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn validate_and_encode_path_segment(label: &str, value: &str) -> Result<String, ClientError> {
    if value.trim().is_empty() {
        return Err(ClientError::InvalidConfig(format!(
            "{label} must not be empty or whitespace"
        )));
    }
    Ok(percent_encode(value))
}

fn send_record_once_or_connect_retry(
    agent: &ureq::Agent,
    base_url: &str,
    auth_header: Option<&str>,
    event: &Event,
    envelope: Option<&RequestEnvelope>,
    deadline: Option<Instant>,
) -> Result<RecordResponse, ClientError> {
    let url = format!("{base_url}/v1/record");
    let body = RecordRequest {
        event: event_to_json(event),
        envelope: envelope.cloned(),
    };
    let send = || {
        // A connection failure after a redirect would not prove the first POST was unsent.
        let mut config = apply_auth(agent.post(url.as_str()), auth_header)
            .config()
            .max_redirects(0);
        if let Some(end) = deadline {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Global));
            }
            let timeout = agent.config().timeouts().global.unwrap_or(remaining);
            config = config.timeout_global(Some(timeout.min(remaining)));
        }
        config.build().send_json(&body)
    };
    let resp = retry_connect(send, deadline).map_err(map_ureq_error)?;
    decode_response(resp)
}

fn retry_connect<T>(
    mut send: impl FnMut() -> Result<T, ureq::Error>,
    deadline: Option<Instant>,
) -> Result<T, ureq::Error> {
    let result = send();
    if result.as_ref().is_err_and(is_connect_before_send)
        && deadline
            .is_none_or(|end| end.saturating_duration_since(Instant::now()) > RECORD_RETRY_BACKOFF)
    {
        thread::sleep(RECORD_RETRY_BACKOFF);
        return send();
    }
    result
}

fn is_connect_before_send(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
        ureq::Error::Io(err) => err.kind() == io::ErrorKind::ConnectionRefused,
        _ => false,
    }
}

fn get_json<T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
) -> Result<T, ClientError> {
    let resp = apply_auth(agent.get(url), auth_header)
        .call()
        .map_err(map_ureq_error)?;
    decode_response(resp)
}

fn post_json<B: Serialize, T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
    body: &B,
) -> Result<T, ClientError> {
    let resp = apply_auth(agent.post(url), auth_header)
        .send_json(body)
        .map_err(map_ureq_error)?;
    decode_response(resp)
}

fn put_json<B: Serialize, T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
    body: &B,
) -> Result<T, ClientError> {
    let resp = apply_auth(agent.put(url), auth_header)
        .send_json(body)
        .map_err(map_ureq_error)?;
    decode_response(resp)
}

fn decode_response<T: DeserializeOwned>(
    resp: ureq::http::Response<ureq::Body>,
) -> Result<T, ClientError> {
    decode_response_with_limit(resp, DEFAULT_MAX_RESPONSE_BYTES)
}

fn decode_response_with_limit<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
    max_bytes: u64,
) -> Result<T, ClientError> {
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let mut limited = Vec::new();
        let mut reader = resp
            .body_mut()
            .as_reader()
            .take((MAX_ERROR_BODY_BYTES as u64) + 1);
        let _ = reader.read_to_end(&mut limited);
        let truncated = limited.len() > MAX_ERROR_BODY_BYTES;
        if truncated {
            limited.truncate(MAX_ERROR_BODY_BYTES);
        }
        if !truncated && let Ok(api_err) = serde_json::from_slice::<ApiError>(&limited) {
            return Err(ClientError::ServerError {
                status,
                code: api_err.error.code,
                message: api_err.error.message,
                details: api_err.error.details,
            });
        }
        let body_text = truncate_error_message(&limited, truncated);
        return Err(ClientError::ServerError {
            status,
            code: format!("HTTP_{status}"),
            message: if body_text.is_empty() {
                format!("pdp returned HTTP {status}")
            } else {
                body_text
            },
            details: Vec::new(),
        });
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(max_bytes)
        .read_to_vec()
        .map_err(map_ureq_error)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        ClientError::InvalidResponse(format!("failed to decode JSON response: {err}"))
    })
}

fn truncate_error_message(bytes: &[u8], was_truncated: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if !was_truncated && trimmed.len() <= MAX_ERROR_BODY_BYTES {
        return trimmed.to_string();
    }
    const SUFFIX: &str = "...(truncated)";
    let max_prefix = MAX_ERROR_BODY_BYTES.saturating_sub(SUFFIX.len());
    let mut end = trimmed.len().min(max_prefix);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &trimmed[..end])
}

fn map_ureq_error(err: ureq::Error) -> ClientError {
    match err {
        ureq::Error::Timeout(timeout) => ClientError::Timeout(timeout.to_string()),
        ureq::Error::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut => {
            ClientError::Timeout(io_err.to_string())
        }
        other => ClientError::Transport(other.to_string()),
    }
}

/// Client tests and mock PDP utilities shared with the egress tests.
#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use dbox_proto::{
        ACTION_FS_READ, FS_READ_OPERATION_TYPE, FileObjectMeta, PrincipalTaintSummary, TaintLabel,
        entity_value,
    };

    use super::*;

    /// Successful decision body for the node's mock PDP.
    pub(crate) const ALLOW: &str =
        r#"{"decision":"allow","ts_ns":1,"request_id":"req-1","generation":1,"policy_hash":"h"}"#;
    /// Denial decision body for the node's mock PDP.
    pub(crate) const DENY: &str = r#"{"decision":"deny","ts_ns":1,"request_id":"req-1","generation":1,"policy_hash":"h","determining_policies":[{"id":"forbid_rule","revision":"1"}]}"#;
    /// Successful record body for the node's mock PDP.
    pub(crate) const RECORDED: &str = r#"{"recorded":true,"ts_ns":200,"offset":7}"#;

    fn sample_event(kind: &str) -> Event {
        let id = NodeIdentity::new("agent-a", "default");
        build_event(
            &id,
            ACTION_FS_READ,
            kind,
            "req-1",
            &[
                ("path", Value::String("~/a.txt".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
    }

    fn read_http_request_with_body(stream: &mut TcpStream) -> (String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "unexpected EOF before HTTP headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body_end = (header_end + content_len).min(buf.len());
        let body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
        (headers, body)
    }

    fn read_http_request(stream: &mut TcpStream) -> String {
        read_http_request_with_body(stream).0
    }

    fn spawn_mock_server_raw_with_bodies(
        responses: Vec<(u16, String, String)>,
    ) -> (String, JoinHandle<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut captured = Vec::with_capacity(responses.len());
            for (status, content_type, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let req = read_http_request_with_body(&mut stream);
                captured.push(req);
                let reply = format!(
                    "HTTP/1.1 {status} TEST\r\n\
                     Content-Type: {content_type}\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n\
                     {body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });
        (format!("http://{addr}"), handle)
    }

    fn spawn_mock_server_raw(
        responses: Vec<(u16, String, String)>,
    ) -> (String, JoinHandle<Vec<String>>) {
        let (base_url, handle) = spawn_mock_server_raw_with_bodies(responses);
        let mapped = thread::spawn(move || {
            handle
                .join()
                .unwrap()
                .into_iter()
                .map(|(headers, _)| headers)
                .collect()
        });
        (base_url, mapped)
    }

    /// Serves JSON replies in order and captures `(headers, body)` for each HTTP request.
    pub(crate) fn spawn_mock_server_capture(
        responses: Vec<(u16, String)>,
    ) -> (String, JoinHandle<Vec<(String, String)>>) {
        let raw = responses
            .into_iter()
            .map(|(status, body)| (status, "application/json".to_string(), body))
            .collect();
        spawn_mock_server_raw_with_bodies(raw)
    }

    /// Serves JSON replies in order and captures each HTTP request line.
    pub(crate) fn spawn_mock_server(
        responses: Vec<(u16, String)>,
    ) -> (String, JoinHandle<Vec<String>>) {
        let raw = responses
            .into_iter()
            .map(|(status, body)| (status, "application/json".to_string(), body))
            .collect();
        let (base_url, handle) = spawn_mock_server_raw(raw);
        let mapped = thread::spawn(move || {
            handle
                .join()
                .unwrap()
                .into_iter()
                .map(|headers| headers.lines().next().unwrap_or("").to_string())
                .collect()
        });
        (base_url, mapped)
    }

    #[test]
    fn new_validates_base_url_and_auth_token() {
        for bad_url in [
            "",
            "   ",
            "127.0.0.1:8080",
            "ftp://127.0.0.1:8080",
            concat!("file:", "//", "/etc/passwd"),
            "http://",
            "http://127.0.0.1:8080?token=1",
            "http://127.0.0.1:8080#section",
        ] {
            assert!(
                matches!(
                    PdpClient::new(PdpClientConfig::new(bad_url)),
                    Err(ClientError::InvalidConfig(_))
                ),
                "expected InvalidConfig for base_url={bad_url:?}"
            );
        }

        let normalized = PdpClient::new(PdpClientConfig::new("  http://127.0.0.1:8080/api///  "))
            .expect("valid http url");
        assert_eq!(
            normalized.url("/v1/health"),
            "http://127.0.0.1:8080/api/v1/health"
        );

        let https = PdpClient::new(PdpClientConfig::new("https://pdp.example.com/"))
            .expect("valid https url");
        assert_eq!(https.url("/v1/decide"), "https://pdp.example.com/v1/decide");

        for bad_token in ["", "   ", "abc\r\nX-Injected: 1", "abc\ndef"] {
            let mut cfg = PdpClientConfig::new("http://127.0.0.1:8080");
            cfg.auth_token = Some(bad_token.to_string());
            assert!(
                matches!(PdpClient::new(cfg), Err(ClientError::InvalidConfig(_))),
                "expected InvalidConfig for auth_token={bad_token:?}"
            );
        }
    }

    #[test]
    fn next_request_id_is_monotonic_and_namespaced() {
        let client = PdpClient::new(PdpClientConfig::default()).unwrap();
        let other = PdpClient::new(PdpClientConfig::default()).unwrap();
        let pid = std::process::id();
        let nonce = client.inner.instance_nonce;
        let first = client.next_request_id("agent-x");
        assert_eq!(first, format!("agent-x-{pid}-{nonce:016x}-1"));
        assert_ne!(first, other.next_request_id("agent-x"));
        assert_eq!(
            client.clone().next_request_id("agent-x"),
            format!("agent-x-{pid}-{nonce:016x}-2")
        );
    }

    #[test]
    fn decide_maps_allow_invalid_json_and_api_errors() {
        let ok_body = serde_json::to_string(&DecideResponse {
            decision: DecisionKind::Allow,
            ts_ns: 100,
            request_id: "req-1".to_string(),
            generation: 1,
            policy_hash: "abc".to_string(),
            model_hash: String::new(),
            determining_policies: Vec::new(),
            errors: Vec::new(),
            taint_version: None,
            delegation_task_id: None,
            ro_runtime_cacheable: false,
        })
        .unwrap();
        let bad_decision = r#"{"decision":"maybe","ts_ns":100,"request_id":"req-1","generation":1,"policy_hash":"abc"}"#.to_string();
        let api_err = serde_json::to_string(&ApiError::with_details(
            "POLICY_VALIDATION_ERROR",
            "bad policy",
            vec!["detail-1".to_string()],
        ))
        .unwrap();

        let (base_url, handle) =
            spawn_mock_server(vec![(200, ok_body), (200, bad_decision), (400, api_err)]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let event = sample_event(KIND_REQUEST);

        let allowed = client.decide_sync(&event).unwrap();
        assert_eq!(allowed.decision, DecisionKind::Allow);

        assert!(matches!(
            client.decide_sync(&event),
            Err(ClientError::InvalidResponse(_))
        ));

        match client.decide_sync(&event) {
            Err(ClientError::ServerError {
                status,
                code,
                message,
                details,
            }) => {
                assert_eq!(status, 400);
                assert_eq!(code, "POLICY_VALIDATION_ERROR");
                assert_eq!(message, "bad policy");
                assert_eq!(details, vec!["detail-1".to_string()]);
            }
            other => panic!("expected ServerError, got {other:?}"),
        }

        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn record_timeout_after_receipt_does_not_resend() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = PdpClient::new(PdpClientConfig {
            base_url: format!("http://{}", listener.local_addr().unwrap()),
            timeout: Duration::from_millis(300),
            ..Default::default()
        })
        .unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_http_request(&mut stream).starts_with("POST /v1/record "));
            // Keep the first connection open without replying until record_sync returns.
            (listener, stream)
        });
        assert!(matches!(
            client.record_sync(&sample_event(KIND_RESPONSE)),
            Err(ClientError::Timeout(_))
        ));
        let (listener, _stream) = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(client.pending_record_count(), 1);
        client.flush_indeterminate(Duration::ZERO);
    }

    #[test]
    fn only_pre_send_failures_allow_one_retry() {
        let mut attempts = 0;
        let result = retry_connect(
            || {
                attempts += 1;
                Err::<(), _>(ureq::Error::Io(io::ErrorKind::ConnectionRefused.into()))
            },
            None,
        );
        assert!(result.is_err());
        assert_eq!(attempts, 2);
        for error in [
            ureq::Error::HostNotFound,
            ureq::Error::ConnectionFailed,
            ureq::Error::Timeout(ureq::Timeout::Resolve),
            ureq::Error::Timeout(ureq::Timeout::Connect),
        ] {
            assert!(is_connect_before_send(&error));
        }
        for error in [
            ureq::Error::Timeout(ureq::Timeout::Global),
            ureq::Error::Timeout(ureq::Timeout::PerRead),
            ureq::Error::Timeout(ureq::Timeout::PerWrite),
            ureq::Error::Timeout(ureq::Timeout::PerCall),
            ureq::Error::Timeout(ureq::Timeout::SendRequest),
            ureq::Error::Io(io::ErrorKind::ConnectionReset.into()),
            ureq::Error::StatusCode(503),
        ] {
            assert!(!is_connect_before_send(&error));
        }
    }

    #[test]
    fn failed_replay_blocks_decide_until_recovery() {
        let (base_url, handle) = spawn_mock_server(vec![
            (503, "busy".into()),
            (429, "limited".into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let request = sample_event(KIND_REQUEST);
        assert!(matches!(
            client.record_sync(&sample_event(KIND_RESPONSE)),
            Err(ClientError::ServerError { status: 503, .. })
        ));
        assert_eq!(client.pending_record_count(), 1);
        assert!(matches!(
            client.decide_sync(&request),
            Err(ClientError::ServerError { status: 429, .. })
        ));
        assert_eq!(client.pending_record_count(), 1);
        assert_eq!(
            client.clone().decide_sync(&request).unwrap().decision,
            DecisionKind::Allow
        );
        assert_eq!(client.pending_record_count(), 0);
        let lines = handle.join().unwrap();
        assert!(lines[..3].iter().all(|l| l.starts_with("POST /v1/record ")));
        assert!(lines[3].starts_with("POST /v1/decide "));
    }

    #[test]
    fn record_error_classification_buffers_only_transient_errors() {
        for err in [
            ClientError::Timeout("timeout".into()),
            ClientError::Transport("reset".into()),
            ClientError::ServerError {
                status: 429,
                code: "HTTP_429".into(),
                message: "limited".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 500,
                code: "HTTP_500".into(),
                message: "err".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 503,
                code: "HTTP_503".into(),
                message: "busy".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 599,
                code: "HTTP_599".into(),
                message: "err".into(),
                details: Vec::new(),
            },
        ] {
            assert!(is_transient_record_error(&err), "expected transient: {err}");
        }

        for err in [
            ClientError::InvalidConfig("bad".into()),
            ClientError::InvalidResponse("bad json".into()),
            ClientError::ServerError {
                status: 400,
                code: "HTTP_400".into(),
                message: "bad".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 401,
                code: "HTTP_401".into(),
                message: "unauthorized".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 403,
                code: "HTTP_403".into(),
                message: "forbidden".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 413,
                code: "HTTP_413".into(),
                message: "too large".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 415,
                code: "HTTP_415".into(),
                message: "unsupported".into(),
                details: Vec::new(),
            },
            ClientError::ServerError {
                status: 422,
                code: "HTTP_422".into(),
                message: "invalid".into(),
                details: Vec::new(),
            },
        ] {
            assert!(
                !is_transient_record_error(&err),
                "expected permanent: {err}"
            );
        }

        let (base_url, handle) = spawn_mock_server(vec![
            (400, "bad".into()),
            (401, "unauthorized".into()),
            (403, "forbidden".into()),
            (413, "too large".into()),
            (415, "unsupported".into()),
            (422, "invalid".into()),
            (200, "not-json".into()),
            (429, "limited".into()),
            (503, "busy".into()),
            (200, RECORDED.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        for expected_pending in [0, 0, 0, 0, 0, 0, 0, 1, 2] {
            assert!(client.record_sync(&sample_event(KIND_RESPONSE)).is_err());
            assert_eq!(client.pending_record_count(), expected_pending);
        }
        client.decide_sync(&sample_event(KIND_REQUEST)).unwrap();
        assert_eq!(client.pending_record_count(), 0);
        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 12);
        assert!(
            lines[..11]
                .iter()
                .all(|l| l.starts_with("POST /v1/record "))
        );
        assert!(lines[11].starts_with("POST /v1/decide "));
    }

    #[test]
    fn permanent_replay_error_pops_bad_head_in_non_strict_and_strict_modes() {
        let request = sample_event(KIND_REQUEST);

        for permanent_status in [422u16, 413u16] {
            // Non-strict mode: 503 buffers event -> next decide replays and gets 422/413 ->
            // bad head is popped, current decide proceeds, and a subsequent decide does not resend it.
            let (base_url, handle) = spawn_mock_server(vec![
                (503, "busy".into()),
                (permanent_status, "permanent".into()),
                (200, ALLOW.into()),
                (200, ALLOW.into()),
            ]);
            let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
            assert!(matches!(
                client.record_sync(&sample_event(KIND_RESPONSE)),
                Err(ClientError::ServerError { status: 503, .. })
            ));
            assert_eq!(client.pending_record_count(), 1);

            assert_eq!(
                client.decide_sync(&request).unwrap().decision,
                DecisionKind::Allow
            );
            assert_eq!(client.pending_record_count(), 0);
            assert_eq!(
                client.decide_sync(&request).unwrap().decision,
                DecisionKind::Allow
            );
            assert_eq!(client.pending_record_count(), 0);

            let lines = handle.join().unwrap();
            assert_eq!(lines.len(), 4);
            assert!(lines[0].starts_with("POST /v1/record "));
            assert!(lines[1].starts_with("POST /v1/record "));
            assert!(lines[2].starts_with("POST /v1/decide "));
            assert!(lines[3].starts_with("POST /v1/decide "));

            // Strict mode: 503 buffers bad head + valid follower -> next decide replays both,
            // pops bad head, flushes valid follower, and surfaces the permanent error once ->
            // subsequent decide proceeds without resending the bad payload.
            let (base_url, handle) = spawn_mock_server(vec![
                (503, "busy".into()),
                (503, "busy".into()),
                (permanent_status, "permanent".into()),
                (200, RECORDED.into()),
                (200, ALLOW.into()),
            ]);
            let mut cfg = PdpClientConfig::new(base_url);
            cfg.strict_record = true;
            let client = PdpClient::new(cfg).unwrap();
            assert!(matches!(
                client.record_sync(&sample_event(KIND_RESPONSE)),
                Err(ClientError::ServerError { status: 503, .. })
            ));
            assert!(matches!(
                client.record_sync(&sample_event(KIND_RESPONSE)),
                Err(ClientError::ServerError { status: 503, .. })
            ));
            assert_eq!(client.pending_record_count(), 2);

            assert!(matches!(
                client.decide_sync(&request),
                Err(ClientError::ServerError { status, .. }) if status == permanent_status
            ));
            assert_eq!(client.pending_record_count(), 0);

            assert_eq!(
                client.decide_sync(&request).unwrap().decision,
                DecisionKind::Allow
            );
            assert_eq!(client.pending_record_count(), 0);

            let lines = handle.join().unwrap();
            assert_eq!(lines.len(), 5);
            assert!(lines[..4].iter().all(|l| l.starts_with("POST /v1/record ")));
            assert!(lines[4].starts_with("POST /v1/decide "));
        }
    }

    #[test]
    fn indeterminate_worker_drops_permanent_errors_and_buffers_only_transient_errors() {
        let (base_url, handle) = spawn_mock_server(vec![
            (422, "invalid".into()),
            (503, "busy".into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.flush_indeterminate(Duration::from_secs(2));
        assert_eq!(client.pending_record_count(), 0);

        assert_eq!(
            client
                .decide_sync(&sample_event(KIND_REQUEST))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 4);
        assert!(lines[..3].iter().all(|l| l.starts_with("POST /v1/record ")));
        assert!(lines[3].starts_with("POST /v1/decide "));
    }

    #[test]
    fn flush_drains_worker_and_replays_failed_indeterminate_outcomes() {
        let (base_url, handle) = spawn_mock_server(vec![
            (503, "busy".into()),
            (200, RECORDED.into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.flush_indeterminate(Duration::from_secs(2));
        assert_eq!(client.pending_record_count(), 0);
        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|l| l.starts_with("POST /v1/record ")));
    }

    #[test]
    fn closed_channel_falls_back_to_pending_queue_and_overflow_blocks_decisions() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        client.flush_indeterminate(Duration::from_secs(1));
        let event = sample_event(KIND_RESPONSE);
        for _ in 0..PENDING_RECORDS_CAP {
            client.enqueue_indeterminate(event.clone());
        }
        assert_eq!(client.pending_record_count(), PENDING_RECORDS_CAP);
        assert_eq!(client.inner.pending().dropped_indeterminate, 0);
        client.enqueue_indeterminate(event);
        assert_eq!(client.inner.pending().dropped_indeterminate, 1);
        for _ in 0..2 {
            assert!(matches!(
                client.decide_sync(&sample_event(KIND_REQUEST)),
                Err(ClientError::Transport(msg))
                    if msg == "pending audit outcome records were dropped; failing closed"
            ));
        }
    }

    #[test]
    fn query_events_encodes_query_parameters() {
        let resp_body = serde_json::to_string(&EventsResponse {
            events: Vec::new(),
            next_offset: 0,
            total_retained: 0,
        })
        .unwrap();
        let (base_url, handle) = spawn_mock_server(vec![(200, resp_body)]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let query = EventsQuery {
            group_id: Some("team alpha".to_string()),
            agent_id: Some("agent/1".to_string()),
            action: Some("fs:read".to_string()),
            kind: Some("request".to_string()),
            since_offset: Some(10),
            limit: Some(25),
        };
        let res = client.query_events(&query).unwrap();
        assert_eq!(res.next_offset, 0);

        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("group_id=team%20alpha"));
        assert!(lines[0].contains("agent_id=agent%2F1"));
        assert!(lines[0].contains("action=fs%3Aread"));
        assert!(lines[0].contains("kind=request"));
        assert!(lines[0].contains("since_offset=10"));
        assert!(lines[0].contains("limit=25"));
    }

    #[test]
    fn auth_token_is_attached_to_all_requests_including_indeterminate_worker() {
        let health_body = serde_json::to_string(&HealthResponse {
            status: "ok".to_string(),
            generation: 1,
            policy_hash: "h".to_string(),
            model_hash: String::new(),
            retained_events: 0,
            retention_secs: 60,
            poisoned: false,
        })
        .unwrap();
        let policies_body = serde_json::to_string(&GetPoliciesResponse {
            source: String::new(),
            generation: 1,
            policy_hash: "h".to_string(),
            model_hash: String::new(),
            assembled_source: String::new(),
            document_spans: Vec::new(),
            rule_count: 0,
            stable_ids: true,
            rules: Vec::new(),
            documents: Vec::new(),
        })
        .unwrap();
        let put_body = serde_json::to_string(&PutPoliciesResponse {
            generation: 2,
            policy_hash: "h2".to_string(),
            model_hash: String::new(),
            rule_count: 0,
            stable_ids: true,
            replayed_events: 0,
            warnings: Vec::new(),
        })
        .unwrap();
        let decide_body = serde_json::to_string(&DecideResponse {
            decision: DecisionKind::Allow,
            ts_ns: 1,
            request_id: "req-1".to_string(),
            generation: 2,
            policy_hash: "h2".to_string(),
            model_hash: String::new(),
            determining_policies: Vec::new(),
            errors: Vec::new(),
            taint_version: None,
            delegation_task_id: None,
            ro_runtime_cacheable: false,
        })
        .unwrap();
        let rec_body = serde_json::to_string(&RecordResponse {
            recorded: true,
            ts_ns: 2,
            offset: 1,
        })
        .unwrap();
        let events_body = serde_json::to_string(&EventsResponse {
            events: Vec::new(),
            next_offset: 0,
            total_retained: 0,
        })
        .unwrap();

        let (base_url, handle) = spawn_mock_server_raw(vec![
            (200, "application/json".to_string(), health_body),
            (200, "application/json".to_string(), policies_body),
            (200, "application/json".to_string(), put_body),
            (200, "application/json".to_string(), decide_body),
            (200, "application/json".to_string(), rec_body.clone()),
            (200, "application/json".to_string(), events_body),
            (200, "application/json".to_string(), rec_body),
        ]);

        let mut cfg = PdpClientConfig::new(base_url);
        cfg.auth_token = Some("top-secret-token".to_string());
        let client = PdpClient::new(cfg).unwrap();

        client.health().unwrap();
        client.get_policies().unwrap();
        client.put_policies(String::new()).unwrap();
        client.decide_sync(&sample_event(KIND_REQUEST)).unwrap();
        client.record_sync(&sample_event(KIND_RESPONSE)).unwrap();
        client.query_events(&EventsQuery::default()).unwrap();
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.flush_indeterminate(Duration::from_secs(2));

        let headers_list = handle.join().unwrap();
        assert_eq!(headers_list.len(), 7);
        for headers in headers_list {
            let has_bearer = headers.lines().any(|line| {
                line.split_once(':').is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case("authorization") && v.trim() == "Bearer top-secret-token"
                })
            });
            assert!(has_bearer, "missing Bearer auth header in:\n{headers}");
        }
    }

    #[test]
    fn oversized_non_json_error_body_is_truncated_to_4kib() {
        let huge_html = format!("<html><body>{}</body></html>", "E".repeat(64 * 1024));
        let (base_url, handle) =
            spawn_mock_server_raw(vec![(502, "text/html".to_string(), huge_html)]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();

        match client.health() {
            Err(ClientError::ServerError {
                status,
                code,
                message,
                details,
            }) => {
                assert_eq!(status, 502);
                assert_eq!(code, "HTTP_502");
                assert!(details.is_empty());
                assert!(
                    message.len() <= MAX_ERROR_BODY_BYTES,
                    "expected message <= {MAX_ERROR_BODY_BYTES} bytes, got {}",
                    message.len()
                );
                assert!(
                    message.ends_with("...(truncated)"),
                    "expected truncated suffix, got tail: {:?}",
                    &message[message.len().saturating_sub(32)..]
                );
            }
            other => panic!("expected ServerError(502), got {other:?}"),
        }

        let _ = handle.join();
    }

    #[test]
    fn flush_indeterminate_runs_at_most_once_and_avoids_double_drop_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                // Hold the socket open so the indeterminate worker blocks on the HTTP read.
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                drop(stream);
            }
        });

        let mut cfg = PdpClientConfig::new(format!("http://{addr}"));
        cfg.timeout = Duration::from_secs(5);
        let client = PdpClient::new(cfg).unwrap();
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));

        // First flush waits up to 150ms and times out while the server stalls.
        client.flush_indeterminate(Duration::from_millis(150));

        // Second flush and final Drop must return immediately rather than blocking another 2s.
        let second_start = Instant::now();
        client.flush_indeterminate(Duration::from_secs(2));
        drop(client);
        let elapsed = second_start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "expected no second flush wait on drop, took {elapsed:?}"
        );

        let _ = release_tx.send(());
        let _ = server.join();
    }

    #[test]
    fn default_envelope_merges_and_omits_empty_wire_field() {
        let (base_url, handle) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let cloned = client.clone();

        assert_eq!(client.delegation_token(), None);
        assert_eq!(client.task_id(), None);
        assert_eq!(client.merge_envelope(None), None);
        assert_eq!(
            client.merge_envelope(Some(RequestEnvelope::default())),
            None
        );

        // 1. No defaults and no per-call envelope -> wire JSON omits `envelope`.
        client.decide_sync(&sample_event(KIND_REQUEST)).unwrap();

        // 2. Set default delegation + task_id; clones see updates immediately.
        client.set_delegation_token(Some("default-deleg-tok".to_string()));
        client.set_task_id(Some("task-42".to_string()));
        assert_eq!(
            cloned.delegation_token().as_deref(),
            Some("default-deleg-tok")
        );
        assert_eq!(cloned.task_id().as_deref(), Some("task-42"));

        cloned.decide_sync(&sample_event(KIND_REQUEST)).unwrap();
        cloned.record_sync(&sample_event(KIND_RESPONSE)).unwrap();

        // 3. Per-call envelope overrides `delegation_permit` and attaches `file_meta`,
        // while inheriting default `task_id`.
        let per_call = RequestEnvelope {
            delegation_permit: Some("override-tok".to_string()),
            file_meta: Some(FileObjectMeta::new(7, 99, 3)),
            move_id: Some("mv-1".to_string()),
            ..Default::default()
        };
        client
            .decide_with_envelope_sync(&sample_event(KIND_REQUEST), Some(per_call))
            .unwrap();

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 4);

        assert!(
            !captured[0].1.contains("\"envelope\""),
            "empty envelope should be omitted on wire: {}",
            captured[0].1
        );

        let req2: DecideRequest = serde_json::from_str(&captured[1].1).unwrap();
        let env2 = req2.envelope.expect("default envelope should be attached");
        assert_eq!(env2.delegation_permit.as_deref(), Some("default-deleg-tok"));
        assert_eq!(env2.task_id.as_deref(), Some("task-42"));

        let rec3: RecordRequest = serde_json::from_str(&captured[2].1).unwrap();
        let env3 = rec3
            .envelope
            .expect("record should inherit default envelope");
        assert_eq!(env3.delegation_permit.as_deref(), Some("default-deleg-tok"));
        assert_eq!(env3.task_id.as_deref(), Some("task-42"));

        let req4: DecideRequest = serde_json::from_str(&captured[3].1).unwrap();
        let env4 = req4.envelope.expect("merged envelope should be attached");
        assert_eq!(env4.delegation_permit.as_deref(), Some("override-tok"));
        assert_eq!(env4.task_id.as_deref(), Some("task-42"));
        assert_eq!(env4.file_meta, Some(FileObjectMeta::new(7, 99, 3)));
        assert_eq!(env4.move_id.as_deref(), Some("mv-1"));
    }

    #[test]
    fn management_endpoints_use_expected_paths_auth_and_payloads() {
        let issue_resp = IssueDelegationResponse {
            delegation_permit: "root-tok".to_string(),
            token: "root-tok".to_string(),
            task_id: "task-1".to_string(),
            nonce: "00112233".to_string(),
            expires_at_ns: 999_000,
        };
        let close_resp = CloseTaskResponse {
            task_id: "task/1".to_string(),
            closed: true,
        };
        let epoch_resp = AdvanceEpochResponse {
            agent_id: "agent-a".to_string(),
            task_id: "task-1".to_string(),
            epoch: 2,
        };
        let approval_resp = IssueApprovalResponse {
            release_approval: "appr-tok".to_string(),
            approval_token: "appr-tok".to_string(),
            nonce: "aabbccdd".to_string(),
            expires_at_ns: 888_000,
            action: Some("taint:declassify".to_string()),
            workspace_id: Some("group-g".to_string()),
            object_version: Some(1),
        };
        let declass_resp = DeclassifyResponse {
            object_id: "obj-1".to_string(),
            object_ref: "obj-1".to_string(),
            version: 3,
            object_version: 3,
            label: TaintLabel::empty(),
            model_hash: "mhash".to_string(),
        };
        let endorse_resp = EndorseResponse {
            object_id: "obj-2".to_string(),
            object_ref: "obj-2".to_string(),
            version: 4,
            object_version: 4,
            label: TaintLabel::empty(),
            model_hash: "mhash".to_string(),
        };
        let state_resp = TaintStateResponse {
            principal_count: 2,
            tainted_principal_count: 1,
            object_count: 5,
            taint_spread: 0.5,
            alerts: vec!["alert-1".to_string()],
            structured_alerts: Vec::new(),
            principals: vec![PrincipalTaintSummary {
                agent_id: "agent-a".to_string(),
                task_id: "task-1".to_string(),
                epoch: 2,
                version: 7,
                label: TaintLabel::from_tags(["secret:env"], ["untrusted:web"]),
                quarantined: false,
            }],
        };

        let (base_url, handle) = spawn_mock_server_capture(vec![
            (200, serde_json::to_string(&issue_resp).unwrap()),
            (200, serde_json::to_string(&close_resp).unwrap()),
            (200, serde_json::to_string(&epoch_resp).unwrap()),
            (200, serde_json::to_string(&approval_resp).unwrap()),
            (200, serde_json::to_string(&declass_resp).unwrap()),
            (200, serde_json::to_string(&endorse_resp).unwrap()),
            (200, serde_json::to_string(&state_resp).unwrap()),
        ]);
        let mut cfg = PdpClientConfig::new(base_url);
        cfg.auth_token = Some("admin-tok".to_string());
        let client = PdpClient::new(cfg).unwrap();

        assert!(matches!(
            client.close_task("   "),
            Err(ClientError::InvalidConfig(_))
        ));
        assert!(matches!(
            client.advance_epoch("", None),
            Err(ClientError::InvalidConfig(_))
        ));

        let root_req = IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-1".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-g".to_string(),
            scopes: vec!["fs:read:path=/workspace/**".to_string()],
            max_hops: 3,
            max_fanout: 4,
            max_total: 16,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:internal:*".to_string()],
        };
        assert_eq!(client.issue_delegation_root(&root_req).unwrap(), issue_resp);
        assert_eq!(client.close_task("task/1").unwrap(), close_resp);
        assert_eq!(
            client
                .advance_epoch("agent-a", Some("task-1".to_string()))
                .unwrap(),
            epoch_resp
        );

        let approval_req = IssueApprovalRequest {
            object_id: "obj-1".to_string(),
            action: Some("taint:declassify".to_string()),
            workspace_id: Some("group-g".to_string()),
            object_version: Some(1),
            from_label: Some(TaintLabel::from_tags(["secret:pii"], Vec::<&str>::new())),
            content_sha256: "deadbeef".to_string(),
            to_label: TaintLabel::empty(),
            ttl_secs: 120,
            requester: None,
        };
        assert_eq!(client.issue_approval(&approval_req).unwrap(), approval_resp);

        let declass_req = DeclassifyRequest {
            object_id: "obj-1".to_string(),
            object_version: Some(1),
            workspace_id: Some("group-g".to_string()),
            content_sha256: "deadbeef".to_string(),
            from_label: TaintLabel::from_tags(["secret:pii"], Vec::<&str>::new()),
            to_label: TaintLabel::empty(),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            release_approval: Some("appr-tok".to_string()),
            delegation_permit: None,
        };
        assert_eq!(client.declassify(&declass_req).unwrap(), declass_resp);

        let endorse_req = EndorseRequest {
            object_id: "obj-2".to_string(),
            object_version: Some(2),
            workspace_id: Some("group-g".to_string()),
            content_sha256: "cafebabe".to_string(),
            remove_defects: vec!["untrusted:web".to_string()],
            requester: "agent-b".to_string(),
            reason: "verified".to_string(),
            release_approval: None,
            delegation_permit: None,
        };
        assert_eq!(client.endorse(&endorse_req).unwrap(), endorse_resp);
        assert_eq!(client.taint_state().unwrap(), state_resp);

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 7);
        let expected_lines = [
            "POST /v1/delegate/root ",
            "POST /v1/task/task%2F1/close ",
            "POST /v1/agent/agent-a/epoch ",
            "POST /v1/approvals ",
            "POST /v1/taint/declassify ",
            "POST /v1/taint/endorse ",
            "GET /v1/taint/state ",
        ];
        for ((headers, _), expected_prefix) in captured.iter().zip(expected_lines) {
            assert!(
                headers.starts_with(expected_prefix),
                "expected `{expected_prefix}`, got:\n{headers}"
            );
            let has_bearer = headers.lines().any(|line| {
                line.split_once(':').is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case("authorization") && v.trim() == "Bearer admin-tok"
                })
            });
            assert!(has_bearer, "missing Bearer header in:\n{headers}");
        }

        let decoded_root: IssueDelegationRequest = serde_json::from_str(&captured[0].1).unwrap();
        assert_eq!(decoded_root, root_req);
        let decoded_epoch: AdvanceEpochRequest = serde_json::from_str(&captured[2].1).unwrap();
        assert_eq!(decoded_epoch.task_id.as_deref(), Some("task-1"));
        let decoded_approval: IssueApprovalRequest = serde_json::from_str(&captured[3].1).unwrap();
        assert_eq!(decoded_approval, approval_req);
        let decoded_declass: DeclassifyRequest = serde_json::from_str(&captured[4].1).unwrap();
        assert_eq!(decoded_declass, declass_req);
        let decoded_endorse: EndorseRequest = serde_json::from_str(&captured[5].1).unwrap();
        assert_eq!(decoded_endorse, endorse_req);
    }

    #[test]
    fn handoff_and_send_agent_message_decide_and_record() {
        let (base_url, handle) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, DENY.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let from = NodeIdentity::new("agent-a", "group-g");

        // 1. Allowed handoff -> decide + record carrying child delegation & content_sha256.
        let allowed = client
            .handoff(
                &from,
                "agent-b",
                "group-h",
                "task-9",
                Some("child-tok".to_string()),
                Some("0123456789abcdef".to_string()),
            )
            .unwrap();
        assert_eq!(allowed.decision, DecisionKind::Allow);

        // 2. Denied handoff -> decide only (no record call).
        let denied = client
            .handoff(&from, "agent-c", "group-h", "task-9", None, None)
            .unwrap();
        assert_eq!(denied.decision, DecisionKind::Deny);

        // 3. Allowed agent message over low-bandwidth typed channel -> decide + record.
        let msg = client
            .send_agent_message(
                &from,
                "agent-b",
                "group-h",
                "task-9",
                Some("task-status"),
                Some("fedcba9876543210".to_string()),
                Some(4),
            )
            .unwrap();
        assert_eq!(msg.decision, DecisionKind::Allow);

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 5);
        assert!(captured[0].0.starts_with("POST /v1/decide "));
        assert!(captured[1].0.starts_with("POST /v1/record "));
        assert!(captured[2].0.starts_with("POST /v1/decide "));
        assert!(captured[3].0.starts_with("POST /v1/decide "));
        assert!(captured[4].0.starts_with("POST /v1/record "));

        let handoff_req: DecideRequest = serde_json::from_str(&captured[0].1).unwrap();
        let handoff_env = handoff_req.envelope.expect("handoff envelope");
        assert_eq!(handoff_env.delegation_permit.as_deref(), Some("child-tok"));
        assert_eq!(handoff_env.task_id.as_deref(), Some("task-9"));
        assert_eq!(
            handoff_env.content_sha256.as_deref(),
            Some("0123456789abcdef")
        );
        let handoff_ev = dbox_proto::event_from_json(&handoff_req.event, 1).unwrap();
        assert_eq!(handoff_ev.action(), ACTION_AGENT_HANDOFF);
        assert_eq!(handoff_ev.kind(), KIND_REQUEST);
        assert_eq!(
            handoff_ev.field("input", "to_agent"),
            Some(&Value::String("agent-b".to_string()))
        );
        assert_eq!(
            handoff_ev.field("input", "to_group"),
            Some(&Value::String("group-h".to_string()))
        );
        assert_eq!(
            handoff_ev.field("input", "direction"),
            Some(&Value::String("forward".to_string()))
        );

        let handoff_rec: RecordRequest = serde_json::from_str(&captured[1].1).unwrap();
        let handoff_rec_ev = dbox_proto::event_from_json(&handoff_rec.event, 2).unwrap();
        assert_eq!(handoff_rec_ev.action(), ACTION_AGENT_HANDOFF);
        assert_eq!(handoff_rec_ev.kind(), KIND_RESPONSE);
        assert_eq!(handoff_rec.envelope, Some(handoff_env));

        let msg_req: DecideRequest = serde_json::from_str(&captured[3].1).unwrap();
        let msg_env = msg_req.envelope.expect("message envelope");
        assert_eq!(msg_env.task_id.as_deref(), Some("task-9"));
        assert_eq!(msg_env.typed_channel.as_deref(), Some("task-status"));
        assert_eq!(msg_env.typed_enum_size, Some(4));
        assert_eq!(msg_env.content_sha256.as_deref(), Some("fedcba9876543210"));
        let msg_ev = dbox_proto::event_from_json(&msg_req.event, 3).unwrap();
        assert_eq!(msg_ev.action(), ACTION_AGENT_MESSAGE);
        assert_eq!(msg_ev.kind(), KIND_REQUEST);
        assert_eq!(
            msg_ev.field("input", "channel"),
            Some(&Value::String("task-status".to_string()))
        );

        let msg_rec: RecordRequest = serde_json::from_str(&captured[4].1).unwrap();
        assert_eq!(msg_rec.envelope, Some(msg_env));
    }

    #[test]
    fn pending_replay_and_indeterminate_preserve_envelope() {
        let (base_url, handle) = spawn_mock_server_capture(vec![
            (503, "busy".into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
            (503, "busy".into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        client.set_delegation_token(Some("tok-initial".to_string()));
        client.set_task_id(Some("task-77".to_string()));

        let move_env = RequestEnvelope {
            file_meta: Some(FileObjectMeta::new(11, 22, 33)),
            move_id: Some("mv-99".to_string()),
            move_src: Some("/workspace/a".to_string()),
            move_dst: Some("/workspace/b".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            client.record_with_envelope_sync(&sample_event(KIND_RESPONSE), Some(move_env)),
            Err(ClientError::ServerError { status: 503, .. })
        ));
        assert_eq!(client.pending_record_count(), 1);

        // Mutate client defaults before replay; queued record must keep its original envelope.
        client.set_delegation_token(None);
        client.set_task_id(None);

        assert_eq!(
            client
                .decide_sync(&sample_event(KIND_REQUEST))
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(client.pending_record_count(), 0);

        // Indeterminate queue + retry on transient 503 must also preserve envelope.
        let indet_env = RequestEnvelope {
            delegation_permit: Some("tok-indet".to_string()),
            task_id: Some("task-indet".to_string()),
            file_meta: Some(FileObjectMeta::new(4, 5, 6)),
            ..Default::default()
        };
        client.enqueue_indeterminate_with_envelope(sample_event(KIND_RESPONSE), Some(indet_env));
        client.flush_indeterminate(Duration::from_secs(2));
        assert_eq!(client.pending_record_count(), 0);

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 5);
        assert!(captured[0].0.starts_with("POST /v1/record "));
        assert!(captured[1].0.starts_with("POST /v1/record "));
        assert!(captured[2].0.starts_with("POST /v1/decide "));
        assert!(captured[3].0.starts_with("POST /v1/record "));
        assert!(captured[4].0.starts_with("POST /v1/record "));

        let replayed: RecordRequest = serde_json::from_str(&captured[1].1).unwrap();
        let replayed_env = replayed.envelope.expect("replayed record envelope");
        assert_eq!(
            replayed_env.delegation_permit.as_deref(),
            Some("tok-initial")
        );
        assert_eq!(replayed_env.task_id.as_deref(), Some("task-77"));
        assert_eq!(
            replayed_env.file_meta,
            Some(FileObjectMeta::new(11, 22, 33))
        );
        assert_eq!(replayed_env.move_id.as_deref(), Some("mv-99"));
        assert_eq!(replayed_env.move_src.as_deref(), Some("/workspace/a"));
        assert_eq!(replayed_env.move_dst.as_deref(), Some("/workspace/b"));

        let indet_replayed: RecordRequest = serde_json::from_str(&captured[4].1).unwrap();
        let indet_env_out = indet_replayed
            .envelope
            .expect("indeterminate replayed envelope");
        assert_eq!(
            indet_env_out.delegation_permit.as_deref(),
            Some("tok-indet")
        );
        assert_eq!(indet_env_out.task_id.as_deref(), Some("task-indet"));
        assert_eq!(indet_env_out.file_meta, Some(FileObjectMeta::new(4, 5, 6)));
    }

    #[test]
    fn query_taint_state_encodes_filters_and_delegates_default() {
        let state_resp = TaintStateResponse {
            principal_count: 1,
            tainted_principal_count: 1,
            object_count: 2,
            taint_spread: 1.0,
            alerts: Vec::new(),
            structured_alerts: Vec::new(),
            principals: Vec::new(),
        };
        let body = serde_json::to_string(&state_resp).unwrap();
        let (base_url, handle) = spawn_mock_server(vec![
            (200, body.clone()),
            (200, body.clone()),
            (200, body.clone()),
            (200, body),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();

        assert_eq!(client.taint_state().unwrap(), state_resp);
        assert_eq!(
            client
                .query_taint_state(&TaintStateQuery {
                    agent_id: Some("agent/1 a&b=c+d%20".to_string()),
                    task_id: None,
                })
                .unwrap(),
            state_resp
        );
        assert_eq!(
            client
                .query_taint_state(&TaintStateQuery {
                    agent_id: None,
                    task_id: Some("task:1/2?x#y".to_string()),
                })
                .unwrap(),
            state_resp
        );
        assert_eq!(
            client
                .query_taint_state(&TaintStateQuery {
                    agent_id: Some("agent alpha".to_string()),
                    task_id: Some("task/beta".to_string()),
                })
                .unwrap(),
            state_resp
        );

        let lines = handle.join().unwrap();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("GET /v1/taint/state "));
        assert!(
            lines[1].starts_with("GET /v1/taint/state?agent_id=agent%2F1%20a%26b%3Dc%2Bd%2520 "),
            "got: {}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("GET /v1/taint/state?task_id=task%3A1%2F2%3Fx%23y "),
            "got: {}",
            lines[2]
        );
        assert!(
            lines[3].starts_with("GET /v1/taint/state?agent_id=agent%20alpha&task_id=task%2Fbeta "),
            "got: {}",
            lines[3]
        );
    }

    #[test]
    fn compute_and_verify_payload_sha256_enforces_exact_binding() {
        let payload = b"{\"summary\":\"redacted-result\"}";
        let digest = compute_payload_sha256(payload);
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, dbox_proto::sha256_hex(payload));
        assert!(
            digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );

        // Exact match and case-normalized hex pass.
        assert!(verify_payload_sha256(&digest, payload));
        assert!(verify_payload_sha256(&digest.to_ascii_uppercase(), payload));
        assert!(verify_payload_sha256(&compute_payload_sha256(b""), b""));

        // Single-byte tampering fails verification.
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_payload_sha256(&digest, &tampered));
        assert!(!verify_payload_sha256(&digest, b""));

        // Malformed digests (wrong length, non-hex, prefix, whitespace) are rejected.
        assert!(!verify_payload_sha256("", payload));
        assert!(!verify_payload_sha256(&digest[..63], payload));
        assert!(!verify_payload_sha256(&format!("{digest}0"), payload));
        assert!(!verify_payload_sha256(
            &format!("0x{}", &digest[..62]),
            payload
        ));
        assert!(!verify_payload_sha256(&format!(" {digest}"), payload));
        let non_hex = format!("g{}", &digest[1..]);
        assert!(!verify_payload_sha256(&non_hex, payload));
    }

    #[test]
    fn handoff_payload_and_send_agent_message_payload_bind_pep_sha256() {
        let (base_url, handle) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, DENY.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let from = NodeIdentity::new("agent-a", "group-g");

        let handoff_bytes = b"handoff-body-v1";
        let (h_resp, h_sha) = client
            .handoff_payload(
                &from,
                "agent-b",
                "group-h",
                "task-f09",
                Some("child-tok".to_string()),
                handoff_bytes,
            )
            .unwrap();
        assert_eq!(h_resp.decision, DecisionKind::Allow);
        assert_eq!(h_sha, compute_payload_sha256(handoff_bytes));
        assert!(verify_payload_sha256(&h_sha, handoff_bytes));
        assert!(!verify_payload_sha256(&h_sha, b"handoff-body-v2"));

        // Explicit task_id on send_agent_message_payload.
        let msg_bytes = b"message-body-alpha";
        let (m1_resp, m1_sha) = client
            .send_agent_message_payload(&from, "agent-b", "group-h", Some("task-f09"), msg_bytes)
            .unwrap();
        assert_eq!(m1_resp.decision, DecisionKind::Allow);
        assert_eq!(m1_sha, compute_payload_sha256(msg_bytes));

        // task_id = None falls back to client default task_id.
        client.set_task_id(Some("task-default-ctx".to_string()));
        let msg2_bytes = b"message-body-beta";
        let (m2_resp, m2_sha) = client
            .send_agent_message_payload(&from, "agent-b", "group-h", None, msg2_bytes)
            .unwrap();
        assert_eq!(m2_resp.decision, DecisionKind::Allow);
        assert_eq!(m2_sha, compute_payload_sha256(msg2_bytes));

        // Denied message_payload sends decide only (no record) and falls back to "default" task.
        client.set_task_id(None);
        let msg3_bytes = b"message-body-denied";
        let (m3_resp, m3_sha) = client
            .send_agent_message_payload(&from, "agent-c", "group-h", None, msg3_bytes)
            .unwrap();
        assert_eq!(m3_resp.decision, DecisionKind::Deny);
        assert_eq!(m3_sha, compute_payload_sha256(msg3_bytes));

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 7);

        let h_decide: DecideRequest = serde_json::from_str(&captured[0].1).unwrap();
        let h_rec: RecordRequest = serde_json::from_str(&captured[1].1).unwrap();
        let h_ev = dbox_proto::event_from_json(&h_decide.event, 1).unwrap();
        assert_eq!(h_ev.action(), ACTION_AGENT_HANDOFF);
        assert_eq!(
            h_ev.field("input", "content_sha256"),
            Some(&Value::String(h_sha.clone()))
        );
        assert_eq!(
            h_decide
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(h_sha.as_str())
        );
        assert_eq!(
            h_rec
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(h_sha.as_str())
        );

        let m1_decide: DecideRequest = serde_json::from_str(&captured[2].1).unwrap();
        let m1_rec: RecordRequest = serde_json::from_str(&captured[3].1).unwrap();
        let m1_ev = dbox_proto::event_from_json(&m1_decide.event, 2).unwrap();
        assert_eq!(m1_ev.action(), ACTION_AGENT_MESSAGE);
        assert_eq!(
            m1_ev.field("input", "content_sha256"),
            Some(&Value::String(m1_sha.clone()))
        );
        assert_eq!(
            m1_ev.field("input", "task_id"),
            Some(&Value::String("task-f09".to_string()))
        );
        assert_eq!(
            m1_decide
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(m1_sha.as_str())
        );
        assert_eq!(
            m1_rec
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(m1_sha.as_str())
        );

        let m2_decide: DecideRequest = serde_json::from_str(&captured[4].1).unwrap();
        assert_eq!(
            m2_decide
                .envelope
                .as_ref()
                .and_then(|e| e.task_id.as_deref()),
            Some("task-default-ctx")
        );
        assert_eq!(
            m2_decide
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(m2_sha.as_str())
        );

        let m3_decide: DecideRequest = serde_json::from_str(&captured[6].1).unwrap();
        let m3_ev = dbox_proto::event_from_json(&m3_decide.event, 3).unwrap();
        assert_eq!(
            m3_ev.field("input", "task_id"),
            Some(&Value::String(DEFAULT_TASK_ID.to_string()))
        );
        assert_eq!(
            m3_decide
                .envelope
                .as_ref()
                .and_then(|e| e.content_sha256.as_deref()),
            Some(m3_sha.as_str())
        );
    }

    #[test]
    fn send_typed_message_value_propagates_enum_value_and_size_on_decide_and_record() {
        let (base_url, handle) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let from = NodeIdentity::new("agent-coder", "prod-service");

        assert!(matches!(
            client.send_typed_message_value(
                &from,
                "agent-reviewer",
                "prod-service",
                "task-enum",
                "   ",
                "pending",
                Some(3),
                None,
            ),
            Err(ClientError::InvalidConfig(_))
        ));
        assert!(matches!(
            client.send_typed_message_value(
                &from,
                "agent-reviewer",
                "prod-service",
                "task-enum",
                "task-status",
                "",
                Some(3),
                None,
            ),
            Err(ClientError::InvalidConfig(_))
        ));

        for (idx, val) in ["pending", "success", "failed"].into_iter().enumerate() {
            let size = if idx == 2 { None } else { Some(3) };
            let resp = client
                .send_typed_message_value(
                    &from,
                    "agent-reviewer",
                    "prod-service",
                    "task-enum",
                    "task-status",
                    val,
                    size,
                    Some(format!("sha-{val}")),
                )
                .unwrap();
            assert_eq!(resp.decision, DecisionKind::Allow);
        }

        let captured = handle.join().unwrap();
        assert_eq!(captured.len(), 6);
        for (idx, val) in ["pending", "success", "failed"].into_iter().enumerate() {
            let decide_req: DecideRequest = serde_json::from_str(&captured[idx * 2].1).unwrap();
            let rec_req: RecordRequest = serde_json::from_str(&captured[idx * 2 + 1].1).unwrap();
            let decide_env = decide_req.envelope.expect("decide envelope");
            assert_eq!(decide_env.typed_channel.as_deref(), Some("task-status"));
            assert_eq!(decide_env.typed_enum_value.as_deref(), Some(val));
            assert_eq!(
                decide_env.typed_enum_size,
                if idx == 2 { None } else { Some(3) }
            );
            assert_eq!(
                decide_env.content_sha256.as_deref(),
                Some(format!("sha-{val}").as_str())
            );
            assert_eq!(rec_req.envelope, Some(decide_env));
        }
    }
}
