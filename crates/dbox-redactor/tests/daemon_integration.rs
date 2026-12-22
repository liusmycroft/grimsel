use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use dbox_redactor::{
    CompiledConfig, CompletionAction, CompletionsResponse, DeclassifyRequest, FileCompletionRecord,
    LaggedEvent, RedactorDaemon, ReviewStatus, UpdateCompletionStatusRequest, check_status,
    project_label_class, run_daemon, sha256_hex,
};
use futures_util::stream;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};

const TEST_AGENT_KEY: &str = concat!("grk_", "agt_", "0123456789abcdef0123456789abcdef");

#[derive(Debug, Clone)]
enum MockSseItem {
    Completion(Box<FileCompletionRecord>),
    Lagged(LaggedEvent),
}

#[derive(Default)]
struct MockServerData {
    completions: Vec<FileCompletionRecord>,
    status_updates: Vec<(u64, UpdateCompletionStatusRequest)>,
    declassify_calls: Vec<DeclassifyRequest>,
    list_since_ids: Vec<u64>,
    stream_since_ids: Vec<u64>,
    declassify_conflict_versions: Vec<(String, u64)>,
    declassify_transient_failures_remaining: usize,
    patch_status_overrides: HashMap<u64, StatusCode>,
    sse_queues: Vec<mpsc::UnboundedReceiver<MockSseItem>>,
    sse_connections: usize,
}

#[derive(Clone)]
struct MockState {
    expected_key: String,
    data: Arc<Mutex<MockServerData>>,
    activity: Arc<Notify>,
}

impl MockState {
    fn new(expected_key: &str) -> Self {
        Self {
            expected_key: expected_key.to_string(),
            data: Arc::new(Mutex::new(MockServerData::default())),
            activity: Arc::new(Notify::new()),
        }
    }

    fn push_completion(&self, record: FileCompletionRecord) {
        let mut guard = self.data.lock().unwrap();
        guard.completions.push(record);
    }

    fn push_sse_channel(&self) -> mpsc::UnboundedSender<MockSseItem> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut guard = self.data.lock().unwrap();
        guard.sse_queues.push(rx);
        tx
    }

    async fn wait_until(&self, mut pred: impl FnMut(&MockServerData) -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            {
                let guard = self.data.lock().unwrap();
                if pred(&guard) {
                    return;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for expected mock server state"
            );
            let _ = tokio::time::timeout(remaining, self.activity.notified()).await;
        }
    }
}

fn check_auth(headers: &HeaderMap, expected_key: &str) -> Result<(), StatusCode> {
    let expected = format!("Bearer {expected_key}");
    match headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(actual) if actual == expected => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn handle_list_completions(
    State(state): State<MockState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<CompletionsResponse>, StatusCode> {
    check_auth(&headers, &state.expected_key)?;

    let workspace_id = params.get("workspace_id").cloned().unwrap_or_default();
    let since_id: u64 = params
        .get("since_id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let status_filter = params.get("status").cloned();
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);

    let resp = {
        let mut guard = state.data.lock().unwrap();
        guard.list_since_ids.push(since_id);
        let latest = guard
            .completions
            .iter()
            .filter(|c| c.workspace_id == workspace_id)
            .map(|c| c.completion_id)
            .max()
            .unwrap_or(0);
        let items: Vec<FileCompletionRecord> = guard
            .completions
            .iter()
            .filter(|c| c.workspace_id == workspace_id && c.completion_id > since_id)
            .filter(|c| match status_filter.as_deref() {
                Some(st) => c.review_status.as_str() == st,
                None => true,
            })
            .take(limit)
            .cloned()
            .collect();
        let ready_count = guard
            .completions
            .iter()
            .filter(|c| c.workspace_id == workspace_id && c.review_status == ReviewStatus::Ready)
            .count() as u64;
        CompletionsResponse {
            completions: items,
            latest_completion_id: latest,
            ready_count: Some(ready_count),
        }
    };
    state.activity.notify_waiters();
    Ok(Json(resp))
}

async fn handle_stream_completions(
    State(state): State<MockState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    check_auth(&headers, &state.expected_key)?;

    let since_id: u64 = params
        .get("since_id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let rx = {
        let mut guard = state.data.lock().unwrap();
        guard.stream_since_ids.push(since_id);
        guard.sse_connections += 1;
        if guard.sse_queues.is_empty() {
            let (_tx, rx) = mpsc::unbounded_channel();
            rx
        } else {
            guard.sse_queues.remove(0)
        }
    };
    state.activity.notify_waiters();

    let sse_stream = stream::unfold(rx, |mut rx| async move {
        let item = rx.recv().await?;
        let event = match item {
            MockSseItem::Completion(record) => Event::default()
                .event("completion")
                .id(record.completion_id.to_string())
                .data(serde_json::to_string(&record).unwrap()),
            MockSseItem::Lagged(lagged) => Event::default()
                .event("lagged")
                .data(serde_json::to_string(&lagged).unwrap()),
        };
        Some((Ok::<Event, Infallible>(event), rx))
    });

    Ok(Sse::new(sse_stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(30))))
}

async fn handle_patch_status(
    State(state): State<MockState>,
    headers: HeaderMap,
    AxumPath(completion_id): AxumPath<u64>,
    Json(body): Json<UpdateCompletionStatusRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&headers, &state.expected_key)?;

    {
        let mut guard = state.data.lock().unwrap();
        if let Some(&forced_status) = guard.patch_status_overrides.get(&completion_id) {
            guard.status_updates.push((completion_id, body));
            state.activity.notify_waiters();
            return Err(forced_status);
        }
        guard.status_updates.push((completion_id, body.clone()));
        if let Some(rec) = guard
            .completions
            .iter_mut()
            .find(|c| c.completion_id == completion_id)
        {
            rec.review_status = body.status;
            rec.review_reason = body.reason;
            rec.reviewer_id = Some("redactor".to_string());
            rec.updated_seq = rec.updated_seq.saturating_add(1);
        }
    }
    state.activity.notify_waiters();
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn handle_declassify(
    State(state): State<MockState>,
    headers: HeaderMap,
    Json(body): Json<DeclassifyRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    check_auth(&headers, &state.expected_key)?;

    let (is_transient_err, is_conflict) = {
        let mut guard = state.data.lock().unwrap();
        guard.declassify_calls.push(body.clone());
        if guard.declassify_transient_failures_remaining > 0 {
            guard.declassify_transient_failures_remaining -= 1;
            (true, false)
        } else {
            let req_ver = body.object_version.unwrap_or(0);
            let conflict = guard
                .declassify_conflict_versions
                .iter()
                .any(|(obj, ver)| obj == &body.object_id && *ver == req_ver);
            if !conflict {
                for rec in &mut guard.completions {
                    if rec.object_ref == body.object_id && rec.object_version == req_ver {
                        rec.review_status = ReviewStatus::Approved;
                        rec.updated_seq = rec.updated_seq.saturating_add(1);
                    }
                }
            }
            (false, conflict)
        }
    };
    state.activity.notify_waiters();

    if is_transient_err {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    } else if is_conflict {
        Err(StatusCode::CONFLICT)
    } else {
        Ok(Json(serde_json::json!({
            "object_id": body.object_id,
            "object_ref": body.object_id,
            "version": body.object_version,
            "object_version": body.object_version,
            "label": body.to_label
        })))
    }
}

async fn start_mock_server(state: MockState) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/v1/operations/completions", get(handle_list_completions))
        .route(
            "/v1/operations/completions/stream",
            get(handle_stream_completions),
        )
        .route(
            "/v1/operations/completions/{completion_id}/status",
            patch(handle_patch_status),
        )
        .route("/v1/taint/declassify", post(handle_declassify))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

struct CompletionSpec<'a> {
    completion_id: u64,
    object_ref: &'a str,
    object_version: u64,
    path: &'a str,
    content_sha256: &'a str,
    conf_classes: &'a [&'a str],
    integ_classes: &'a [&'a str],
    status: ReviewStatus,
}

fn make_completion(spec: CompletionSpec<'_>) -> FileCompletionRecord {
    FileCompletionRecord {
        completion_id: spec.completion_id,
        request_id: format!("req-{}", spec.completion_id),
        workspace_id: "prod-service".to_string(),
        producer_id: "agent-a".to_string(),
        object_ref: spec.object_ref.to_string(),
        object_version: spec.object_version,
        path: spec.path.to_string(),
        content_sha256: spec.content_sha256.to_string(),
        effective_conf: spec.conf_classes.iter().map(|s| (*s).to_string()).collect(),
        effective_integ: spec
            .integ_classes
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        effective_conf_classes: spec.conf_classes.iter().map(|s| (*s).to_string()).collect(),
        effective_integ_classes: spec
            .integ_classes
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        review_status: spec.status,
        review_reason: None,
        reviewer_id: None,
        model_hash: "model-v1".to_string(),
        created_at_ns: 1_000,
        updated_at_ns: 1_000,
        updated_seq: spec.completion_id,
    }
}

fn build_daemon_config(
    base_url: &str,
    host_outbox: &Path,
    cursor_file: &Path,
    allow_untrusted_integ: bool,
) -> CompiledConfig {
    let toml = format!(
        r#"
[server]
url = "{base_url}"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_KEY"
cursor_file = "{}"
poll_interval_secs = 60
reconnect_backoff_ms = 25

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "{}" }}
]
include_globs = ["/workspace/outbox/**"]
exclude_globs = ["/workspace/outbox/**/*.tmp"]
max_file_bytes = 2097152
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]
allow_untrusted_integ = {allow_untrusted_integ}

[filters]
builtin_presets = ["secrets-default"]
"#,
        cursor_file.display(),
        host_outbox.display()
    );
    CompiledConfig::from_toml_str(&toml).unwrap()
}

#[tokio::test]
async fn rejects_multi_label_integrity_defects_and_sha256_mismatch_without_declassifying() {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    let clean_bytes = b"# Handoff\n\nAll tests passed.\n";
    let clean_sha = sha256_hex(clean_bytes);
    fs::write(outbox.join("multi.md"), clean_bytes).unwrap();
    fs::write(outbox.join("untrusted.md"), clean_bytes).unwrap();
    fs::write(
        outbox.join("mismatch.md"),
        b"modified on disk after completion",
    )
    .unwrap();
    fs::write(outbox.join("clean.md"), clean_bytes).unwrap();

    // 1. Multi-label file outside exact-set allowed_conf_classes (["secret:env", "secret:pii"]).
    let multi = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:1:10",
        object_version: 1,
        path: "/workspace/outbox/multi.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env", "secret:pii"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    // 2. Integrity defect present when allow_untrusted_integ = false.
    let untrusted = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:1:11",
        object_version: 1,
        path: "/workspace/outbox/untrusted.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &["untrusted:mcp"],
        status: ReviewStatus::Ready,
    });
    // 3. SHA-256 mismatch on disk.
    let mismatch = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:1:12",
        object_version: 1,
        path: "/workspace/outbox/mismatch.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    // 4. Already clean object (empty effective_conf_classes).
    let already_clean = make_completion(CompletionSpec {
        completion_id: 4,
        object_ref: "inode:1:13",
        object_version: 1,
        path: "/workspace/outbox/clean.md",
        content_sha256: &clean_sha,
        conf_classes: &[],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    // 5. Out-of-scope glob (.tmp excluded).
    let excluded = make_completion(CompletionSpec {
        completion_id: 5,
        object_ref: "inode:1:14",
        object_version: 1,
        path: "/workspace/outbox/scratch.tmp",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    // 6. Pending record must not be processed or advance cursor.
    let pending = make_completion(CompletionSpec {
        completion_id: 6,
        object_ref: "inode:1:15",
        object_version: 1,
        path: "/workspace/outbox/clean.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Pending,
    });

    let cfg = build_daemon_config(&base_url, &outbox, &cursor_file, false);
    let mut daemon = RedactorDaemon::new(cfg, TEST_AGENT_KEY).unwrap();

    assert!(matches!(
        daemon.process_completion(&multi).await.unwrap(),
        CompletionAction::Rejected { .. }
    ));
    assert!(matches!(
        daemon.process_completion(&untrusted).await.unwrap(),
        CompletionAction::Rejected { .. }
    ));
    assert!(matches!(
        daemon.process_completion(&mismatch).await.unwrap(),
        CompletionAction::Rejected { ref reason } if reason == "content sha256 mismatch"
    ));
    assert_eq!(
        daemon.process_completion(&already_clean).await.unwrap(),
        CompletionAction::AlreadyClean
    );
    assert_eq!(
        daemon.process_completion(&excluded).await.unwrap(),
        CompletionAction::IgnoredOutOfScope
    );
    assert_eq!(
        daemon.process_completion(&pending).await.unwrap(),
        CompletionAction::IgnoredNotReady
    );
    assert_eq!(daemon.cursor_snapshot().last_completion_id, 5);

    {
        let guard = state.data.lock().unwrap();
        assert!(
            guard.declassify_calls.is_empty(),
            "zero calls to /v1/taint/declassify permitted for rejected/clean/excluded records"
        );
        // Completion 1 rejected with multi-label reason.
        assert!(guard.status_updates.iter().any(|(id, req)| {
            *id == 1
                && req.status == ReviewStatus::Rejected
                && req
                    .reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("outside auto-review scope")
        }));
        // Completion 2 rejected with integrity reason.
        assert!(guard.status_updates.iter().any(|(id, req)| {
            *id == 2
                && req.status == ReviewStatus::Rejected
                && req
                    .reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("integrity defects")
        }));
        // Completion 3 reported Scanning then Rejected with sha256 mismatch.
        let c3: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 3)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(c3, vec![ReviewStatus::Scanning, ReviewStatus::Rejected]);
        // Completion 4 had empty conf + empty integ while Ready -> durably patched to Clean.
        let c4: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 4)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(c4, vec![ReviewStatus::Clean]);
    }

    // 7. When allow_untrusted_integ = true AND declassify returns 409 Conflict, handle as Superseded.
    let cursor_file_2 = tmp.path().join("cursor2.json");
    let cfg_allow_integ = build_daemon_config(&base_url, &outbox, &cursor_file_2, true);
    state
        .data
        .lock()
        .unwrap()
        .declassify_conflict_versions
        .push(("inode:1:11".to_string(), 1));
    let mut daemon2 = RedactorDaemon::new(cfg_allow_integ, TEST_AGENT_KEY).unwrap();
    assert_eq!(
        daemon2.process_completion(&untrusted).await.unwrap(),
        CompletionAction::Superseded
    );

    server_handle.abort();
}

#[tokio::test]
async fn full_mock_http_sse_daemon_backfill_lagged_restart_dedupe_and_reversioning() {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    // Prepare files on read-only host outbox.
    let clean_v1 = b"# Handoff v1\n\nMigration summary without any credentials.\n";
    let clean_v1_sha = sha256_hex(clean_v1);
    fs::write(outbox.join("handoff.md"), clean_v1).unwrap();

    let leaked_aws =
        concat!("# Notes\n\nAccidental leak: ", "AKIA", "IOSFODNN7EXAMPLE\n").as_bytes();
    let leaked_aws_sha = sha256_hex(leaked_aws);
    fs::write(outbox.join("leaked.md"), leaked_aws).unwrap();

    let missed_clean = b"# Missed During Lag\n\nClean report recovered via backfill.\n";
    let missed_clean_sha = sha256_hex(missed_clean);
    fs::write(outbox.join("recovered.md"), missed_clean).unwrap();

    let multi_label_bytes = b"# Multi-label doc\n\nClean text but carries secret:pii.\n";
    let multi_label_sha = sha256_hex(multi_label_bytes);
    fs::write(outbox.join("pii.md"), multi_label_bytes).unwrap();

    // Completion #1 exists before daemon starts (consumed via startup backfill).
    let rec1 = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:1:100",
        object_version: 1,
        path: "/workspace/outbox/handoff.md",
        content_sha256: &clean_v1_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(rec1.clone());

    // Prepare SSE stream #1 (before lag) and SSE stream #2 (after lag backfill reconnect).
    let sse1_tx = state.push_sse_channel();
    let sse2_tx = state.push_sse_channel();

    let cfg = build_daemon_config(&base_url, &outbox, &cursor_file, false);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let daemon_task = tokio::spawn(run_daemon(
        cfg.clone(),
        TEST_AGENT_KEY.to_string(),
        shutdown_rx,
    ));

    // Wait for startup backfill to declassify completion #1 and open SSE connection #1.
    state
        .wait_until(|d| d.declassify_calls.len() == 1 && d.sse_connections >= 1)
        .await;
    {
        let guard = state.data.lock().unwrap();
        let req = &guard.declassify_calls[0];
        assert_eq!(req.requester, "agent-a");
        assert_eq!(req.workspace_id.as_deref(), Some("prod-service"));
        assert_eq!(req.object_id, "inode:1:100");
        assert_eq!(req.object_version, Some(1));
        assert_eq!(req.content_sha256, clean_v1_sha);
        assert_eq!(
            req.from_label.conf,
            BTreeSet::from(["secret:env".to_string()])
        );
        assert!(req.to_label.conf.is_empty());
        assert_eq!(req.to_label.integ, req.from_label.integ);
    }

    // Send completion #2 (AWS key leak) over live SSE -> must be Scanning then Rejected without declassify.
    let rec2 = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:1:101",
        object_version: 1,
        path: "/workspace/outbox/leaked.md",
        content_sha256: &leaked_aws_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(rec2.clone());
    sse1_tx
        .send(MockSseItem::Completion(Box::new(rec2)))
        .unwrap();

    state
        .wait_until(|d| {
            d.status_updates
                .iter()
                .any(|(id, req)| *id == 2 && req.status == ReviewStatus::Rejected)
        })
        .await;
    {
        let guard = state.data.lock().unwrap();
        assert_eq!(guard.declassify_calls.len(), 1);
        let rej = guard
            .status_updates
            .iter()
            .find(|(id, req)| *id == 2 && req.status == ReviewStatus::Rejected)
            .unwrap();
        let reason = rej.1.reason.as_deref().unwrap_or("");
        assert!(reason.contains("aws_access_key"), "reason: {reason}");
        assert!(
            !reason.contains(concat!("AKIA", "IOSFODNN7EXAMPLE")),
            "matched secret must never leak into status reason"
        );
    }

    // Add completions #3 (clean) and #4 (multi-label) on server without sending them on SSE,
    // then emit `event: lagged` to trigger immediate REST backfill recovery!
    let rec3 = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:1:102",
        object_version: 1,
        path: "/workspace/outbox/recovered.md",
        content_sha256: &missed_clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    let rec4 = make_completion(CompletionSpec {
        completion_id: 4,
        object_ref: "inode:1:103",
        object_version: 1,
        path: "/workspace/outbox/pii.md",
        content_sha256: &multi_label_sha,
        conf_classes: &["secret:env", "secret:pii"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(rec3);
    state.push_completion(rec4);
    sse1_tx
        .send(MockSseItem::Lagged(LaggedEvent {
            skipped: 2,
            resync_required: true,
            latest_completion_id: 4,
            last_updated_seq: 0,
        }))
        .unwrap();

    // Wait for lagged recovery to declassify #3, reject #4, and reconnect SSE #2 at since_id=4.
    state
        .wait_until(|d| {
            d.declassify_calls.len() == 2
                && d.status_updates
                    .iter()
                    .any(|(id, req)| *id == 4 && req.status == ReviewStatus::Rejected)
                && d.sse_connections >= 2
        })
        .await;

    // Gracefully shut down daemon #1 and confirm durable cursor persisted at completion_id == 4.
    shutdown_tx.send(true).unwrap();
    drop(sse1_tx);
    drop(sse2_tx);
    daemon_task.await.unwrap().unwrap();

    let status_before_restart = check_status(&cfg, Some(TEST_AGENT_KEY)).await;
    assert!(status_before_restart.server_reachable);
    assert_eq!(status_before_restart.last_completion_id, 4);
    assert_eq!(status_before_restart.latest_completion_id, Some(4));
    assert_eq!(status_before_restart.pending_ready_count, Some(0));
    assert_eq!(status_before_restart.processed_versions_count, 4);

    // Prepare SSE stream #3 for restarted daemon #2.
    let sse3_tx = state.push_sse_channel();
    let (shutdown2_tx, shutdown2_rx) = watch::channel(false);
    let daemon2_task = tokio::spawn(run_daemon(
        cfg.clone(),
        TEST_AGENT_KEY.to_string(),
        shutdown2_rx,
    ));

    // Wait for restarted daemon to connect SSE #3 with since_id == 4 (proving cursor survived restart!).
    state.wait_until(|d| d.sse_connections >= 3).await;
    {
        let guard = state.data.lock().unwrap();
        assert_eq!(
            guard.stream_since_ids.last().copied(),
            Some(4),
            "restarted daemon must resume SSE from persisted cursor 4"
        );
        assert_eq!(
            guard.declassify_calls.len(),
            2,
            "restart must not re-declassify previously processed completions"
        );
    }

    // Completion #5 repeats already-processed (inode:1:100, v1) -> must be deduplicated!
    let rec5_dup = make_completion(CompletionSpec {
        completion_id: 5,
        object_ref: "inode:1:100",
        object_version: 1,
        path: "/workspace/outbox/handoff.md",
        content_sha256: &clean_v1_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(rec5_dup.clone());
    sse3_tx
        .send(MockSseItem::Completion(Box::new(rec5_dup)))
        .unwrap();

    // Now overwrite handoff.md with v2 content -> completion #6 with (inode:1:100, v2) MUST be re-reviewed!
    let clean_v2 = b"# Handoff v2\n\nUpdated clean summary for object version 2.\n";
    let clean_v2_sha = sha256_hex(clean_v2);
    fs::write(outbox.join("handoff.md"), clean_v2).unwrap();

    let rec6_v2 = make_completion(CompletionSpec {
        completion_id: 6,
        object_ref: "inode:1:100",
        object_version: 2,
        path: "/workspace/outbox/handoff.md",
        content_sha256: &clean_v2_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(rec6_v2.clone());
    sse3_tx
        .send(MockSseItem::Completion(Box::new(rec6_v2)))
        .unwrap();

    state.wait_until(|d| d.declassify_calls.len() == 3).await;

    shutdown2_tx.send(true).unwrap();
    drop(sse3_tx);
    daemon2_task.await.unwrap().unwrap();

    {
        let guard = state.data.lock().unwrap();
        // Completion #5 was deduplicated (zero status updates for completion_id 5).
        assert!(
            !guard.status_updates.iter().any(|(id, _)| *id == 5),
            "duplicate (object_ref, object_version) must not trigger Scanning/status updates"
        );
        // Completion #6 re-reviewed and declassified with object_version == 2 and clean_v2_sha.
        let v2_call = &guard.declassify_calls[2];
        assert_eq!(v2_call.object_id, "inode:1:100");
        assert_eq!(v2_call.object_version, Some(2));
        assert_eq!(v2_call.content_sha256, clean_v2_sha);
    }

    let final_status = check_status(&cfg, Some(TEST_AGENT_KEY)).await;
    assert_eq!(final_status.last_completion_id, 6);
    assert_eq!(final_status.processed_versions_count, 5);

    // Missing agent key status check reports server_reachable=false gracefully.
    let no_key_status = check_status(&cfg, None).await;
    assert!(!no_key_status.server_reachable);
    assert!(no_key_status.server_error.is_some());
    assert_eq!(no_key_status.last_completion_id, 6);

    server_handle.abort();
}

#[tokio::test]
async fn sse_disconnect_backfill_recovery_and_cli_status_check() {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    let doc1 = b"# After Disconnect\n\nClean content recovered after SSE EOF.\n";
    let doc1_sha = sha256_hex(doc1);
    fs::write(outbox.join("after_eof.md"), doc1).unwrap();

    // SSE connection #1 stays open until we explicitly close it after recording completions.
    let sse1_tx = state.push_sse_channel();
    // SSE connection #2 stays open after reconnect.
    let sse2_tx = state.push_sse_channel();

    let cfg_toml = format!(
        r#"
[server]
url = "{base_url}"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_KEY"
cursor_file = "{}"
poll_interval_secs = 60
reconnect_backoff_ms = 25

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "{}" }}
]
include_globs = ["/workspace/outbox/**"]

[review]
allowed_conf_classes = ["secret:env"]

[filters]
builtin_presets = ["secrets-default"]

[[filters.script]]
id = "py_json_gate"
command = ["python3", "-c", "import json, sys; txt = sys.stdin.read(); print(json.dumps({{'allow': 'FORBIDDEN_PHRASE' not in txt, 'reason': 'blocked phrase'}}))"]
json_output = true
"#,
        cursor_file.display(),
        outbox.display()
    );
    let config_path = tmp.path().join("redactor.toml");
    fs::write(&config_path, &cfg_toml).unwrap();
    let cfg = CompiledConfig::from_file(&config_path).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let daemon_task = tokio::spawn(run_daemon(
        cfg.clone(),
        TEST_AGENT_KEY.to_string(),
        shutdown_rx,
    ));

    // Wait for SSE #1 to connect, then record completions #1 and #2 and close SSE #1 (EOF).
    state.wait_until(|d| d.sse_connections >= 1).await;
    state.push_completion(make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:9:1",
        object_version: 1,
        path: "/workspace/outbox/after_eof.md",
        content_sha256: &doc1_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    }));

    // Also push completion #2 carrying FORBIDDEN_PHRASE (rejected by external script filter).
    let blocked_doc = b"# Blocked\n\nContains FORBIDDEN_PHRASE for script gate.\n";
    let blocked_sha = sha256_hex(blocked_doc);
    fs::write(outbox.join("blocked_script.md"), blocked_doc).unwrap();
    state.push_completion(make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:9:2",
        object_version: 1,
        path: "/workspace/outbox/blocked_script.md",
        content_sha256: &blocked_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    }));
    // Simulate unexpected SSE disconnect/EOF.
    drop(sse1_tx);

    // Wait until reconnect backfill approves #1 and script filter rejects #2.
    state
        .wait_until(|d| {
            d.declassify_calls.len() == 1
                && d.status_updates
                    .iter()
                    .any(|(id, req)| *id == 2 && req.status == ReviewStatus::Rejected)
                && d.sse_connections >= 2
        })
        .await;

    shutdown_tx.send(true).unwrap();
    drop(sse2_tx);
    daemon_task.await.unwrap().unwrap();

    // Verify CLI `dbox-redactor status --config ... --json` works against the mock server.
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_dbox-redactor"))
        .args([
            "status",
            "--config",
            config_path.to_str().unwrap(),
            "--json",
        ])
        .env("GRIMSEL_REDACTOR_KEY", TEST_AGENT_KEY)
        .output()
        .await
        .expect("dbox-redactor status must execute");
    assert!(
        output.status.success(),
        "status CLI failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["server_reachable"], serde_json::json!(true));
    assert_eq!(parsed["last_completion_id"], serde_json::json!(2));
    assert_eq!(parsed["latest_completion_id"], serde_json::json!(2));
    assert_eq!(parsed["script_filter_count"], serde_json::json!(1));

    server_handle.abort();
}

#[tokio::test]
async fn reclaims_own_stranded_scanning_and_ignores_other_reviewers() {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    let own_stranded_bytes = b"# Own Stranded\n\nClean content left in Scanning after crash.\n";
    let own_stranded_sha = sha256_hex(own_stranded_bytes);
    fs::write(outbox.join("own_stranded.md"), own_stranded_bytes).unwrap();

    let other_scanning_bytes = b"# Other Reviewer\n\nOwned by another reviewer instance.\n";
    let other_scanning_sha = sha256_hex(other_scanning_bytes);
    fs::write(outbox.join("other_scanning.md"), other_scanning_bytes).unwrap();

    let transient_bytes = b"# Transient Error\n\nFails once with 503 then reclaims cleanly.\n";
    let transient_sha = sha256_hex(transient_bytes);
    fs::write(outbox.join("transient.md"), transient_bytes).unwrap();

    // Completion #1: Stranded in Scanning owned by this agent ("redactor").
    let mut own_stranded = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:7:1",
        object_version: 1,
        path: "/workspace/outbox/own_stranded.md",
        content_sha256: &own_stranded_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Scanning,
    });
    own_stranded.reviewer_id = Some("redactor".to_string());
    own_stranded.updated_seq = 10;

    // Completion #2: Scanning owned by a DIFFERENT reviewer ("other-redactor") -> must be ignored.
    let mut other_scanning = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:7:2",
        object_version: 1,
        path: "/workspace/outbox/other_scanning.md",
        content_sha256: &other_scanning_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Scanning,
    });
    other_scanning.reviewer_id = Some("other-redactor".to_string());
    other_scanning.updated_seq = 11;

    // Completion #3: Scanning with no reviewer_id -> must be ignored.
    let unowned_scanning = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:7:3",
        object_version: 1,
        path: "/workspace/outbox/other_scanning.md",
        content_sha256: &other_scanning_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Scanning,
    });

    state.push_completion(own_stranded.clone());
    state.push_completion(other_scanning.clone());
    state.push_completion(unowned_scanning.clone());

    let cfg = build_daemon_config(&base_url, &outbox, &cursor_file, false);
    let mut daemon = RedactorDaemon::new(cfg, TEST_AGENT_KEY).unwrap();

    // Backfill reclaims ONLY completion #1 and ignores #2 and #3.
    let handled = daemon.backfill_once().await.unwrap();
    assert_eq!(handled, 1);
    assert_eq!(daemon.cursor_snapshot().last_completion_id, 1);

    // Echoing our own Scanning event after #1 was already processed must be ignored without re-scanning.
    assert_eq!(
        daemon.process_completion(&own_stranded).await.unwrap(),
        CompletionAction::IgnoredNotReady
    );
    assert_eq!(
        daemon.process_completion(&other_scanning).await.unwrap(),
        CompletionAction::IgnoredNotReady
    );

    {
        let guard = state.data.lock().unwrap();
        assert_eq!(guard.declassify_calls.len(), 1);
        assert_eq!(guard.declassify_calls[0].object_id, "inode:7:1");
        assert!(
            !guard
                .status_updates
                .iter()
                .any(|(id, _)| *id == 2 || *id == 3),
            "other/unowned Scanning records must never receive status updates"
        );
    }

    // Completion #4: Ready -> PATCH(Scanning) succeeds, first declassify fails with transient 503,
    // leaving record #4 in Scanning on the server. Subsequent backfill_once MUST reclaim and approve it!
    let transient_rec = make_completion(CompletionSpec {
        completion_id: 4,
        object_ref: "inode:7:4",
        object_version: 1,
        path: "/workspace/outbox/transient.md",
        content_sha256: &transient_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(transient_rec);
    state
        .data
        .lock()
        .unwrap()
        .declassify_transient_failures_remaining = 1;

    let first_err = daemon
        .backfill_once()
        .await
        .expect_err("transient 503 from declassify must propagate without advancing cursor");
    assert!(first_err.is_transient());
    assert_eq!(daemon.cursor_snapshot().last_completion_id, 1);
    {
        let guard = state.data.lock().unwrap();
        let rec4 = guard
            .completions
            .iter()
            .find(|c| c.completion_id == 4)
            .unwrap();
        assert_eq!(rec4.review_status, ReviewStatus::Scanning);
        assert_eq!(rec4.reviewer_id.as_deref(), Some("redactor"));
    }

    // Retry backfill_once: reclaims stranded Scanning #4 and approves it!
    let reclaimed = daemon.backfill_once().await.unwrap();
    assert_eq!(reclaimed, 1);
    assert_eq!(daemon.cursor_snapshot().last_completion_id, 4);
    {
        let guard = state.data.lock().unwrap();
        let rec4 = guard
            .completions
            .iter()
            .find(|c| c.completion_id == 4)
            .unwrap();
        assert_eq!(rec4.review_status, ReviewStatus::Approved);
    }

    // Completion #3b (id=2 < cursor=4, e.g. a record stranded in Scanning before a higher completion
    // advanced the cursor): backfill_once MUST still reclaim it via the Scanning sweep!
    let below_cursor_bytes = b"# Below Cursor\n\nStranded before cursor advanced past it.\n";
    let below_cursor_sha = sha256_hex(below_cursor_bytes);
    fs::write(outbox.join("below_cursor.md"), below_cursor_bytes).unwrap();
    let mut below_cursor = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:7:30",
        object_version: 1,
        path: "/workspace/outbox/below_cursor.md",
        content_sha256: &below_cursor_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Scanning,
    });
    below_cursor.reviewer_id = Some("redactor".to_string());
    // Replace the unowned #3 with our stranded record below cursor (cursor is currently 4).
    {
        let mut guard = state.data.lock().unwrap();
        guard.completions.retain(|c| c.completion_id != 3);
        guard.completions.push(below_cursor);
    }
    let reclaimed_below = daemon.backfill_once().await.unwrap();
    assert_eq!(reclaimed_below, 1);
    assert_eq!(daemon.cursor_snapshot().last_completion_id, 4);
    {
        let guard = state.data.lock().unwrap();
        let rec3 = guard
            .completions
            .iter()
            .find(|c| c.completion_id == 3)
            .unwrap();
        assert_eq!(rec3.review_status, ReviewStatus::Approved);
    }

    // Also verify updated_seq deserializes when present and defaults to 0 when omitted.
    let without_seq: FileCompletionRecord = serde_json::from_value(serde_json::json!({
        "completion_id": 9,
        "request_id": "req-9",
        "workspace_id": "prod-service",
        "producer_id": "agent-a",
        "object_ref": "inode:1:9",
        "object_version": 1,
        "path": "/workspace/outbox/x.md",
        "content_sha256": own_stranded_sha,
        "review_status": "Ready",
        "model_hash": "m1",
        "created_at_ns": 1,
        "updated_at_ns": 1
    }))
    .unwrap();
    assert_eq!(without_seq.updated_seq, 0);

    let with_seq: FileCompletionRecord = serde_json::from_value(serde_json::json!({
        "completion_id": 9,
        "request_id": "req-9",
        "workspace_id": "prod-service",
        "producer_id": "agent-a",
        "object_ref": "inode:1:9",
        "object_version": 1,
        "path": "/workspace/outbox/x.md",
        "content_sha256": own_stranded_sha,
        "review_status": "Scanning",
        "model_hash": "m1",
        "created_at_ns": 1,
        "updated_at_ns": 2,
        "updated_seq": 42
    }))
    .unwrap();
    assert_eq!(with_seq.updated_seq, 42);

    server_handle.abort();
}

#[tokio::test]
async fn self_review_rejected_before_scanning_disk_read_or_script_execution() {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");
    let script_marker = tmp.path().join("script_ran.marker");

    let cfg_toml = format!(
        r#"
[server]
url = "{base_url}"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_KEY"
cursor_file = "{}"
poll_interval_secs = 60
reconnect_backoff_ms = 25

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "{}" }}
]
include_globs = ["/workspace/outbox/**"]
max_file_bytes = 2097152
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]
allow_untrusted_integ = false

[filters]
builtin_presets = ["secrets-default"]

[[filters.script]]
id = "marker_probe"
command = ["python3", "-c", "import pathlib; pathlib.Path(r'{}').write_text('executed')"]
"#,
        cursor_file.display(),
        outbox.display(),
        script_marker.display()
    );
    let cfg = CompiledConfig::from_toml_str(&cfg_toml).unwrap();
    let mut daemon = RedactorDaemon::new(cfg, TEST_AGENT_KEY).unwrap();

    let dummy_sha = sha256_hex(b"not on disk");

    // 1. producer_id == agent_id ("redactor") pointing to a non-existent file on disk.
    // If disk read happened before self-review rejection, this would report Error instead of Rejected.
    let mut self_produced = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:8:1",
        object_version: 1,
        path: "/workspace/outbox/does_not_exist.md",
        content_sha256: &dummy_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    self_produced.producer_id = "redactor".to_string();

    // 2. Empty producer_id must likewise be rejected before Scanning, disk read, or script execution.
    let mut empty_producer = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:8:2",
        object_version: 1,
        path: "/workspace/outbox/also_missing.md",
        content_sha256: &dummy_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    empty_producer.producer_id = "   ".to_string();

    let action1 = daemon.process_completion(&self_produced).await.unwrap();
    assert!(
        matches!(action1, CompletionAction::Rejected { ref reason } if reason.contains("cannot self-declassify")),
        "expected Rejected self-review, got {action1:?}"
    );

    let action2 = daemon.process_completion(&empty_producer).await.unwrap();
    assert!(
        matches!(action2, CompletionAction::Rejected { ref reason } if reason.contains("cannot self-declassify")),
        "expected Rejected empty producer, got {action2:?}"
    );

    assert!(
        !script_marker.exists(),
        "external script filter must NOT execute on self-review rejection"
    );

    {
        let guard = state.data.lock().unwrap();
        assert!(guard.declassify_calls.is_empty());
        let c1_statuses: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 1)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(
            c1_statuses,
            vec![ReviewStatus::Rejected],
            "self-review must reject directly without ever PATCHing Scanning"
        );
        let c2_statuses: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 2)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(
            c2_statuses,
            vec![ReviewStatus::Rejected],
            "empty producer must reject directly without ever PATCHing Scanning"
        );
    }

    server_handle.abort();
}

#[tokio::test]
async fn unmapped_include_glob_is_ignored_without_patching_status_and_home_folded_outbox_works() {
    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("home_outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor-home.json");

    let clean_bytes = b"Clean home-folded handoff summary.\n";
    let clean_sha = sha256_hex(clean_bytes);
    fs::write(outbox.join("summary.md"), clean_bytes).unwrap();

    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    // Broad include_globs cover all of `~/**` while path_mappings only maps `~/proj/outbox`.
    let toml = format!(
        r#"
[server]
url = "{base_url}"
agent_id = "redactor"
workspace = "prod-service"
cursor_file = "{}"
poll_interval_secs = 60
reconnect_backoff_ms = 50

[watch]
path_mappings = [
  {{ sandbox_prefix = "~/proj/outbox", host_dir = "{}" }}
]
include_globs = ["~/**"]
max_file_bytes = 65536
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]
allow_untrusted_integ = false

[filters]
builtin_presets = ["secrets-default"]
"#,
        cursor_file.display(),
        outbox.display()
    );
    let cfg = CompiledConfig::from_toml_str(&toml).expect("home-folded redactor config compiles");
    let mut daemon = RedactorDaemon::new(cfg, TEST_AGENT_KEY).unwrap();

    // 1. Unmapped path under broad `~/**` glob MUST be ignored as out of scope with ZERO PATCH calls.
    let unmapped = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:9:1",
        object_version: 1,
        path: "~/proj/src/lib.rs",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    assert_eq!(
        daemon.process_completion(&unmapped).await.unwrap(),
        CompletionAction::IgnoredOutOfScope
    );

    // 2. Prefix sibling `~/proj/outbox2/summary.md` is also unmapped and ignored without PATCH.
    let sibling = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:9:2",
        object_version: 1,
        path: "~/proj/outbox2/summary.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    assert_eq!(
        daemon.process_completion(&sibling).await.unwrap(),
        CompletionAction::IgnoredOutOfScope
    );

    // 3. Traversal path matching `~/**` still fails closed as Rejected (never Scanning).
    let traversal = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:9:3",
        object_version: 1,
        path: "~/proj/outbox/../.env",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    assert!(matches!(
        daemon.process_completion(&traversal).await.unwrap(),
        CompletionAction::Rejected { .. }
    ));

    // 4. Valid mapped home-folded outbox file is scanned and approved cleanly.
    let mapped = make_completion(CompletionSpec {
        completion_id: 4,
        object_ref: "inode:9:4",
        object_version: 1,
        path: "~/proj/outbox/summary.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    assert_eq!(
        daemon.process_completion(&mapped).await.unwrap(),
        CompletionAction::Approved
    );

    {
        let guard = state.data.lock().unwrap();
        assert!(
            !guard
                .status_updates
                .iter()
                .any(|(id, _)| *id == 1 || *id == 2),
            "unmapped paths must never trigger Scanning or Rejected PATCH updates"
        );
        let c3: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 3)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(c3, vec![ReviewStatus::Rejected]);
        assert_eq!(guard.declassify_calls.len(), 1);
        assert_eq!(guard.declassify_calls[0].object_id, "inode:9:4");
    }

    // Verify canonical dbox-proto label class projection collapses double colons cleanly.
    assert_eq!(
        project_label_class("secret::env:prod").as_deref(),
        Some("secret:env")
    );

    server_handle.abort();
}

#[tokio::test]
async fn daemon_loop_survives_per_record_404_and_403_status_responses() {
    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor-404-403.json");

    let clean_bytes = b"Safe deliverable after skipped records.\n";
    let clean_sha = sha256_hex(clean_bytes);
    fs::write(outbox.join("evicted.md"), clean_bytes).unwrap();
    fs::write(outbox.join("forbidden.md"), clean_bytes).unwrap();
    fs::write(outbox.join("healthy.md"), clean_bytes).unwrap();

    let state = MockState::new(TEST_AGENT_KEY);
    {
        let mut guard = state.data.lock().unwrap();
        guard
            .patch_status_overrides
            .insert(1, StatusCode::NOT_FOUND);
        guard
            .patch_status_overrides
            .insert(2, StatusCode::FORBIDDEN);
    }

    state.push_completion(make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:10:1",
        object_version: 1,
        path: "/workspace/outbox/evicted.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    }));
    state.push_completion(make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:10:2",
        object_version: 1,
        path: "/workspace/outbox/forbidden.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    }));
    state.push_completion(make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:10:3",
        object_version: 1,
        path: "/workspace/outbox/healthy.md",
        content_sha256: &clean_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    }));

    let sse_tx = state.push_sse_channel();
    let (base_url, server_handle) = start_mock_server(state.clone()).await;
    let cfg = build_daemon_config(&base_url, &outbox, &cursor_file, false);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let daemon_task = tokio::spawn(run_daemon(
        cfg.clone(),
        TEST_AGENT_KEY.to_string(),
        shutdown_rx,
    ));

    // Daemon must skip #1 (404) and #2 (403) without crashing and approve #3!
    state
        .wait_until(|d| d.declassify_calls.len() == 1 && d.sse_connections >= 1)
        .await;

    shutdown_tx.send(true).unwrap();
    drop(sse_tx);
    daemon_task
        .await
        .unwrap()
        .expect("daemon loop must exit cleanly without crashing on 404/403");

    {
        let guard = state.data.lock().unwrap();
        assert_eq!(guard.declassify_calls.len(), 1);
        assert_eq!(guard.declassify_calls[0].object_id, "inode:10:3");
    }

    let status = check_status(&cfg, Some(TEST_AGENT_KEY)).await;
    assert_eq!(status.last_completion_id, 3);

    server_handle.abort();
}

#[tokio::test]
async fn durable_clean_patching_initial_clean_integrity_only_restart_and_subsequent_tainted_version()
 {
    let state = MockState::new(TEST_AGENT_KEY);
    let (base_url, server_handle) = start_mock_server(state.clone()).await;

    let tmp = TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    let clean_bytes = b"clean release notes v1\n";
    let clean_sha = sha256_hex(clean_bytes);
    fs::write(outbox.join("report.md"), clean_bytes).unwrap();

    // 1. Clean Ready record (no conf, no integ) -> durably PATCHed to Clean.
    let ready_clean = make_completion(CompletionSpec {
        completion_id: 1,
        object_ref: "inode:20:1",
        object_version: 1,
        path: "/workspace/outbox/report.md",
        content_sha256: &clean_sha,
        conf_classes: &[],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(ready_clean.clone());

    // 2. Initial Clean record already emitted by server -> treated as AlreadyClean without PATCH.
    let initial_clean = make_completion(CompletionSpec {
        completion_id: 2,
        object_ref: "inode:20:2",
        object_version: 1,
        path: "/workspace/outbox/initial_clean.md",
        content_sha256: &clean_sha,
        conf_classes: &[],
        integ_classes: &[],
        status: ReviewStatus::Clean,
    });
    state.push_completion(initial_clean.clone());

    // 3. Integrity-only Ready record (empty conf, non-empty integ) -> NEVER patched to Clean.
    let integ_only = make_completion(CompletionSpec {
        completion_id: 3,
        object_ref: "inode:20:3",
        object_version: 1,
        path: "/workspace/outbox/untrusted_only.md",
        content_sha256: &clean_sha,
        conf_classes: &[],
        integ_classes: &["untrusted:mcp"],
        status: ReviewStatus::Ready,
    });
    state.push_completion(integ_only.clone());

    let cfg = build_daemon_config(&base_url, &outbox, &cursor_file, false);
    let mut daemon = RedactorDaemon::new(cfg.clone(), TEST_AGENT_KEY).unwrap();

    assert_eq!(
        daemon.process_completion(&ready_clean).await.unwrap(),
        CompletionAction::AlreadyClean
    );
    assert_eq!(
        daemon.process_completion(&initial_clean).await.unwrap(),
        CompletionAction::AlreadyClean
    );
    assert!(matches!(
        daemon.process_completion(&integ_only).await.unwrap(),
        CompletionAction::Rejected { ref reason } if reason.contains("integrity defects")
    ));

    // Even when allow_untrusted_integ=true, an integrity-only completion must remain explicit
    // (Rejected for manual endorsement) and never be patched to Clean.
    let cursor_allow_integ = tmp.path().join("cursor_allow_integ.json");
    let cfg_allow_integ = build_daemon_config(&base_url, &outbox, &cursor_allow_integ, true);
    let mut daemon_allow_integ = RedactorDaemon::new(cfg_allow_integ, TEST_AGENT_KEY).unwrap();
    let integ_only_2 = make_completion(CompletionSpec {
        completion_id: 4,
        object_ref: "inode:20:4",
        object_version: 1,
        path: "/workspace/outbox/untrusted_only_2.md",
        content_sha256: &clean_sha,
        conf_classes: &[],
        integ_classes: &["untrusted:mcp"],
        status: ReviewStatus::Ready,
    });
    state.push_completion(integ_only_2.clone());
    assert!(matches!(
        daemon_allow_integ.process_completion(&integ_only_2).await.unwrap(),
        CompletionAction::Rejected { ref reason } if reason.contains("manual endorsement")
    ));

    {
        let guard = state.data.lock().unwrap();
        let c1: Vec<ReviewStatus> = guard
            .status_updates
            .iter()
            .filter(|(id, _)| *id == 1)
            .map(|(_, req)| req.status)
            .collect();
        assert_eq!(c1, vec![ReviewStatus::Clean]);
        assert!(
            guard.status_updates.iter().all(|(id, _)| *id != 2),
            "initial Clean record must not trigger a redundant PATCH"
        );
        for id in [3u64, 4u64] {
            assert!(
                guard
                    .status_updates
                    .iter()
                    .filter(|(cid, _)| *cid == id)
                    .all(|(_, req)| req.status == ReviewStatus::Rejected),
                "integrity-only completion {id} must be Rejected, never patched to Clean"
            );
        }
        assert!(guard.declassify_calls.is_empty());
    }

    // Restart daemon with the same cursor file: replaying clean v1 deduplicates without extra PATCH,
    // while a subsequent tainted v2 of the same object_ref is scanned and declassified.
    drop(daemon);
    let mut restarted = RedactorDaemon::new(cfg, TEST_AGENT_KEY).unwrap();
    assert_eq!(
        restarted.process_completion(&ready_clean).await.unwrap(),
        CompletionAction::Deduplicated
    );

    let v2_bytes = b"updated report v2 sanitized\n";
    let v2_sha = sha256_hex(v2_bytes);
    fs::write(outbox.join("report.md"), v2_bytes).unwrap();
    let tainted_v2 = make_completion(CompletionSpec {
        completion_id: 5,
        object_ref: "inode:20:1",
        object_version: 2,
        path: "/workspace/outbox/report.md",
        content_sha256: &v2_sha,
        conf_classes: &["secret:env"],
        integ_classes: &[],
        status: ReviewStatus::Ready,
    });
    state.push_completion(tainted_v2.clone());
    assert_eq!(
        restarted.process_completion(&tainted_v2).await.unwrap(),
        CompletionAction::Approved
    );

    {
        let guard = state.data.lock().unwrap();
        assert_eq!(
            guard
                .status_updates
                .iter()
                .filter(|(id, _)| *id == 1)
                .count(),
            1,
            "restart must not re-PATCH clean v1"
        );
        assert_eq!(guard.declassify_calls.len(), 1);
        assert_eq!(guard.declassify_calls[0].object_id, "inode:20:1");
        assert_eq!(guard.declassify_calls[0].object_version, Some(2));
        assert_eq!(guard.declassify_calls[0].content_sha256, v2_sha);
    }

    server_handle.abort();
}
